//! Type equivalence and conflict naming, after Ghidra's
//! `DataTypeConflictHandler` and `DataType.isEquivalent` (see `NOTICE`).
//! Conflicting names use the `name_conflict2` form, which stays a valid C
//! identifier, instead of Ghidra's `name.conflict`.

use std::collections::{HashMap, HashSet, VecDeque};

use super::{Composite, FunctionShape, Kind, MAX_TYPE_NAME, Ty, TypeRef, TypeSource};

const SUFFIX: &str = "_conflict";
/// Most record pairs one equivalence check may compare.
pub const MAX_EQUIVALENCE_PAIRS: usize = 65_536;

/// Ghidra's `ConflictResolutionPolicy`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictPolicy {
    RenameAndAdd,
    UseExisting,
    ReplaceExisting,
    /// Importers: a definition replaces an opaque placeholder, an opaque
    /// arrival reuses a definition, anything else is renamed.
    ReplaceEmptyOrRenameAndAdd,
}

/// Ghidra's `ConflictResult`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictResult {
    UseExisting,
    ReplaceExisting,
    RenameAndAdd,
}

/// The name without a `_conflictN` suffix (N ≥ 2, no leading zero).
pub fn base_name(name: &str) -> &str {
    if let Some(at) = name.rfind(SUFFIX) {
        let digits = &name[at + SUFFIX.len()..];
        if at > 0
            && !digits.starts_with('0')
            && digits.bytes().all(|b| b.is_ascii_digit())
            && digits.parse::<u32>().is_ok_and(|n| n >= 2)
        {
            return &name[..at];
        }
    }
    name
}

/// `base_conflictN`, shortening `base` so the result fits the name limit.
pub fn conflict_name(base: &str, n: u32) -> String {
    let suffix = format!("{SUFFIX}{n}");
    let keep = base.len().min(MAX_TYPE_NAME.saturating_sub(suffix.len()));
    // Type names are ASCII; stay on a character boundary regardless.
    let keep = (0..=keep)
        .rev()
        .find(|&k| base.is_char_boundary(k))
        .unwrap_or(0);
    format!("{}{suffix}", &base[..keep])
}

/// Hands out conflict names, remembering the next suffix per base name so
/// many same-named imports stay linear.
#[derive(Debug, Default)]
pub struct ConflictNames {
    next: HashMap<String, u32>,
}

impl ConflictNames {
    /// `name` if free, otherwise the first free `base_conflictN`, N ≥ 2.
    pub fn assign(&mut self, name: &str, taken: impl Fn(&str) -> bool) -> Result<String, String> {
        if !taken(name) {
            return Ok(name.to_owned());
        }
        let base = base_name(name);
        let next = self.next.entry(base.to_owned()).or_insert(2);
        // Every type can collide at most once, so the record limit bounds probing.
        for _ in 0..=super::MAX_TYPE_RECORDS {
            let candidate = conflict_name(base, *next);
            *next = next.checked_add(1).ok_or("Conflict suffixes exhausted")?;
            if !taken(&candidate) {
                return Ok(candidate);
            }
        }
        Err(format!("No free conflict name for {base}"))
    }
}

/// Decides how an arriving type relates to an existing one with the same
/// name. Equivalent types are always reused, as Ghidra's resolver does
/// before consulting the handler.
pub fn resolve(
    policy: ConflictPolicy,
    added: TypeRef,
    added_source: &dyn TypeSource,
    existing: TypeRef,
    existing_source: &dyn TypeSource,
) -> ConflictResult {
    if equivalent(added, added_source, existing, existing_source) {
        return ConflictResult::UseExisting;
    }
    match policy {
        ConflictPolicy::RenameAndAdd => ConflictResult::RenameAndAdd,
        ConflictPolicy::UseExisting => ConflictResult::UseExisting,
        ConflictPolicy::ReplaceExisting => ConflictResult::ReplaceExisting,
        ConflictPolicy::ReplaceEmptyOrRenameAndAdd => {
            let aggregate = |k: Option<&Kind>| {
                matches!(k, Some(Kind::Struct(_) | Kind::Union(_) | Kind::Opaque))
            };
            let a = added_source.record(added).map(|r| &r.kind);
            let e = existing_source.record(existing).map(|r| &r.kind);
            if !aggregate(a) || !aggregate(e) {
                ConflictResult::RenameAndAdd
            } else if matches!(a, Some(Kind::Opaque)) {
                ConflictResult::UseExisting
            } else if matches!(e, Some(Kind::Opaque)) {
                ConflictResult::ReplaceExisting
            } else {
                ConflictResult::RenameAndAdd
            }
        }
    }
}

/// Structural equivalence across two sources: same names ignoring conflict
/// suffixes, same kind, layout settings, members and referenced types.
/// Comments, categories and identities are ignored. Cycles through
/// pointers are handled by assuming visited pairs equal; the check gives up
/// (not equivalent) after [`MAX_EQUIVALENCE_PAIRS`] pairs.
pub fn equivalent(a: TypeRef, sa: &dyn TypeSource, b: TypeRef, sb: &dyn TypeSource) -> bool {
    let mut seen = HashSet::new();
    let mut queue = VecDeque::new();
    if !refs_match(a, b, &mut seen, &mut queue) {
        return false;
    }
    while let Some((a, b)) = queue.pop_front() {
        if seen.len() > MAX_EQUIVALENCE_PAIRS {
            return false;
        }
        let (Some(ra), Some(rb)) = (sa.record(a), sb.record(b)) else {
            return false;
        };
        if base_name(&ra.name) != base_name(&rb.name) {
            return false;
        }
        let mut pairs = Vec::new();
        if !kinds_match(&ra.kind, &rb.kind, &mut pairs) {
            return false;
        }
        for (x, y) in pairs {
            if !refs_match(x, y, &mut seen, &mut queue) {
                return false;
            }
        }
    }
    true
}

fn refs_match(
    a: TypeRef,
    b: TypeRef,
    seen: &mut HashSet<(TypeRef, TypeRef)>,
    queue: &mut VecDeque<(TypeRef, TypeRef)>,
) -> bool {
    match (a, b) {
        (TypeRef::Builtin(x), TypeRef::Builtin(y)) => x == y,
        (TypeRef::Builtin(_), _) | (_, TypeRef::Builtin(_)) => false,
        pair => {
            if seen.insert(pair) {
                queue.push_back(pair);
            }
            true
        }
    }
}

fn kinds_match(a: &Kind, b: &Kind, pairs: &mut Vec<(TypeRef, TypeRef)>) -> bool {
    match (a, b) {
        (Kind::Struct(x), Kind::Struct(y)) | (Kind::Union(x), Kind::Union(y)) => {
            composites_match(x, y, pairs)
        }
        (
            Kind::Enum {
                size,
                signed,
                values,
            },
            Kind::Enum {
                size: s2,
                signed: g2,
                values: v2,
            },
        ) => size == s2 && signed == g2 && values == v2,
        (Kind::Typedef(x), Kind::Typedef(y)) => tys_match(x, y, pairs),
        (Kind::FunctionDef(x), Kind::FunctionDef(y)) => shapes_match(x, y, pairs),
        (Kind::Opaque, Kind::Opaque) => true,
        _ => false,
    }
}

fn composites_match(a: &Composite, b: &Composite, pairs: &mut Vec<(TypeRef, TypeRef)>) -> bool {
    let explicit = a.packing == super::Packing::Disabled;
    a.packing == b.packing
        && a.alignment == b.alignment
        && (!explicit || a.size == b.size)
        && a.fields.len() == b.fields.len()
        && a.fields.iter().zip(&b.fields).all(|(x, y)| {
            x.name == y.name
                && x.bits
                    .map(|f| (f.width, if explicit { f.first } else { 0 }))
                    == y.bits
                        .map(|f| (f.width, if explicit { f.first } else { 0 }))
                && (!explicit || x.offset == y.offset)
                && tys_match(&x.ty, &y.ty, pairs)
        })
}

fn shapes_match(a: &FunctionShape, b: &FunctionShape, pairs: &mut Vec<(TypeRef, TypeRef)>) -> bool {
    a.varargs == b.varargs
        && a.convention == b.convention
        && a.params.len() == b.params.len()
        && tys_match(&a.ret, &b.ret, pairs)
        && a.params
            .iter()
            .zip(&b.params)
            .all(|(x, y)| x.name == y.name && tys_match(&x.ty, &y.ty, pairs))
}

fn tys_match(a: &Ty, b: &Ty, pairs: &mut Vec<(TypeRef, TypeRef)>) -> bool {
    match (a, b) {
        (Ty::Ref(x), Ty::Ref(y)) => {
            pairs.push((*x, *y));
            true
        }
        (Ty::Pointer { to: x, size: s }, Ty::Pointer { to: y, size: t }) => {
            s == t && tys_match(x, y, pairs)
        }
        (
            Ty::Array {
                element: x,
                count: c,
            },
            Ty::Array {
                element: y,
                count: d,
            },
        ) => c == d && tys_match(x, y, pairs),
        (Ty::Function(x), Ty::Function(y)) => shapes_match(x, y, pairs),
        _ => false,
    }
}
