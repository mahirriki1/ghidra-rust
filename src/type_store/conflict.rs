//! Type equivalence and conflict naming, after Ghidra's
//! `DataTypeConflictHandler` and `DataType.isEquivalent` (see `NOTICE`).
//! Conflicting names use the `name_conflict2` form, which stays a valid C
//! identifier, instead of Ghidra's `name.conflict`. A generated alias keeps
//! its full original name in [`TypeRecord::conflict_base`], so equivalence
//! never depends on parsing (or on truncation of) the displayed name.

#[cfg(test)]
use std::cell::Cell;
use std::collections::{HashMap, HashSet, VecDeque};

use super::{
    Composite, FunctionShape, Kind, MAX_TYPE_NAME, OpaqueTag, Resolver, Ty, TypeRecord, TypeRef,
    check_record, is_type_name,
};

const SUFFIX: &str = "_conflict";
const MAX_SUFFIX_ATTEMPTS: usize = 2 * super::MAX_TYPE_RECORDS + 1;
/// Most record pairs one equivalence check may compare.
pub const MAX_EQUIVALENCE_PAIRS: usize = 65_536;

/// Ghidra's `ConflictResolutionPolicy`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictPolicy {
    RenameAndAdd,
    UseExisting,
    ReplaceExisting,
    /// Importers: a definition replaces an opaque placeholder with the same
    /// tag, an opaque arrival reuses a definition with the same tag, and
    /// anything else is renamed. An unknown tag never completes or is
    /// completed by a struct or union.
    ReplaceEmptyOrRenameAndAdd,
}

/// Ghidra's `ConflictResult`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictResult {
    UseExisting,
    ReplaceExisting,
    RenameAndAdd,
}

/// `base_conflictN`, shortening `base` so the result fits the name limit.
pub fn conflict_name(base: &str, n: u32) -> String {
    format!("{}{SUFFIX}{n}", stem(base, digits(n)))
}

/// Decimal digits of `n`.
fn digits(n: u32) -> u32 {
    n.checked_ilog10().unwrap_or(0) + 1
}

/// The part of `base` kept before a suffix with `digits` digits: every
/// original sharing it gets the same candidates for those suffixes.
fn stem(base: &str, digits: u32) -> &str {
    let suffix = SUFFIX.len() + digits as usize;
    let keep = base.len().min(MAX_TYPE_NAME.saturating_sub(suffix));
    // Type names are ASCII; stay on a character boundary regardless.
    let keep = (0..=keep)
        .rev()
        .find(|&k| base.is_char_boundary(k))
        .unwrap_or(0);
    &base[..keep]
}

/// Whether `name` is what the allocator generates for `base` with some
/// suffix N ≥ 2: the provenance check for [`TypeRecord::conflict_base`].
pub fn is_generated_alias(name: &str, base: &str) -> bool {
    if !is_type_name(base) || base == name {
        return false;
    }
    let Some(at) = name.rfind(SUFFIX) else {
        return false;
    };
    let digits = &name[at + SUFFIX.len()..];
    !digits.is_empty()
        && !digits.starts_with('0')
        && digits.bytes().all(|b| b.is_ascii_digit())
        && digits
            .parse::<u32>()
            .is_ok_and(|n| n >= 2 && conflict_name(base, n) == name)
}

/// A name the allocator handed out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assigned {
    /// The displayed name to store.
    pub display: String,
    /// `Some(original)` when `display` is a generated alias; store it as the
    /// record's `conflict_base`.
    pub conflict_base: Option<String>,
}

/// Hands out conflict names for one destination namespace (a category in
/// one store, or one engine namespace), whose existing names `taken`
/// reports. The namespace is fixed when the allocator is made.
///
/// The allocator reserves every name it issues, so callers need not insert
/// one before the next call; `taken` must still reflect the namespace's
/// existing names.
///
/// Candidates depend only on the truncated stem and the suffix's digit
/// count, so originals that share a stem (long names with a common prefix)
/// share candidates. The allocator keeps one cursor per stem and digit
/// count: every candidate below it was issued or found occupied. Cursors
/// only move forward, and only when a call succeeds; a failed call retains
/// nothing. The result is the first `name_conflictN`, N ≥ 2, that is free
/// and at or above the cursors, so suffixes freed below a cursor are not
/// reused by this allocator. That keeps aliases stable and makes probing
/// linear in the names issued and occupied candidates found, however many
/// originals share a stem.
pub struct ConflictNames<F: Fn(&str) -> bool> {
    taken: F,
    next: HashMap<(String, u32), u32>,
    issued: HashSet<String>,
    /// Occupancy checks made, for bound checks.
    #[cfg(test)]
    probes: Cell<usize>,
}

impl<F: Fn(&str) -> bool> ConflictNames<F> {
    pub fn new(taken: F) -> ConflictNames<F> {
        ConflictNames {
            taken,
            next: HashMap::new(),
            issued: HashSet::new(),
            #[cfg(test)]
            probes: Cell::new(0),
        }
    }

    fn occupied(&self, name: &str) -> bool {
        #[cfg(test)]
        self.probes.set(self.probes.get() + 1);
        self.issued.contains(name) || (self.taken)(name)
    }

    fn issue(&mut self, display: String, conflict_base: Option<String>) -> Assigned {
        self.issued.insert(display.clone());
        Assigned {
            display,
            conflict_base,
        }
    }

    /// Stem cursors retained and occupancy checks made, for bound checks.
    #[cfg(test)]
    pub(crate) fn cost(&self) -> (usize, usize) {
        (self.next.len(), self.probes.get())
    }

    /// `name` if free, otherwise the first free `name_conflictN`, N ≥ 2,
    /// above the cursors of its stems; the alias records the full original
    /// name. At most [`super::MAX_TYPE_RECORDS`] names are issued per
    /// allocator. One call checks the initial name once and probes at most
    /// `2 * MAX_TYPE_RECORDS + 1` suffix candidates (32,769).
    pub fn assign(&mut self, name: &str) -> Result<Assigned, String> {
        if !is_type_name(name) {
            return Err(format!("{name} is not a valid type name"));
        }
        if self.issued.len() >= super::MAX_TYPE_RECORDS {
            return Err(format!(
                "A conflict allocator issues at most {} names",
                super::MAX_TYPE_RECORDS
            ));
        }
        if !self.occupied(name) {
            return Ok(self.issue(name.to_owned(), None));
        }
        // Every existing type and every issued name can collide at most
        // once per stem, so the record limit bounds probing.
        let mut probes = 0usize;
        // Digit ranges found full, committed only on success.
        let mut full = Vec::new();
        let mut n = 2u32;
        loop {
            let d = digits(n);
            let end = 10u32.checked_pow(d);
            let stem = stem(name, d);
            let key = (stem.to_owned(), d);
            n = n.max(self.next.get(&key).copied().unwrap_or(n));
            while end.is_none_or(|end| n < end) {
                if probes >= MAX_SUFFIX_ATTEMPTS {
                    return Err(format!("No free conflict name for {name}"));
                }
                probes += 1;
                let candidate = format!("{stem}{SUFFIX}{n}");
                if !self.occupied(&candidate) {
                    let after = n.checked_add(1).ok_or("Conflict suffixes exhausted")?;
                    self.next.extend(full);
                    self.next.insert(key, after);
                    return Ok(self.issue(candidate, Some(name.to_owned())));
                }
                n = n.checked_add(1).ok_or("Conflict suffixes exhausted")?;
            }
            // `end` is `Some`: the unbounded last range never leaves the loop.
            full.push((key, n));
        }
    }
}

/// The C tag of an aggregate or opaque record.
fn tag(kind: &Kind) -> Option<OpaqueTag> {
    match kind {
        Kind::Struct(_) => Some(OpaqueTag::Struct),
        Kind::Union(_) => Some(OpaqueTag::Union),
        Kind::Opaque(tag) => Some(*tag),
        _ => None,
    }
}

/// Decides how an arriving type relates to an existing one with the same
/// name. Equivalent types are always reused, as Ghidra's resolver does
/// before consulting the handler.
pub fn resolve(
    policy: ConflictPolicy,
    added: TypeRef,
    added_view: Resolver<'_>,
    existing: TypeRef,
    existing_view: Resolver<'_>,
) -> ConflictResult {
    if equivalent(added, added_view, existing, existing_view) {
        return ConflictResult::UseExisting;
    }
    resolve_distinct(
        policy,
        added_view.resolve(added).map(|(_, r)| &r.kind),
        existing_view.resolve(existing).map(|(_, r)| &r.kind),
    )
}

/// Batch imports have already compared both reachable graphs.
pub(crate) fn resolve_distinct(
    policy: ConflictPolicy,
    added: Option<&Kind>,
    existing: Option<&Kind>,
) -> ConflictResult {
    match policy {
        ConflictPolicy::RenameAndAdd => ConflictResult::RenameAndAdd,
        ConflictPolicy::UseExisting => ConflictResult::UseExisting,
        ConflictPolicy::ReplaceExisting => ConflictResult::ReplaceExisting,
        ConflictPolicy::ReplaceEmptyOrRenameAndAdd => {
            let (Some(a), Some(e)) = (added, existing) else {
                return ConflictResult::RenameAndAdd;
            };
            let same_known_tag = match (tag(a), tag(e)) {
                (Some(x), Some(y)) => x == y && x != OpaqueTag::Unknown,
                _ => false,
            };
            if !same_known_tag {
                ConflictResult::RenameAndAdd
            } else if matches!(a, Kind::Opaque(_)) {
                ConflictResult::UseExisting
            } else if matches!(e, Kind::Opaque(_)) {
                ConflictResult::ReplaceExisting
            } else {
                ConflictResult::RenameAndAdd
            }
        }
    }
}

/// Structural equivalence across two views: same logical names, same kind
/// and tag, layout settings, alignment attributes, members and referenced
/// types. Comments, categories, identities and displayed conflict aliases
/// are ignored. Every compared record must pass the record content checks.
/// Cycles through pointers are handled by assuming visited pairs equal;
/// the check gives up (not equivalent) after [`MAX_EQUIVALENCE_PAIRS`]
/// pairs.
pub fn equivalent(a: TypeRef, va: Resolver<'_>, b: TypeRef, vb: Resolver<'_>) -> bool {
    let mut seen = HashSet::new();
    let mut queue = VecDeque::new();
    if !refs_match(a, b, &mut seen, &mut queue) {
        return false;
    }
    let valid = |r: &TypeRecord| check_record(r).is_ok();
    while let Some((a, b)) = queue.pop_front() {
        if seen.len() > MAX_EQUIVALENCE_PAIRS {
            return false;
        }
        let (Some((_, ra)), Some((_, rb))) = (va.resolve(a), vb.resolve(b)) else {
            return false;
        };
        if !valid(ra) || !valid(rb) || ra.logical_name() != rb.logical_name() {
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

/// Compare the definitions themselves. On success the caller must still
/// compare every pair of corresponding references in the two namespaces.
pub(crate) fn kinds_match(a: &Kind, b: &Kind, pairs: &mut Vec<(TypeRef, TypeRef)>) -> bool {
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
        (Kind::Typedef(x), Kind::Typedef(y)) => {
            x.align == y.align && tys_match(&x.ty, &y.ty, pairs)
        }
        (Kind::FunctionDef(x), Kind::FunctionDef(y)) => shapes_match(x, y, pairs),
        (Kind::Opaque(x), Kind::Opaque(y)) => x == y,
        _ => false,
    }
}

fn composites_match(a: &Composite, b: &Composite, pairs: &mut Vec<(TypeRef, TypeRef)>) -> bool {
    let explicit = a.packing == super::Packing::Disabled;
    a.packing == b.packing
        && a.alignment == b.alignment
        && a.align_floor == b.align_floor
        && (!explicit || a.size == b.size)
        && a.fields.len() == b.fields.len()
        && a.fields.iter().zip(&b.fields).all(|(x, y)| {
            x.name == y.name
                && x.align == y.align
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
