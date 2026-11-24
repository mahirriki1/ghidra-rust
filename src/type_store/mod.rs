//! The type store: user-defined data types, their validation, layout and
//! canonical content hashes.
//!
//! Named records (struct, union, enum, typedef, function definition, opaque)
//! live in a [`TypeStore`] under project-local [`TypeId`]s that are never
//! reused. Pointers, arrays and function pointers are inline [`Ty`]
//! expressions. The module is pure data plus algorithms: no file I/O, no
//! binary parsing, no engine calls. Persistence and engine installation are
//! later slices; nothing here is reachable from the GUI or worker yet.

pub mod builtin;
pub mod conflict;
pub mod layout;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

use sha2::{Digest, Sha256};

pub use builtin::BuiltinId;
pub use layout::{Abi, Alignment, CompositeLayout, DataOrganization, Layout, Packing, Placement};

/// User type records per store.
pub const MAX_TYPE_RECORDS: usize = 16_384;
/// Fields per struct or union.
pub const MAX_FIELDS: usize = 4_096;
pub const MAX_ENUM_VALUES: usize = 4_096;
pub const MAX_CATEGORIES: usize = 4_096;
pub const MAX_CATEGORY_DEPTH: usize = 16;
/// Type, category and enumerator names, in bytes.
pub const MAX_TYPE_NAME: usize = 128;
/// Field and parameter names share the local-variable name limit.
pub const MAX_FIELD_NAME: usize = crate::semantic::MAX_LOCAL_NAME;
pub const MAX_COMMENT: usize = 1024;
/// Nesting depth and node count of one inline [`Ty`], as for DWARF types.
pub const MAX_TY_DEPTH: usize = crate::debug_info::MAX_TYPE_DEPTH;
pub const MAX_TY_NODES: usize = crate::debug_info::MAX_TYPE_NODES;
pub const MAX_FUNCTION_PARAMETERS: usize = crate::signatures::MAX_PARAMETERS;
/// Largest type, so sizes and offsets always fit the engine's `i32`.
pub const MAX_TYPE_SIZE: u32 = 16 * 1024 * 1024;
/// Deepest chain of records nested by value (struct in struct in ...).
pub const MAX_NESTING: usize = 64;
/// Widest bitfield.
pub const MAX_BITFIELD_WIDTH: u8 = 64;

/// A project-local record identity; monotonic and never reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TypeId(pub u32);

/// A category (folder) identity. `CategoryId::ROOT` always exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CategoryId(pub u32);

impl CategoryId {
    pub const ROOT: CategoryId = CategoryId(0);
}

/// A type in a read-only archive (DWARF now, PDB later).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ArchiveRef {
    pub slot: u16,
    pub key: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TypeRef {
    Builtin(BuiltinId),
    User(TypeId),
    Archive(ArchiveRef),
}

/// An inline type expression.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Ty {
    Ref(TypeRef),
    /// `size` `None` is the ABI pointer size.
    Pointer {
        to: Box<Ty>,
        size: Option<u8>,
    },
    /// `count` 0 is a flexible array and is valid only as a struct field.
    Array {
        element: Box<Ty>,
        count: u32,
    },
    /// Valid only behind a pointer.
    Function(Box<FunctionShape>),
}

impl Ty {
    pub fn builtin(id: BuiltinId) -> Ty {
        Ty::Ref(TypeRef::Builtin(id))
    }
    pub fn user(id: TypeId) -> Ty {
        Ty::Ref(TypeRef::User(id))
    }
    pub fn pointer(to: Ty) -> Ty {
        Ty::Pointer {
            to: Box::new(to),
            size: None,
        }
    }
    pub fn array(element: Ty, count: u32) -> Ty {
        Ty::Array {
            element: Box::new(element),
            count,
        }
    }
}

/// Calling conventions, mapped to the engine's prototype model names. A
/// convention the ABI lacks is reported as not applied by later slices.
/// Discriminants are part of the canonical encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Convention {
    Default = 0,
    Cdecl = 1,
    Stdcall = 2,
    Fastcall = 3,
    Thiscall = 4,
    Vectorcall = 5,
}

impl Convention {
    pub fn engine_name(self) -> Option<&'static str> {
        match self {
            Convention::Default => None,
            Convention::Cdecl => Some("__cdecl"),
            Convention::Stdcall => Some("__stdcall"),
            Convention::Fastcall => Some("__fastcall"),
            Convention::Thiscall => Some("__thiscall"),
            Convention::Vectorcall => Some("__vectorcall"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Param {
    /// Empty for an unnamed parameter.
    pub name: String,
    pub ty: Ty,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FunctionShape {
    pub ret: Ty,
    pub params: Vec<Param>,
    pub varargs: bool,
    pub convention: Convention,
}

/// A bitfield of `width` bits. `first` is the least significant bit within
/// the byte at the field's offset (always 0..=7); it is stored for
/// `Packing::Disabled` and computed otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BitField {
    pub width: u8,
    pub first: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Field {
    /// Empty for anonymous members and unnamed bitfields.
    pub name: String,
    pub ty: Ty,
    /// Stored for `Packing::Disabled`; ignored (computed) otherwise.
    pub offset: u32,
    pub bits: Option<BitField>,
    pub comment: String,
}

impl Field {
    pub fn new(name: &str, ty: Ty) -> Field {
        Field {
            name: name.into(),
            ty,
            offset: 0,
            bits: None,
            comment: String::new(),
        }
    }
    pub fn bitfield(name: &str, ty: Ty, width: u8) -> Field {
        Field {
            bits: Some(BitField { width, first: 0 }),
            ..Field::new(name, ty)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Composite {
    pub packing: Packing,
    pub alignment: Alignment,
    /// Stored for `Packing::Disabled`. Otherwise 0, or the expected computed
    /// size, which validation then checks.
    pub size: u32,
    pub fields: Vec<Field>,
}

impl Composite {
    pub fn packed(fields: Vec<Field>) -> Composite {
        Composite {
            packing: Packing::Default,
            alignment: Alignment::Default,
            size: 0,
            fields,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EnumValue {
    pub name: String,
    /// The value; for unsigned 8-byte enums, the bit pattern.
    pub value: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Struct(Composite),
    Union(Composite),
    Enum {
        size: u8,
        signed: bool,
        values: Vec<EnumValue>,
    },
    Typedef(Ty),
    FunctionDef(FunctionShape),
    /// A forward declaration or class without layout. It never reaches the
    /// engine as a zero-size type; later slices use a named one-byte pointee.
    Opaque,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Origin {
    User,
    CopiedFrom(ArchiveRef),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeRecord {
    pub id: TypeId,
    pub name: String,
    pub category: CategoryId,
    /// Bumps on every committed edit.
    pub revision: u32,
    pub origin: Origin,
    /// A user version that replaces this archive type everywhere.
    pub overrides: Option<ArchiveRef>,
    pub comment: String,
    pub kind: Kind,
}

impl TypeRecord {
    /// A new user record; `insert` assigns the identity.
    pub fn new(name: &str, kind: Kind) -> TypeRecord {
        TypeRecord {
            id: TypeId(0),
            name: name.into(),
            category: CategoryId::ROOT,
            revision: 0,
            origin: Origin::User,
            overrides: None,
            comment: String::new(),
            kind,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Category {
    pub id: CategoryId,
    pub parent: CategoryId,
    pub name: String,
}

/// Resolves record references. The store resolves its own user records;
/// archive-backed sources arrive with the importers.
pub trait TypeSource {
    fn record(&self, r: TypeRef) -> Option<&TypeRecord>;
}

/// The layout of one record. `members` follows field order and is empty
/// for non-composites.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordLayout {
    pub layout: Layout,
    pub members: Vec<Placement>,
    /// Alignment forced by explicit alignment on this record or anything it
    /// contains by value; MSVC keeps it under `#pragma pack`. 1 if none.
    pub required_align: u32,
}

#[derive(Clone, Debug)]
pub struct TypeStore {
    next_id: u32,
    next_category: u32,
    records: BTreeMap<TypeId, TypeRecord>,
    categories: BTreeMap<CategoryId, Category>,
    /// `(category, name)` index; unique per category.
    names: HashMap<(CategoryId, String), TypeId>,
}

impl Default for TypeStore {
    fn default() -> TypeStore {
        TypeStore::new()
    }
}

impl TypeSource for TypeStore {
    fn record(&self, r: TypeRef) -> Option<&TypeRecord> {
        match r {
            TypeRef::User(id) => self.records.get(&id),
            _ => None,
        }
    }
}

fn is_identifier(name: &str, max: usize) -> bool {
    let mut bytes = name.bytes();
    name.len() <= max
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !crate::semantic::is_c_keyword(name)
}

fn check_comment(comment: &str, what: &str) -> Result<(), String> {
    if comment.len() > MAX_COMMENT {
        return Err(format!("{what} comment exceeds {MAX_COMMENT} bytes"));
    }
    Ok(())
}

impl TypeStore {
    pub fn new() -> TypeStore {
        TypeStore {
            next_id: 1,
            next_category: 1,
            records: BTreeMap::new(),
            categories: BTreeMap::new(),
            names: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn get(&self, id: TypeId) -> Option<&TypeRecord> {
        self.records.get(&id)
    }

    pub fn records(&self) -> impl Iterator<Item = &TypeRecord> {
        self.records.values()
    }

    pub fn categories(&self) -> impl Iterator<Item = &Category> {
        self.categories.values()
    }

    pub fn find(&self, category: CategoryId, name: &str) -> Option<&TypeRecord> {
        let id = self.names.get(&(category, name.to_owned()))?;
        self.records.get(id)
    }

    pub fn add_category(&mut self, parent: CategoryId, name: &str) -> Result<CategoryId, String> {
        if self.categories.len() >= MAX_CATEGORIES {
            return Err(format!(
                "A program can have at most {MAX_CATEGORIES} categories"
            ));
        }
        check_category_name(name)?;
        if self
            .category_depth(parent)
            .is_none_or(|d| d >= MAX_CATEGORY_DEPTH)
        {
            return Err("Unknown parent category or categories nested too deeply".into());
        }
        if self
            .categories
            .values()
            .any(|c| c.parent == parent && c.name == name)
        {
            return Err(format!("Category {name} already exists"));
        }
        let id = CategoryId(self.next_category);
        self.next_category = self
            .next_category
            .checked_add(1)
            .ok_or("Category identities exhausted")?;
        self.categories.insert(
            id,
            Category {
                id,
                parent,
                name: name.into(),
            },
        );
        Ok(id)
    }

    /// Depth of a category below the root (root = 0); `None` if unknown or
    /// cyclic.
    fn category_depth(&self, mut id: CategoryId) -> Option<usize> {
        let mut depth = 0;
        while id != CategoryId::ROOT {
            id = self.categories.get(&id)?.parent;
            depth += 1;
            if depth > MAX_CATEGORY_DEPTH {
                return None;
            }
        }
        Some(depth)
    }

    /// Adds a record with a fresh identity. References are checked by
    /// [`TypeStore::validate`], so records may refer to later ones.
    pub fn insert(&mut self, mut record: TypeRecord) -> Result<TypeId, String> {
        if self.records.len() >= MAX_TYPE_RECORDS {
            return Err(format!(
                "A program can have at most {MAX_TYPE_RECORDS} types"
            ));
        }
        record.id = TypeId(self.next_id);
        self.check_placement(&record)?;
        check_record(&record)?;
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or("Type identities exhausted")?;
        let id = record.id;
        self.names
            .insert((record.category, record.name.clone()), id);
        self.records.insert(id, record);
        Ok(id)
    }

    /// Replaces a record's content, keeping its identity and bumping its
    /// revision.
    pub fn replace(&mut self, mut record: TypeRecord) -> Result<(), String> {
        let old = self.records.get(&record.id).ok_or("Unknown type")?;
        record.revision = old
            .revision
            .checked_add(1)
            .ok_or("Type revision exhausted")?;
        let key = (old.category, old.name.clone());
        self.check_placement(&record)?;
        check_record(&record)?;
        self.names.remove(&key);
        self.names
            .insert((record.category, record.name.clone()), record.id);
        self.records.insert(record.id, record);
        Ok(())
    }

    /// Removes a record. Its identity is never reused; dangling references
    /// fail validation.
    pub fn remove(&mut self, id: TypeId) -> Option<TypeRecord> {
        let record = self.records.remove(&id)?;
        self.names.remove(&(record.category, record.name.clone()));
        Some(record)
    }

    fn check_placement(&self, record: &TypeRecord) -> Result<(), String> {
        if self.category_depth(record.category).is_none() {
            return Err("Unknown category".into());
        }
        if self
            .names
            .get(&(record.category, record.name.clone()))
            .is_some_and(|id| *id != record.id)
        {
            return Err(format!(
                "A type named {} already exists in this category",
                record.name
            ));
        }
        Ok(())
    }

    pub fn layouts<'a>(&'a self, org: &'a DataOrganization) -> Layouts<'a> {
        Layouts::new(self, org)
    }

    /// Validates every record against `org`, resolving references through
    /// the store itself.
    pub fn validate(&self, org: &DataOrganization) -> Result<(), String> {
        self.validate_with(self, org)
    }

    /// Validates every record, resolving references through `source`
    /// (normally the store plus any archives).
    pub fn validate_with(
        &self,
        source: &dyn TypeSource,
        org: &DataOrganization,
    ) -> Result<(), String> {
        if self.records.len() > MAX_TYPE_RECORDS || self.categories.len() > MAX_CATEGORIES {
            return Err("Type store exceeds its record or category limit".into());
        }
        let mut names = BTreeSet::new();
        for (id, category) in &self.categories {
            if *id != category.id || id.0 >= self.next_category || *id == CategoryId::ROOT {
                return Err("Invalid category identity".into());
            }
            check_category_name(&category.name)?;
            if self.category_depth(*id).is_none() {
                return Err(format!(
                    "Category {} is orphaned, cyclic or too deep",
                    category.name
                ));
            }
            if !names.insert((category.parent, category.name.as_str())) {
                return Err(format!("Duplicate category {}", category.name));
            }
        }
        let mut names = BTreeSet::new();
        for (id, record) in &self.records {
            if *id != record.id || id.0 == 0 || id.0 >= self.next_id {
                return Err("Invalid type identity".into());
            }
            if self.category_depth(record.category).is_none() {
                return Err(format!("Type {} is in an unknown category", record.name));
            }
            if !names.insert((record.category, record.name.as_str())) {
                return Err(format!("Duplicate type name {}", record.name));
            }
            check_record(record)?;
            check_references(record, source)?;
        }
        let mut layouts = Layouts::new(source, org);
        for record in self.records.values() {
            let name = &record.name;
            let r = TypeRef::User(record.id);
            match &record.kind {
                Kind::Struct(_) | Kind::Union(_) | Kind::Enum { .. } => {
                    layouts.record(r).map_err(|e| format!("{name}: {e}"))?;
                }
                // A typedef may name an incomplete type, but not a broken one.
                Kind::Typedef(_) => match layouts.record_inner(r) {
                    Ok(_) | Err(LayoutError::Incomplete(_)) => {}
                    Err(e) => return Err(format!("{name}: {}", e.message())),
                },
                Kind::FunctionDef(_) | Kind::Opaque => {}
            }
            check_function_shapes(record, &mut layouts).map_err(|e| format!("{name}: {e}"))?;
        }
        Ok(())
    }

    /// Canonical content hashes of every record: SHA-256 over the record's
    /// name and layout-relevant content plus the hashes of every record it
    /// references (Merkle). Reference cycles, which only pointers allow, are
    /// hashed as one strongly connected component ordered by identity.
    /// Identity, category, revision, origin and comments are excluded.
    /// Archive references contribute their slot and key only, so callers
    /// must bind the archive's identity separately.
    pub fn content_hashes(&self) -> Result<BTreeMap<TypeId, [u8; 32]>, String> {
        let ids: Vec<TypeId> = self.records.keys().copied().collect();
        let index: HashMap<TypeId, usize> =
            ids.iter().enumerate().map(|(i, id)| (*id, i)).collect();
        let mut edges = Vec::with_capacity(ids.len());
        for record in self.records.values() {
            let mut out = BTreeSet::new();
            let mut missing = None;
            for_each_ref(&record.kind, &mut |r| {
                if let TypeRef::User(id) = r {
                    match index.get(&id) {
                        Some(i) => {
                            out.insert(*i);
                        }
                        None => missing = Some(id),
                    }
                }
            });
            if let Some(id) = missing {
                return Err(format!("{} refers to unknown type {}", record.name, id.0));
            }
            edges.push(out.into_iter().collect::<Vec<_>>());
        }
        let mut hashes: Vec<Option<[u8; 32]>> = vec![None; ids.len()];
        for scc in strongly_connected(&edges) {
            let mut members = scc;
            members.sort_unstable();
            let local: HashMap<usize, u32> = members
                .iter()
                .enumerate()
                .map(|(k, i)| (*i, k as u32))
                .collect();
            let mut scc_hash = Sha256::new();
            scc_hash.update(b"ghidra-rust/type-store/scc/v1\0");
            scc_hash.update((members.len() as u32).to_le_bytes());
            for &i in &members {
                let mut enc = Encoder::default();
                enc.record(&self.records[&ids[i]], &mut |r| match r {
                    TypeRef::User(id) => {
                        let target = index[&id];
                        match local.get(&target) {
                            Some(k) => RefCode::Local(*k),
                            None => RefCode::External(
                                hashes[target].expect("callee SCCs are hashed first"),
                            ),
                        }
                    }
                    other => RefCode::Plain(other),
                });
                scc_hash.update((enc.0.len() as u64).to_le_bytes());
                scc_hash.update(&enc.0);
            }
            let scc_hash: [u8; 32] = scc_hash.finalize().into();
            for (k, &i) in members.iter().enumerate() {
                let mut h = Sha256::new();
                h.update(b"ghidra-rust/type-store/record/v1\0");
                h.update(scc_hash);
                h.update((k as u32).to_le_bytes());
                hashes[i] = Some(h.finalize().into());
            }
        }
        Ok(ids
            .into_iter()
            .zip(hashes)
            .map(|(id, h)| (id, h.expect("every record is in an SCC")))
            .collect())
    }
}

fn check_category_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > MAX_TYPE_NAME
        || name.trim() != name
        || name.chars().any(|c| c == '/' || c.is_control())
    {
        return Err(
            "Category names must be 1–128 bytes without '/', control characters or edge spaces"
                .into(),
        );
    }
    Ok(())
}

/// Context-free checks: names, counts, comments and inline type shapes.
fn check_record(record: &TypeRecord) -> Result<(), String> {
    let name = &record.name;
    if !is_identifier(name, MAX_TYPE_NAME) || BuiltinId::from_name(name).is_some() {
        return Err(format!(
            "Type names must be C identifiers of 1–{MAX_TYPE_NAME} ASCII bytes that are not keywords or built-in names"
        ));
    }
    check_comment(&record.comment, name)?;
    match &record.kind {
        Kind::Struct(c) | Kind::Union(c) => {
            let union = matches!(record.kind, Kind::Union(_));
            if c.fields.len() > MAX_FIELDS {
                return Err(format!("{name} has more than {MAX_FIELDS} fields"));
            }
            match c.packing {
                Packing::Value(n) if !matches!(n, 1 | 2 | 4 | 8 | 16) => {
                    return Err(format!("{name}: pack values are 1, 2, 4, 8 or 16"));
                }
                Packing::Disabled if c.size == 0 || c.size > MAX_TYPE_SIZE => {
                    return Err(format!(
                        "{name}: an explicit layout needs a size of 1 to {MAX_TYPE_SIZE} bytes"
                    ));
                }
                _ => {}
            }
            if let Alignment::Explicit(n) = c.alignment
                && (!n.is_power_of_two() || n > 4096)
            {
                return Err(format!(
                    "{name}: alignment must be a power of two up to 4096"
                ));
            }
            if c.size > MAX_TYPE_SIZE {
                return Err(format!("{name} exceeds the type size limit"));
            }
            let mut seen = BTreeSet::new();
            for field in &c.fields {
                if !field.name.is_empty()
                    && (!is_identifier(&field.name, MAX_FIELD_NAME)
                        || !seen.insert(field.name.as_str()))
                {
                    return Err(format!(
                        "{name}: field names must be unique C identifiers of at most {MAX_FIELD_NAME} bytes"
                    ));
                }
                check_comment(&field.comment, &field.name)?;
                check_ty(&field.ty, !union && field.bits.is_none())
                    .map_err(|e| format!("{name}.{}: {e}", field.name))?;
                if let Some(bits) = field.bits {
                    let explicit = c.packing == Packing::Disabled;
                    if bits.width > MAX_BITFIELD_WIDTH
                        || (bits.width == 0 && (explicit || !field.name.is_empty()))
                        || (explicit && bits.first > 7)
                    {
                        return Err(format!(
                            "{name}.{}: bitfields are 1–64 bits (`:0` only unnamed and packed), starting at bit 0–7",
                            field.name
                        ));
                    }
                }
            }
        }
        Kind::Enum {
            size,
            signed,
            values,
        } => {
            if !matches!(size, 1 | 2 | 4 | 8) || values.len() > MAX_ENUM_VALUES {
                return Err(format!(
                    "{name}: enums are 1, 2, 4 or 8 bytes with at most {MAX_ENUM_VALUES} values"
                ));
            }
            let bits = 8 * u32::from(*size);
            let mut seen = BTreeSet::new();
            for v in values {
                if !is_identifier(&v.name, MAX_TYPE_NAME) || !seen.insert(v.name.as_str()) {
                    return Err(format!(
                        "{name}: enumerator names must be unique C identifiers"
                    ));
                }
                let fits = match (bits, signed) {
                    (64, _) => true,
                    (_, true) => {
                        let half = 1i64 << (bits - 1);
                        (-half..half).contains(&v.value)
                    }
                    (_, false) => (0..1i64 << bits).contains(&v.value),
                };
                if !fits {
                    return Err(format!("{name}: {} does not fit the enum's size", v.name));
                }
            }
        }
        Kind::Typedef(ty) => check_ty(ty, false).map_err(|e| format!("{name}: {e}"))?,
        Kind::FunctionDef(shape) => {
            let mut budget = MAX_TY_NODES;
            check_shape(shape, 0, &mut budget).map_err(|e| format!("{name}: {e}"))?;
        }
        Kind::Opaque => {}
    }
    Ok(())
}

fn check_ty(ty: &Ty, flexible_ok: bool) -> Result<(), String> {
    let mut budget = MAX_TY_NODES;
    if let Ty::Array { count: 0, element } = ty
        && flexible_ok
    {
        return check_ty_at(element, 1, &mut budget, false);
    }
    check_ty_at(ty, 0, &mut budget, false)
}

fn check_ty_at(
    ty: &Ty,
    depth: usize,
    budget: &mut usize,
    behind_pointer: bool,
) -> Result<(), String> {
    if depth >= MAX_TY_DEPTH || *budget == 0 {
        return Err(format!(
            "type expressions are limited to depth {MAX_TY_DEPTH} and {MAX_TY_NODES} nodes"
        ));
    }
    *budget -= 1;
    match ty {
        Ty::Ref(_) => Ok(()),
        Ty::Pointer { to, size } => {
            if size.is_some_and(|s| !(1..=8).contains(&s)) {
                return Err("pointer sizes are 1 to 8 bytes".into());
            }
            check_ty_at(to, depth + 1, budget, true)
        }
        Ty::Array { element, count } => {
            if *count == 0 {
                return Err("a flexible array is valid only as a struct field".into());
            }
            if matches!(**element, Ty::Function(_)) {
                return Err("arrays of functions are invalid; use function pointers".into());
            }
            check_ty_at(element, depth + 1, budget, false)
        }
        Ty::Function(shape) if behind_pointer => check_shape(shape, depth + 1, budget),
        Ty::Function(_) => Err("a function type is valid only behind a pointer".into()),
    }
}

fn check_shape(shape: &FunctionShape, depth: usize, budget: &mut usize) -> Result<(), String> {
    if shape.params.len() > MAX_FUNCTION_PARAMETERS {
        return Err(format!(
            "functions have at most {MAX_FUNCTION_PARAMETERS} parameters"
        ));
    }
    for ty in std::iter::once(&shape.ret).chain(shape.params.iter().map(|p| &p.ty)) {
        if matches!(ty, Ty::Array { .. } | Ty::Function(_)) {
            return Err(
                "parameters and returns cannot be arrays or functions; use pointers".into(),
            );
        }
        check_ty_at(ty, depth, budget, false)?;
    }
    let mut seen = BTreeSet::new();
    for p in &shape.params {
        if !p.name.is_empty()
            && (!is_identifier(&p.name, MAX_FIELD_NAME) || !seen.insert(p.name.as_str()))
        {
            return Err("parameter names must be unique C identifiers".into());
        }
    }
    Ok(())
}

fn for_each_ty(kind: &Kind, f: &mut dyn FnMut(&Ty)) {
    match kind {
        Kind::Struct(c) | Kind::Union(c) => c.fields.iter().for_each(|field| f(&field.ty)),
        Kind::Typedef(ty) => f(ty),
        Kind::FunctionDef(shape) => {
            f(&shape.ret);
            shape.params.iter().for_each(|p| f(&p.ty));
        }
        Kind::Enum { .. } | Kind::Opaque => {}
    }
}

fn walk_ty(ty: &Ty, f: &mut dyn FnMut(&Ty)) {
    f(ty);
    match ty {
        Ty::Ref(_) => {}
        Ty::Pointer { to, .. } => walk_ty(to, f),
        Ty::Array { element, .. } => walk_ty(element, f),
        Ty::Function(shape) => {
            walk_ty(&shape.ret, f);
            shape.params.iter().for_each(|p| walk_ty(&p.ty, f));
        }
    }
}

fn for_each_ref(kind: &Kind, f: &mut dyn FnMut(TypeRef)) {
    for_each_ty(kind, &mut |ty| {
        walk_ty(ty, &mut |t| {
            if let Ty::Ref(r) = t {
                f(*r);
            }
        })
    });
}

fn check_references(record: &TypeRecord, source: &dyn TypeSource) -> Result<(), String> {
    let mut missing = None;
    for_each_ref(&record.kind, &mut |r| {
        if !matches!(r, TypeRef::Builtin(_)) && source.record(r).is_none() {
            missing.get_or_insert(r);
        }
    });
    match missing {
        None => Ok(()),
        Some(TypeRef::Archive(a)) => Err(format!(
            "{} refers to unavailable archive type {}:{:#x}",
            record.name, a.slot, a.key
        )),
        Some(r) => Err(format!("{} refers to an unknown type {r:?}", record.name)),
    }
}

/// Every function shape's return and parameters must be complete by-value
/// types (or `void` for the return).
fn check_function_shapes(record: &TypeRecord, layouts: &mut Layouts<'_>) -> Result<(), String> {
    let mut shapes = Vec::new();
    if let Kind::FunctionDef(shape) = &record.kind {
        shapes.push(shape);
    }
    collect_shapes(&record.kind, &mut shapes);
    for shape in shapes {
        if shape.ret != Ty::builtin(BuiltinId::Void) {
            layouts
                .of(&shape.ret)
                .map_err(|e| format!("return type: {e}"))?;
        }
        for p in &shape.params {
            layouts
                .of(&p.ty)
                .map_err(|e| format!("parameter {}: {e}", p.name))?;
        }
    }
    Ok(())
}

fn collect_shapes<'k>(kind: &'k Kind, out: &mut Vec<&'k FunctionShape>) {
    fn walk<'t>(ty: &'t Ty, out: &mut Vec<&'t FunctionShape>) {
        match ty {
            Ty::Ref(_) => {}
            Ty::Pointer { to, .. } => walk(to, out),
            Ty::Array { element, .. } => walk(element, out),
            Ty::Function(shape) => {
                out.push(shape);
                walk(&shape.ret, out);
                shape.params.iter().for_each(|p| walk(&p.ty, out));
            }
        }
    }
    match kind {
        Kind::Struct(c) | Kind::Union(c) => c.fields.iter().for_each(|f| walk(&f.ty, out)),
        Kind::Typedef(ty) => walk(ty, out),
        Kind::FunctionDef(shape) => {
            walk(&shape.ret, out);
            shape.params.iter().for_each(|p| walk(&p.ty, out));
        }
        Kind::Enum { .. } | Kind::Opaque => {}
    }
}

#[derive(Clone, Debug)]
enum LayoutError {
    /// A by-value chain deeper than `MAX_NESTING`; not cached because it
    /// depends on where the walk started.
    Depth,
    /// `void`, opaque records, function types: no size.
    Incomplete(String),
    Invalid(String),
}

impl LayoutError {
    fn message(&self) -> String {
        match self {
            LayoutError::Depth => {
                format!("types nest by value more than {MAX_NESTING} levels deep")
            }
            LayoutError::Incomplete(m) | LayoutError::Invalid(m) => m.clone(),
        }
    }
}

enum Slot {
    Busy,
    Done(Result<Rc<RecordLayout>, LayoutError>),
}

/// Memoised layout computation for one data organisation. Each record is
/// laid out once; by-value cycles and excessive nesting are errors.
pub struct Layouts<'a> {
    source: &'a dyn TypeSource,
    org: &'a DataOrganization,
    slots: HashMap<TypeRef, Slot>,
    /// By-value nesting height of each laid-out record (1 = no records inside).
    heights: HashMap<TypeRef, usize>,
    child_height: usize,
    depth: usize,
}

impl<'a> Layouts<'a> {
    pub fn new(source: &'a dyn TypeSource, org: &'a DataOrganization) -> Layouts<'a> {
        Layouts {
            source,
            org,
            slots: HashMap::new(),
            heights: HashMap::new(),
            child_height: 0,
            depth: 0,
        }
    }

    /// Size and alignment of a by-value type.
    pub fn of(&mut self, ty: &Ty) -> Result<Layout, String> {
        self.ty(ty).map_err(|e| e.message())
    }

    /// Layout of a record, including member placements for composites.
    pub fn record(&mut self, r: TypeRef) -> Result<Rc<RecordLayout>, String> {
        self.record_inner(r).map_err(|e| e.message())
    }

    fn ty(&mut self, ty: &Ty) -> Result<Layout, LayoutError> {
        match ty {
            Ty::Ref(TypeRef::Builtin(b)) => b
                .layout(self.org)
                .ok_or_else(|| LayoutError::Incomplete("void has no size".into())),
            Ty::Ref(r) => Ok(self.record_inner(*r)?.layout),
            Ty::Pointer { size, .. } => {
                let size = size.map_or(self.org.pointer_size, u32::from);
                Ok(Layout {
                    size,
                    align: self.org.pointer_alignment(size),
                })
            }
            Ty::Array { element, count } => {
                let e = self.ty(element)?;
                if e.size == 0 {
                    return Err(LayoutError::Invalid(
                        "arrays of zero-size elements are invalid".into(),
                    ));
                }
                let size = u64::from(e.size) * u64::from(*count);
                if size > u64::from(MAX_TYPE_SIZE) {
                    return Err(LayoutError::Invalid(format!(
                        "array exceeds the {} MiB type size limit",
                        MAX_TYPE_SIZE >> 20
                    )));
                }
                Ok(Layout {
                    size: size as u32,
                    align: e.align,
                })
            }
            Ty::Function(_) => Err(LayoutError::Incomplete(
                "a function type has no size".into(),
            )),
        }
    }

    fn record_inner(&mut self, r: TypeRef) -> Result<Rc<RecordLayout>, LayoutError> {
        match self.slots.get(&r) {
            Some(Slot::Busy) => {
                let name = self.source.record(r).map_or("?", |rec| rec.name.as_str());
                return Err(LayoutError::Invalid(format!(
                    "{name} contains itself by value"
                )));
            }
            Some(Slot::Done(result)) => {
                if let Some(height) = self.heights.get(&r) {
                    self.child_height = self.child_height.max(*height);
                }
                return result.clone();
            }
            None => {}
        }
        if self.depth >= MAX_NESTING {
            return Err(LayoutError::Depth);
        }
        let source = self.source;
        let Some(record) = source.record(r) else {
            return Err(LayoutError::Invalid(format!("unknown type {r:?}")));
        };
        self.slots.insert(r, Slot::Busy);
        let outer = std::mem::replace(&mut self.child_height, 0);
        self.depth += 1;
        let mut result = self.compute(record).map(Rc::new);
        self.depth -= 1;
        // Height is a property of the record, so the limit holds no matter
        // where a walk starts or what was memoised before.
        let height = self.child_height + 1;
        self.child_height = outer;
        if result.is_ok() && height > MAX_NESTING {
            result = Err(LayoutError::Invalid(format!(
                "{} nests types by value more than {MAX_NESTING} levels deep",
                record.name
            )));
        }
        match &result {
            Err(LayoutError::Depth) => {
                self.slots.remove(&r);
            }
            Ok(_) => {
                self.heights.insert(r, height);
                self.child_height = self.child_height.max(height);
                self.slots.insert(r, Slot::Done(result.clone()));
            }
            Err(_) => {
                self.slots.insert(r, Slot::Done(result.clone()));
            }
        }
        result
    }

    fn compute(&mut self, record: &TypeRecord) -> Result<RecordLayout, LayoutError> {
        let name = &record.name;
        match &record.kind {
            Kind::Struct(c) => self.composite(c, false, name),
            Kind::Union(c) => self.composite(c, true, name),
            Kind::Enum { size, .. } => Ok(RecordLayout {
                layout: Layout {
                    size: u32::from(*size),
                    align: self.org.size_alignment(u32::from(*size)),
                },
                members: Vec::new(),
                required_align: 1,
            }),
            Kind::Typedef(ty) => Ok(RecordLayout {
                layout: self.ty(ty)?,
                members: Vec::new(),
                required_align: self.required(ty)?,
            }),
            Kind::FunctionDef(_) => Err(LayoutError::Incomplete(format!(
                "function type {name} has no size"
            ))),
            Kind::Opaque => Err(LayoutError::Incomplete(format!(
                "{name} is opaque and has no layout"
            ))),
        }
    }

    /// Explicit alignment a by-value type carries (see `required_align`).
    fn required(&mut self, ty: &Ty) -> Result<u32, LayoutError> {
        match ty {
            Ty::Ref(r @ (TypeRef::User(_) | TypeRef::Archive(_))) => {
                Ok(self.record_inner(*r)?.required_align)
            }
            Ty::Array { element, .. } => self.required(element),
            _ => Ok(1),
        }
    }

    /// Size and alignment of a bitfield's base type: an integer built-in,
    /// enum, or typedef of one.
    fn bitfield_base(&mut self, ty: &Ty, width: u8) -> Result<Layout, LayoutError> {
        let invalid = |m: &str| Err(LayoutError::Invalid(m.into()));
        let mut current = ty.clone();
        for _ in 0..=MAX_NESTING {
            match &current {
                Ty::Ref(TypeRef::Builtin(b)) if b.is_integer() => {
                    if *b == BuiltinId::Bool && width > 1 {
                        return invalid("a bool bitfield has at most one bit");
                    }
                    return b
                        .layout(self.org)
                        .ok_or(LayoutError::Invalid("no layout".into()));
                }
                Ty::Ref(r @ (TypeRef::User(_) | TypeRef::Archive(_))) => {
                    let record = self
                        .source
                        .record(*r)
                        .ok_or_else(|| LayoutError::Invalid(format!("unknown type {r:?}")))?;
                    match &record.kind {
                        Kind::Enum { .. } => return Ok(self.record_inner(*r)?.layout),
                        Kind::Typedef(inner) => current = inner.clone(),
                        _ => return invalid("bitfields need an integer or enum type"),
                    }
                }
                _ => return invalid("bitfields need an integer or enum type"),
            }
        }
        Err(LayoutError::Depth)
    }

    fn composite(
        &mut self,
        c: &Composite,
        union: bool,
        name: &str,
    ) -> Result<RecordLayout, LayoutError> {
        let mut members = Vec::with_capacity(c.fields.len());
        let mut required_align = match c.alignment {
            Alignment::Default => 1,
            Alignment::Machine => self.org.machine_alignment,
            Alignment::Explicit(n) => n,
        };
        for field in &c.fields {
            let what = |e: LayoutError| match e {
                LayoutError::Depth => LayoutError::Depth,
                LayoutError::Incomplete(m) | LayoutError::Invalid(m) => {
                    LayoutError::Invalid(format!("field {}: {m}", field.name))
                }
            };
            members.push(match field.bits {
                Some(bits) => {
                    let base = self.bitfield_base(&field.ty, bits.width).map_err(what)?;
                    if u32::from(bits.width) > 8 * base.size {
                        return Err(LayoutError::Invalid(format!(
                            "field {}: bitfield is wider than its type",
                            field.name
                        )));
                    }
                    layout::Member::Bits {
                        width: bits.width,
                        base_size: base.size,
                        base_align: base.align,
                        named: !field.name.is_empty(),
                    }
                }
                None => {
                    let l = match &field.ty {
                        Ty::Array { element, count: 0 } if !union => {
                            let e = self.ty(element).map_err(what)?;
                            Layout {
                                size: 0,
                                align: e.align,
                            }
                        }
                        ty => self.ty(ty).map_err(what)?,
                    };
                    let required = self.required(&field.ty).map_err(what)?;
                    required_align = required_align.max(required);
                    layout::Member::Plain {
                        size: l.size,
                        align: l.align,
                        required,
                    }
                }
            });
        }
        let result = match c.packing {
            Packing::Disabled => explicit_layout(c, &members, union, self.org),
            _ if union => layout::pack_union(&members, c.packing, c.alignment, self.org),
            _ => layout::pack_struct(&members, c.packing, c.alignment, self.org),
        }
        .map_err(LayoutError::Invalid)?;
        if result.layout.size == 0 {
            return Err(LayoutError::Invalid(format!(
                "{name} is empty; use an opaque type"
            )));
        }
        if c.alignment != Alignment::Default {
            // MSVC treats a `__declspec(align)` type's whole alignment as
            // required, so `#pragma pack` in an outer struct cannot lower it.
            required_align = required_align.max(result.layout.align);
        }
        if c.packing != Packing::Disabled && c.size != 0 && c.size != result.layout.size {
            return Err(LayoutError::Invalid(format!(
                "{name} is declared as {} bytes but lays out as {}",
                c.size, result.layout.size
            )));
        }
        Ok(RecordLayout {
            layout: result.layout,
            members: result.members,
            required_align,
        })
    }
}

/// Checks a `Packing::Disabled` composite: members stay within the size,
/// struct members are in order and never overlap, union members start at 0.
fn explicit_layout(
    c: &Composite,
    members: &[layout::Member],
    union: bool,
    org: &DataOrganization,
) -> Result<CompositeLayout, String> {
    let size_bits = u64::from(c.size) * 8;
    let mut end_so_far = 0u64;
    let mut placements = Vec::with_capacity(members.len());
    for (field, member) in c.fields.iter().zip(members) {
        let (start, end, length, first) = match (*member, field.bits) {
            (layout::Member::Bits { width, .. }, Some(bits)) => {
                let start = u64::from(field.offset) * 8 + u64::from(bits.first);
                let length = (u32::from(bits.first) + u32::from(width)).div_ceil(8);
                (start, start + u64::from(width), length, bits.first)
            }
            (layout::Member::Plain { size, .. }, _) => {
                let start = u64::from(field.offset) * 8;
                (start, start + u64::from(size) * 8, size, 0)
            }
            (layout::Member::Bits { .. }, None) => {
                unreachable!("bitfield members come from bitfield fields")
            }
        };
        if end > size_bits {
            return Err(format!(
                "field {} extends past the end of the type",
                field.name
            ));
        }
        if union && field.offset != 0 {
            return Err(format!("union field {} must start at offset 0", field.name));
        }
        if !union {
            if start < end_so_far {
                return Err(format!(
                    "field {} overlaps or precedes the previous field",
                    field.name
                ));
            }
            end_so_far = end;
        }
        placements.push(Placement {
            offset: field.offset,
            length,
            first_bit: first,
        });
    }
    Ok(CompositeLayout {
        layout: Layout {
            size: c.size,
            align: layout::unpacked_alignment(c.alignment, org),
        },
        members: placements,
    })
}

enum RefCode {
    Plain(TypeRef),
    Local(u32),
    External([u8; 32]),
}

#[derive(Default)]
struct Encoder(Vec<u8>);

impl Encoder {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn str(&mut self, s: &str) {
        self.u32(s.len() as u32);
        self.0.extend_from_slice(s.as_bytes());
    }

    fn reference(&mut self, code: RefCode) {
        match code {
            RefCode::Plain(TypeRef::Builtin(b)) => {
                self.u8(0);
                self.u8(b as u8);
            }
            RefCode::Local(k) => {
                self.u8(1);
                self.u32(k);
            }
            RefCode::External(hash) => {
                self.u8(2);
                self.0.extend_from_slice(&hash);
            }
            RefCode::Plain(TypeRef::Archive(a)) => {
                self.u8(3);
                self.0.extend_from_slice(&a.slot.to_le_bytes());
                self.u64(a.key);
            }
            RefCode::Plain(TypeRef::User(_)) => {
                unreachable!("user references are resolved to codes")
            }
        }
    }

    fn ty(&mut self, ty: &Ty, refs: &mut dyn FnMut(TypeRef) -> RefCode) {
        match ty {
            Ty::Ref(r) => {
                self.u8(0);
                self.reference(refs(*r));
            }
            Ty::Pointer { to, size } => {
                self.u8(1);
                self.u8(size.unwrap_or(0));
                self.ty(to, refs);
            }
            Ty::Array { element, count } => {
                self.u8(2);
                self.u32(*count);
                self.ty(element, refs);
            }
            Ty::Function(shape) => {
                self.u8(3);
                self.shape(shape, refs);
            }
        }
    }

    fn shape(&mut self, shape: &FunctionShape, refs: &mut dyn FnMut(TypeRef) -> RefCode) {
        self.ty(&shape.ret, refs);
        self.u32(shape.params.len() as u32);
        for p in &shape.params {
            self.str(&p.name);
            self.ty(&p.ty, refs);
        }
        self.u8(u8::from(shape.varargs));
        self.u8(shape.convention as u8);
    }

    fn record(&mut self, record: &TypeRecord, refs: &mut dyn FnMut(TypeRef) -> RefCode) {
        self.str(&record.name);
        match &record.kind {
            Kind::Struct(c) | Kind::Union(c) => {
                self.u8(if matches!(record.kind, Kind::Struct(_)) {
                    0
                } else {
                    1
                });
                let explicit = c.packing == Packing::Disabled;
                match c.packing {
                    Packing::Disabled => self.u8(0),
                    Packing::Default => self.u8(1),
                    Packing::Value(n) => {
                        self.u8(2);
                        self.u8(n);
                    }
                }
                match c.alignment {
                    Alignment::Default => self.u8(0),
                    Alignment::Machine => self.u8(1),
                    Alignment::Explicit(n) => {
                        self.u8(2);
                        self.u32(n);
                    }
                }
                self.u32(if explicit { c.size } else { 0 });
                self.u32(c.fields.len() as u32);
                for f in &c.fields {
                    self.str(&f.name);
                    self.ty(&f.ty, refs);
                    match f.bits {
                        None => self.u8(0),
                        Some(bits) => {
                            self.u8(1);
                            self.u8(bits.width);
                            self.u8(if explicit { bits.first } else { 0 });
                        }
                    }
                    self.u32(if explicit { f.offset } else { 0 });
                }
            }
            Kind::Enum {
                size,
                signed,
                values,
            } => {
                self.u8(2);
                self.u8(*size);
                self.u8(u8::from(*signed));
                self.u32(values.len() as u32);
                for v in values {
                    self.str(&v.name);
                    self.u64(v.value as u64);
                }
            }
            Kind::Typedef(ty) => {
                self.u8(3);
                self.ty(ty, refs);
            }
            Kind::FunctionDef(shape) => {
                self.u8(4);
                self.shape(shape, refs);
            }
            Kind::Opaque => self.u8(5),
        }
    }
}

/// Tarjan's algorithm without recursion. SCCs come out callees first.
fn strongly_connected(edges: &[Vec<usize>]) -> Vec<Vec<usize>> {
    struct State {
        index: Vec<usize>,
        low: Vec<usize>,
        on_stack: Vec<bool>,
        stack: Vec<usize>,
        work: Vec<(usize, usize)>,
        next: usize,
    }
    impl State {
        fn enter(&mut self, v: usize) {
            self.index[v] = self.next;
            self.low[v] = self.next;
            self.next += 1;
            self.stack.push(v);
            self.on_stack[v] = true;
            self.work.push((v, 0));
        }
    }
    let n = edges.len();
    let mut t = State {
        index: vec![usize::MAX; n],
        low: vec![0; n],
        on_stack: vec![false; n],
        stack: Vec::new(),
        work: Vec::new(),
        next: 0,
    };
    let mut out = Vec::new();
    for root in 0..n {
        if t.index[root] != usize::MAX {
            continue;
        }
        t.enter(root);
        while let Some(&(v, e)) = t.work.last() {
            if let Some(&w) = edges[v].get(e) {
                t.work.last_mut().expect("work item").1 += 1;
                if t.index[w] == usize::MAX {
                    t.enter(w);
                } else if t.on_stack[w] {
                    t.low[v] = t.low[v].min(t.index[w]);
                }
                continue;
            }
            t.work.pop();
            if let Some(&(parent, _)) = t.work.last() {
                t.low[parent] = t.low[parent].min(t.low[v]);
            }
            if t.low[v] == t.index[v] {
                let mut scc = Vec::new();
                loop {
                    let w = t.stack.pop().expect("tarjan stack");
                    t.on_stack[w] = false;
                    scc.push(w);
                    if w == v {
                        break;
                    }
                }
                out.push(scc);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests;
