//! The type store: user-defined data types, their validation, layout and
//! canonical content hashes.
//!
//! Named records (struct, union, enum, typedef, function definition, opaque)
//! live in a [`TypeStore`] under project-local [`TypeId`]s that are never
//! reused. Pointers, arrays and function pointers are inline [`Ty`]
//! expressions. The module is pure data plus algorithms: no file I/O, no
//! binary parsing, no engine calls. Project files use the bounded store codec.
//! Installing types in the engine is a separate step.
//!
//! Validation has two layers. [`check_record`] checks one record's own
//! content (names, counts, shapes, attribute values) and runs on every
//! insert. Contextual rules (layouts, alias classification, signatures,
//! flexible-array containment, uniqueness of names promoted from anonymous
//! members) need the records a type reaches and run in [`Layouts`], which
//! validates every reachable record, local or archive, before it uses it.

mod assignments;
pub mod builtin;
mod codec;
pub mod conflict;
pub(crate) mod display;
mod eval;
mod hash;
pub mod history;
pub mod layout;
pub mod sources;

use std::collections::{BTreeMap, BTreeSet, HashMap};

pub use assignments::{MAX_FUNCTION_LOCAL_TYPES, MAX_LOCAL_TYPES, MAX_MEMORY_TYPES};
pub use builtin::BuiltinId;
pub use codec::MAX_STORE_BYTES;
pub use eval::{ArchiveSource, Layouts, NoArchives, RecordLayout, Resolver};
pub use layout::{Abi, Alignment, BitFieldPacking, DataOrganization, Layout, Packing, Placement};

/// User type records per store, and archive records one [`Layouts`]
/// evaluator may admit over its lifetime.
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
/// Deepest chain of named records nested by value (struct in struct in ...).
pub const MAX_NESTING: usize = 64;
/// Widest bitfield.
pub const MAX_BITFIELD_WIDTH: u8 = 64;
/// Largest explicit alignment on a record, member or typedef.
pub const MAX_ALIGNMENT: u32 = 4096;
/// Type-expression nodes one [`Layouts`] evaluator may examine in archive
/// records over its lifetime.
pub const MAX_EXTERNAL_WORK: usize = 1 << 24;
/// Direct and promoted member names one composite may contribute to its
/// namespace, counted before duplicate checking. Each composite checks its
/// own limit, independent of earlier layout requests. A sole anonymous
/// contributor or a typedef shares its existing namespace.
///
/// Each merge checks at most this many names in one temporary array. A
/// merge of `k` names takes O(k log k) comparisons, each bounded by
/// [`MAX_FIELD_NAME`]. Across the evaluator, at most `2 * MAX_TYPE_RECORDS`
/// user and admitted archive records each retain at most [`MAX_FIELDS`]
/// direct field references and shared child namespace links combined.
/// Promoted names are not copied into the retained namespace.
pub const MAX_MEMBER_NAMES: usize = 2 * MAX_FIELDS;

/// A project-local record identity; monotonic and never reused.
#[derive(
    serde::Serialize, serde::Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord,
)]
#[serde(deny_unknown_fields)]
pub struct TypeId(pub u32);

/// A category (folder) identity. `CategoryId::ROOT` always exists.
#[derive(
    serde::Serialize, serde::Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord,
)]
#[serde(deny_unknown_fields)]
pub struct CategoryId(pub u32);

impl CategoryId {
    pub const ROOT: CategoryId = CategoryId(0);
}

/// A type in a read-only archive. Reviewed debug imports use local IDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ArchiveRef {
    pub slot: u16,
    pub key: u64,
}

#[derive(
    serde::Serialize, serde::Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord,
)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TypeRef {
    Builtin(BuiltinId),
    User(TypeId),
    #[serde(skip)]
    Archive(ArchiveRef),
}

/// An inline type expression.
///
/// Dropping, cloning, comparing, hashing or formatting a `Ty` recurses over
/// its depth. The store accepts at most [`MAX_TY_DEPTH`] levels and disposes
/// of rejected values iteratively, but a value must exist before it can be
/// rejected: decoders of untrusted input must bound depth while they build
/// values, as `serde_json`'s default recursion limit does.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Ty {
    Ref(TypeRef),
    /// `size` `None` is the ABI pointer size.
    Pointer {
        to: Box<Ty>,
        size: Option<u8>,
    },
    /// `count` 0 is a flexible array and is valid only as the last named
    /// field of a struct, after a named member: a direct one, or one promoted
    /// from an unnamed non-bitfield struct or union member (C11 6.7.2.1p13).
    /// The store cannot tell a tagged member from an anonymous one, so any
    /// such member, also through a typedef, is treated as anonymous.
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
#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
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

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
pub struct Param {
    /// Empty for an unnamed parameter.
    pub name: String,
    pub ty: Ty,
}

/// A function type. Parameters are stored **adjusted**, as C adjusts them:
/// an array parameter is a pointer to its element and a function parameter
/// a function pointer. Unadjusted spellings, direct or through typedefs, are
/// rejected. An empty parameter list is C's `(void)`.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
pub struct FunctionShape {
    pub ret: Ty,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_FUNCTION_PARAMETERS }>")]
    pub params: Vec<Param>,
    pub varargs: bool,
    pub convention: Convention,
}

/// A bitfield of `width` bits. `first` is the least significant bit within
/// the byte at the field's offset (always 0..=7); it is stored for
/// `Packing::Disabled` and computed otherwise.
#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
pub struct BitField {
    pub width: u8,
    pub first: u8,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
pub struct Field {
    /// Empty for anonymous members and unnamed bitfields.
    pub name: String,
    pub ty: Ty,
    /// Stored for `Packing::Disabled`; ignored (computed) otherwise.
    pub offset: u32,
    pub bits: Option<BitField>,
    /// The member's own alignment attribute (`__declspec(align(N))` or GNU
    /// `__attribute__((aligned(N)))`), a power of two up to
    /// [`MAX_ALIGNMENT`]; `None` if the declaration has none. Not valid on
    /// bitfields.
    pub align: Option<u32>,
    pub comment: String,
}

impl Field {
    pub fn new(name: &str, ty: Ty) -> Field {
        Field {
            name: name.into(),
            ty,
            offset: 0,
            bits: None,
            align: None,
            comment: String::new(),
        }
    }
    pub fn bitfield(name: &str, ty: Ty, width: u8) -> Field {
        Field {
            bits: Some(BitField { width, first: 0 }),
            ..Field::new(name, ty)
        }
    }
    /// The same field with a member alignment attribute.
    pub fn aligned(self, align: u32) -> Field {
        Field {
            align: Some(align),
            ..self
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
pub struct Composite {
    pub packing: Packing,
    /// The record's own alignment attribute (or Ghidra's machine alignment).
    pub alignment: Alignment,
    /// Stored for `Packing::Disabled`. Otherwise 0, or the expected computed
    /// size, which validation then checks.
    pub size: u32,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_FIELDS }>")]
    pub fields: Vec<Field>,
    /// MSVC ABIs with `Packing::Disabled` only: the alignment an enclosing
    /// `#pragma pack` cannot lower, as [`RecordLayout::align_floor`] reports
    /// it for the original declaration (`cl`: its `__declspec(align(N))`
    /// request, where N may be below `alignment`; Clang's MS emulation: its
    /// whole alignment). 1 means none or unknown. Imports that know only the
    /// effective alignment store 1: a type declared with
    /// `__declspec(align(N))` and imported without that evidence is then
    /// under-aligned (relative to `cl`) only when placed by value inside a
    /// computed `#pragma pack` record; containers imported with explicit
    /// offsets are unaffected. Must be 1 for computed packing and on GNU
    /// ABIs. For `Disabled`, `alignment` is the effective alignment only.
    pub align_floor: u32,
}

impl Composite {
    pub fn packed(fields: Vec<Field>) -> Composite {
        Composite {
            packing: Packing::Default,
            alignment: Alignment::Default,
            size: 0,
            fields,
            align_floor: 1,
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
pub struct EnumValue {
    pub name: String,
    /// The value; for unsigned 8-byte enums, the bit pattern.
    pub value: i64,
}

/// A typedef: an alias of `ty`, optionally with its own alignment attribute.
/// GNU typedef alignment can raise or lower the alias's alignment; MSVC's
/// can only raise it. Neither changes the size, so an array of an alias
/// whose size is not a multiple of its alignment is rejected.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
pub struct Typedef {
    pub ty: Ty,
    pub align: Option<u32>,
}

/// The C tag an opaque record was declared with. C++ classes are stored as
/// structs, so a forward-declared class is `Struct`.
#[derive(
    serde::Serialize, serde::Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord,
)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
#[repr(u8)]
pub enum OpaqueTag {
    Struct = 0,
    Union = 1,
    /// The source did not say (for example a stripped name).
    Unknown = 2,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Kind {
    Struct(Composite),
    Union(Composite),
    Enum {
        size: u8,
        signed: bool,
        #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_ENUM_VALUES }>")]
        values: Vec<EnumValue>,
    },
    Typedef(Typedef),
    FunctionDef(FunctionShape),
    /// A forward declaration or class without layout. It never reaches the
    /// engine as a zero-size type; later slices use a named one-byte pointee.
    Opaque(OpaqueTag),
}

impl Kind {
    /// A typedef without an alignment attribute.
    pub fn typedef(ty: Ty) -> Kind {
        Kind::Typedef(Typedef { ty, align: None })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Origin {
    User,
    CopiedFrom(ArchiveRef),
}

/// A named record. `conflict_base` is reserved in T1's record schema.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeRecord {
    pub id: TypeId,
    /// The displayed C identifier.
    pub name: String,
    /// When `name` is an alias the conflict allocator generated
    /// (`base_conflictN`), the full original name. Explicit renames clear it;
    /// a literal `_conflictN` name without it stays literal.
    pub conflict_base: Option<String>,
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
            conflict_base: None,
            category: CategoryId::ROOT,
            revision: 0,
            origin: Origin::User,
            overrides: None,
            comment: String::new(),
            kind,
        }
    }

    /// Does this validated record refer directly to a user type, including
    /// through field pointers, arrays and nested function signatures?
    pub(crate) fn refers_to(&self, id: TypeId) -> bool {
        let mut found = false;
        for_each_ref(&self.kind, &mut |reference| {
            found |= reference == TypeRef::User(id)
        });
        found
    }

    /// The name conflict handling compares: the original name of a
    /// generated alias, otherwise the displayed name.
    pub fn logical_name(&self) -> &str {
        self.conflict_base.as_deref().unwrap_or(&self.name)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Category {
    pub id: CategoryId,
    pub parent: CategoryId,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct TypeStore {
    next_id: u32,
    next_category: u32,
    records: BTreeMap<TypeId, TypeRecord>,
    categories: BTreeMap<CategoryId, Category>,
    /// `(category, name)` index; unique per category.
    names: HashMap<(CategoryId, String), TypeId>,
    /// Archive types replaced by a user record; at most one each.
    overrides: HashMap<ArchiveRef, TypeId>,
    assignments: assignments::Assignments,
}

impl Default for TypeStore {
    fn default() -> TypeStore {
        TypeStore::new()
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

fn is_type_name(name: &str) -> bool {
    is_identifier(name, MAX_TYPE_NAME) && BuiltinId::from_name(name).is_none()
}

fn check_comment(comment: &str, what: &str) -> Result<(), String> {
    if comment.len() > MAX_COMMENT {
        return Err(format!("{what} comment exceeds {MAX_COMMENT} bytes"));
    }
    Ok(())
}

fn check_alignment(align: u32, what: &str) -> Result<(), String> {
    if !align.is_power_of_two() || align > MAX_ALIGNMENT {
        return Err(format!(
            "{what}: alignment must be a power of two up to {MAX_ALIGNMENT}"
        ));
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
            overrides: HashMap::new(),
            assignments: Default::default(),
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

    /// The identity a successful insert would receive on this snapshot.
    /// A draft may refer to it through a pointer before inserting itself.
    pub fn next_type_id(&self) -> TypeId {
        TypeId(self.next_id)
    }

    pub fn records(&self) -> impl Iterator<Item = &TypeRecord> {
        self.records.values()
    }

    /// The root is implicit and has no category record.
    pub fn category(&self, id: CategoryId) -> Option<&Category> {
        self.categories.get(&id)
    }

    pub fn categories(&self) -> impl Iterator<Item = &Category> {
        self.categories.values()
    }

    pub fn find(&self, category: CategoryId, name: &str) -> Option<&TypeRecord> {
        let id = self.names.get(&(category, name.to_owned()))?;
        self.records.get(id)
    }

    /// The user record that overrides an archive type, if any.
    pub fn overriding(&self, archive: ArchiveRef) -> Option<TypeId> {
        self.overrides.get(&archive).copied()
    }

    pub fn add_category(&mut self, parent: CategoryId, name: &str) -> Result<CategoryId, String> {
        if self.categories.len() >= MAX_CATEGORIES {
            return Err(format!(
                "A program can have at most {MAX_CATEGORIES} categories"
            ));
        }
        let id = CategoryId(self.next_category);
        self.check_category_placement(id, parent, name)?;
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

    fn check_category_placement(
        &self,
        id: CategoryId,
        parent: CategoryId,
        name: &str,
    ) -> Result<(), String> {
        check_category_name(name)?;
        if self
            .category_depth(parent)
            .is_none_or(|d| d >= MAX_CATEGORY_DEPTH)
        {
            return Err("Unknown parent category or categories nested too deeply".into());
        }
        if self
            .categories()
            .any(|c| c.id != id && c.parent == parent && c.name == name)
        {
            return Err(format!("Category {name} already exists"));
        }
        Ok(())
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
    /// [`TypeStore::validate`], so records may refer to later ones. A
    /// rejected record is disposed of without recursion (see [`Ty`]).
    pub fn insert(&mut self, mut record: TypeRecord) -> Result<TypeId, String> {
        if let Err(e) = self.admit_new(&mut record) {
            dispose(record);
            return Err(e);
        }
        let id = record.id;
        self.index(&record);
        self.records.insert(id, record);
        Ok(id)
    }

    fn admit_new(&mut self, record: &mut TypeRecord) -> Result<(), String> {
        if self.records.len() >= MAX_TYPE_RECORDS {
            return Err(format!(
                "A program can have at most {MAX_TYPE_RECORDS} types"
            ));
        }
        record.id = TypeId(self.next_id);
        self.check_placement(record)?;
        check_record(record)?;
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or("Type identities exhausted")?;
        Ok(())
    }

    /// Replaces a record's content, keeping its identity and bumping its
    /// revision. A rejected record is disposed of without recursion.
    pub fn replace(&mut self, mut record: TypeRecord) -> Result<(), String> {
        if let Err(e) = self.admit_replacement(&mut record) {
            dispose(record);
            return Err(e);
        }
        let old = self.records.remove(&record.id).expect("checked above");
        self.unindex(&old);
        self.index(&record);
        self.records.insert(record.id, record);
        Ok(())
    }

    fn admit_replacement(&self, record: &mut TypeRecord) -> Result<(), String> {
        let old = self.records.get(&record.id).ok_or("Unknown type")?;
        record.revision = old
            .revision
            .checked_add(1)
            .ok_or("Type revision exhausted")?;
        self.check_placement(record)?;
        check_record(record)
    }

    /// An explicit rename. It clears generated conflict-name provenance:
    /// the new name is the record's logical name.
    pub fn rename(&mut self, id: TypeId, name: &str) -> Result<(), String> {
        let mut record = self.records.get(&id).ok_or("Unknown type")?.clone();
        record.name = name.into();
        record.conflict_base = None;
        self.replace(record)
    }

    /// Removes a record. Its identity is never reused; dangling references
    /// fail validation.
    pub fn remove(&mut self, id: TypeId) -> Option<TypeRecord> {
        let record = self.records.remove(&id)?;
        self.unindex(&record);
        Some(record)
    }

    fn index(&mut self, record: &TypeRecord) {
        self.assignments.invalidate();
        self.names
            .insert((record.category, record.name.clone()), record.id);
        if let Some(a) = record.overrides {
            self.overrides.insert(a, record.id);
        }
    }

    fn unindex(&mut self, record: &TypeRecord) {
        self.assignments.invalidate();
        self.names.remove(&(record.category, record.name.clone()));
        if let Some(a) = record.overrides {
            self.overrides.remove(&a);
        }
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
        if let Some(a) = record.overrides
            && self.overrides.get(&a).is_some_and(|id| *id != record.id)
        {
            return Err(format!(
                "Archive type {}:{:#x} is already overridden",
                a.slot, a.key
            ));
        }
        Ok(())
    }

    /// Layouts for `abi`, resolving only this store's records.
    pub fn layouts(&self, abi: Abi) -> Layouts<'_> {
        Layouts::new(Resolver::new(self, &NoArchives), abi)
    }

    /// Layouts for `abi`, resolving archive references through `archives`
    /// after this store's overrides.
    pub fn layouts_with<'a>(&'a self, archives: &'a dyn ArchiveSource, abi: Abi) -> Layouts<'a> {
        Layouts::new(Resolver::new(self, archives), abi)
    }

    /// A resolver for this store alone.
    pub fn resolver(&self) -> Resolver<'_> {
        Resolver::new(self, &NoArchives)
    }

    /// Validates every record and applied type against `abi`. Project
    /// addresses are checked separately by [`TypeStore::validate_assignments`].
    pub fn validate(&self, abi: Abi) -> Result<(), String> {
        self.validate_with(&NoArchives, abi)
    }

    /// Validates every record and every archive record they reach,
    /// resolving archive references through `archives` after overrides.
    pub fn validate_with(&self, archives: &dyn ArchiveSource, abi: Abi) -> Result<(), String> {
        self.validate_reporting(archives, abi, |record, error| {
            format!("{}: {error}", record.name)
        })
    }

    pub(crate) fn validate_reporting(
        &self,
        archives: &dyn ArchiveSource,
        abi: Abi,
        report: impl Fn(&TypeRecord, String) -> String,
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
        let mut overrides = BTreeSet::new();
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
            if let Some(a) = record.overrides
                && !overrides.insert(a)
            {
                return Err(format!("Two types override {}:{:#x}", a.slot, a.key));
            }
            check_record(record)?;
        }
        let mut layouts = self.layouts_with(archives, abi);
        for record in self.records.values() {
            layouts
                .check(TypeRef::User(record.id))
                .map_err(|e| report(record, e))?;
        }
        self.check_assignments(&mut layouts)
    }

    /// Canonical content hashes of every record (see [`hash`]).
    pub fn content_hashes(&self) -> Result<BTreeMap<TypeId, [u8; 32]>, String> {
        hash::content_hashes(self)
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

/// Type-expression nodes a content check may still examine, shared across
/// records (the archive work budget of one [`Layouts`]). Every node the
/// shape walk visits is debited before it is examined, including in a
/// record that later fails; once nothing is left, the walk stops.
pub(crate) struct Meter {
    left: usize,
    used: usize,
    spent: bool,
    user_refs: bool,
}

impl Meter {
    pub(crate) fn new(left: usize) -> Meter {
        Meter {
            left,
            used: 0,
            spent: false,
            user_refs: false,
        }
    }

    fn unlimited() -> Meter {
        Meter::new(usize::MAX)
    }

    fn debit(&mut self, ty: &Ty) -> Result<(), String> {
        if self.left == 0 {
            self.spent = true;
            return Err("the type-expression work budget is spent".into());
        }
        self.left -= 1;
        self.used += 1;
        self.user_refs |= matches!(ty, Ty::Ref(TypeRef::User(_)));
        Ok(())
    }

    /// Nodes debited.
    pub(crate) fn used(&self) -> usize {
        self.used
    }

    /// Whether a walk stopped because nothing was left.
    pub(crate) fn spent(&self) -> bool {
        self.spent
    }

    /// Whether a debited node referred to a user record.
    pub(crate) fn saw_user_refs(&self) -> bool {
        self.user_refs
    }
}

/// The record's own content: names, counts, comments, attribute values and
/// inline type shapes. Contextual rules live in [`Layouts`].
pub(crate) fn check_record(record: &TypeRecord) -> Result<(), String> {
    check_record_metered(record, &mut Meter::unlimited())
}

/// [`check_record`], debiting every type-expression node from `meter`.
pub(crate) fn check_record_metered(record: &TypeRecord, meter: &mut Meter) -> Result<(), String> {
    let name = &record.name;
    if !is_type_name(name) {
        return Err(format!(
            "Type names must be C identifiers of 1–{MAX_TYPE_NAME} ASCII bytes that are not keywords or built-in names"
        ));
    }
    if let Some(base) = &record.conflict_base
        && !conflict::is_generated_alias(name, base)
    {
        return Err(format!(
            "{name} is not a generated conflict alias of a valid type name"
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
            if let Alignment::Explicit(n) = c.alignment {
                check_alignment(n, name)?;
            }
            check_alignment(c.align_floor, name)?;
            if c.packing != Packing::Disabled && c.align_floor != 1 {
                return Err(format!(
                    "{name}: a pack floor is stored only for explicit layouts"
                ));
            }
            if c.size > MAX_TYPE_SIZE {
                return Err(format!("{name} exceeds the type size limit"));
            }
            let explicit = c.packing == Packing::Disabled;
            let mut seen = BTreeSet::new();
            // A named member, or an unnamed non-bitfield member that may be
            // an anonymous struct or union (checked in context).
            let mut member_before = false;
            for (i, field) in c.fields.iter().enumerate() {
                let what = format!("{name}.{}", field.name);
                if !field.name.is_empty()
                    && (!is_identifier(&field.name, MAX_FIELD_NAME)
                        || !seen.insert(field.name.as_str()))
                {
                    return Err(format!(
                        "{name}: field names must be unique C identifiers of at most {MAX_FIELD_NAME} bytes"
                    ));
                }
                check_comment(&field.comment, &field.name)?;
                check_ty_metered(&field.ty, !union && field.bits.is_none(), meter)
                    .map_err(|e| format!("{what}: {e}"))?;
                if let Some(a) = field.align {
                    check_alignment(a, &what)?;
                    if field.bits.is_some() {
                        return Err(format!(
                            "{what}: alignment attributes on bitfields are not supported"
                        ));
                    }
                }
                if let Some(bits) = field.bits
                    && (bits.width > MAX_BITFIELD_WIDTH
                        || (bits.width == 0 && (explicit || !field.name.is_empty()))
                        || (explicit && bits.first > 7))
                {
                    return Err(format!(
                        "{what}: bitfields are 1–64 bits (`:0` only unnamed and computed), starting at bit 0–7"
                    ));
                }
                if matches!(field.ty, Ty::Array { count: 0, .. }) {
                    // C11 6.7.2.1p18: the last member of a struct with more
                    // than one named member, counting members promoted from
                    // anonymous structs and unions (p13). Whether an unnamed
                    // member promotes a name needs its type: `Layouts`
                    // checks that.
                    if i + 1 != c.fields.len() {
                        return Err(format!(
                            "{what}: a flexible array member must be the last field"
                        ));
                    }
                    if field.name.is_empty() || !member_before {
                        return Err(format!(
                            "{what}: a flexible array member must be named and follow a named member"
                        ));
                    }
                }
                member_before |= !field.name.is_empty() || field.bits.is_none();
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
        Kind::Typedef(td) => {
            check_ty_metered(&td.ty, false, meter).map_err(|e| format!("{name}: {e}"))?;
            if let Some(a) = td.align {
                check_alignment(a, name)?;
            }
        }
        Kind::FunctionDef(shape) => {
            let mut budget = MAX_TY_NODES;
            check_shape(shape, 0, &mut budget, meter).map_err(|e| format!("{name}: {e}"))?;
        }
        Kind::Opaque(_) => {}
    }
    Ok(())
}

/// Drops a record without recursing over the depth of its type
/// expressions: children are moved out of their boxes onto a heap stack
/// before each box is freed.
fn dispose(record: TypeRecord) {
    dispose_types(match record.kind {
        Kind::Struct(c) | Kind::Union(c) => c.fields.into_iter().map(|f| f.ty).collect(),
        Kind::Typedef(td) => vec![td.ty],
        Kind::FunctionDef(shape) => vec![Ty::Function(Box::new(shape))],
        Kind::Enum { .. } | Kind::Opaque(_) => return,
    });
}

fn dispose_types(mut stack: Vec<Ty>) {
    while let Some(ty) = stack.pop() {
        match ty {
            Ty::Ref(_) => {}
            Ty::Pointer { to, .. } => stack.push(*to),
            Ty::Array { element, .. } => stack.push(*element),
            Ty::Function(shape) => {
                stack.push(shape.ret);
                stack.extend(shape.params.into_iter().map(|p| p.ty));
            }
        }
    }
}

/// Shape rules for an inline type: depth and node budget, pointer sizes,
/// zero-count arrays only as a direct field (`flexible_ok`), function types
/// only behind pointers, adjusted signatures.
pub(crate) fn check_ty(ty: &Ty, flexible_ok: bool) -> Result<(), String> {
    check_ty_metered(ty, flexible_ok, &mut Meter::unlimited())
}

fn check_ty_metered(ty: &Ty, flexible_ok: bool, meter: &mut Meter) -> Result<(), String> {
    let mut budget = MAX_TY_NODES;
    if let Ty::Array { count: 0, element } = ty
        && flexible_ok
    {
        meter.debit(ty)?;
        return check_ty_at(element, 1, &mut budget, false, meter);
    }
    check_ty_at(ty, 0, &mut budget, false, meter)
}

fn check_ty_at(
    ty: &Ty,
    depth: usize,
    budget: &mut usize,
    behind_pointer: bool,
    meter: &mut Meter,
) -> Result<(), String> {
    if depth >= MAX_TY_DEPTH || *budget == 0 {
        return Err(format!(
            "type expressions are limited to depth {MAX_TY_DEPTH} and {MAX_TY_NODES} nodes"
        ));
    }
    *budget -= 1;
    meter.debit(ty)?;
    match ty {
        Ty::Ref(_) => Ok(()),
        Ty::Pointer { to, size } => {
            if size.is_some_and(|s| !(1..=8).contains(&s)) {
                return Err("pointer sizes are 1 to 8 bytes".into());
            }
            check_ty_at(to, depth + 1, budget, true, meter)
        }
        Ty::Array { element, count } => {
            if *count == 0 {
                return Err("a flexible array is valid only as the last struct field".into());
            }
            if matches!(**element, Ty::Function(_)) {
                return Err("arrays of functions are invalid; use function pointers".into());
            }
            check_ty_at(element, depth + 1, budget, false, meter)
        }
        Ty::Function(shape) if behind_pointer => check_shape(shape, depth + 1, budget, meter),
        Ty::Function(_) => Err("a function type is valid only behind a pointer".into()),
    }
}

fn check_shape(
    shape: &FunctionShape,
    depth: usize,
    budget: &mut usize,
    meter: &mut Meter,
) -> Result<(), String> {
    if shape.params.len() > MAX_FUNCTION_PARAMETERS {
        return Err(format!(
            "functions have at most {MAX_FUNCTION_PARAMETERS} parameters"
        ));
    }
    if matches!(shape.ret, Ty::Array { .. } | Ty::Function(_)) {
        return Err("functions cannot return arrays or functions; use a pointer".into());
    }
    check_ty_at(&shape.ret, depth, budget, false, meter)?;
    let mut seen = BTreeSet::new();
    for p in &shape.params {
        match p.ty {
            Ty::Array { .. } => {
                return Err(format!(
                    "parameter {}: store array parameters adjusted, as a pointer to the element type",
                    p.name
                ));
            }
            Ty::Function(_) => {
                return Err(format!(
                    "parameter {}: store function parameters adjusted, as a function pointer",
                    p.name
                ));
            }
            _ => {}
        }
        check_ty_at(&p.ty, depth, budget, false, meter)?;
        if !p.name.is_empty()
            && (!is_identifier(&p.name, MAX_FIELD_NAME) || !seen.insert(p.name.as_str()))
        {
            return Err("parameter names must be unique C identifiers".into());
        }
    }
    Ok(())
}

/// Every inline type a record holds.
fn for_each_ty(kind: &Kind, f: &mut dyn FnMut(&Ty)) {
    match kind {
        Kind::Struct(c) | Kind::Union(c) => c.fields.iter().for_each(|field| f(&field.ty)),
        Kind::Typedef(td) => f(&td.ty),
        Kind::FunctionDef(shape) => {
            f(&shape.ret);
            shape.params.iter().for_each(|p| f(&p.ty));
        }
        Kind::Enum { .. } | Kind::Opaque(_) => {}
    }
}

/// Visits every node of an inline type, pre-order. Depth is bounded by
/// [`check_ty`] before any caller walks untrusted input.
pub(crate) fn walk_ty(ty: &Ty, f: &mut dyn FnMut(&Ty)) {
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

/// Every record reference a record holds, in field order: every type edge,
/// including pointers, aliases and nested function shapes.
pub(crate) fn for_each_ref(kind: &Kind, f: &mut dyn FnMut(TypeRef)) {
    for_each_ty(kind, &mut |ty| {
        walk_ty(ty, &mut |t| {
            if let Ty::Ref(r) = t {
                f(*r);
            }
        })
    });
}

#[cfg(test)]
mod tests;
