//! Bounded persistent JSON codec for [`TypeStore`].
//!
//! Only self-contained user stores are supported in this schema version:
//! archive references, archive origins and archive overrides are rejected on
//! both encode and decode because archive identities are not bound here yet.
//! Decoding checks the raw byte cap and runs a streaming JSON preflight
//! (node count, string length, syntax and trailing tokens) before strict
//! `serde` deserialization, then validates identities, uniqueness, counts,
//! references, record rules and ABI layouts via [`TypeStore::validate`].

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io::Write;

use serde::de::{Deserializer, Error as _, Visitor};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};

use super::{
    Abi, BuiltinId, Category, CategoryId, Kind, MAX_CATEGORIES, MAX_COMMENT, MAX_LOCAL_TYPES,
    MAX_MEMORY_TYPES, MAX_TYPE_NAME, MAX_TYPE_RECORDS, Origin, Ty, TypeId, TypeRecord, TypeRef,
    TypeStore, assignments::Assignments, for_each_ref,
};
use crate::semantic::LocalIdentity;

/// Maximum encoded size of a persistent [`TypeStore`] (8 MiB).
pub const MAX_STORE_BYTES: usize = 8 * 1024 * 1024;

const DEFINITIONS_VERSION: u32 = 1;
const ASSIGNMENTS_VERSION: u32 = 2;
/// Conservative node ceiling for any JSON document within [`MAX_STORE_BYTES`].
const MAX_JSON_NODES: usize = MAX_STORE_BYTES / 2;

impl TypeStore {
    /// Validates and encodes this store as bounded strict JSON for `abi`.
    pub fn encode(&self, abi: Abi) -> Result<Vec<u8>, String> {
        if self.next_id == 0 || self.next_category == 0 {
            return Err("Type store has an invalid next identity".into());
        }
        for record in self.records.values() {
            check_no_archives(record)?;
        }
        self.validate(abi)?;
        let categories: Vec<CategoryRef<'_>> = self
            .categories
            .values()
            .map(|c| CategoryRef {
                id: c.id.0,
                parent: c.parent.0,
                name: &c.name,
            })
            .collect();
        let records: Vec<RecordRef<'_>> = self.records.values().map(RecordRef::from).collect();
        let doc = StoreDocRef {
            version: if self.has_assignments() {
                ASSIGNMENTS_VERSION
            } else {
                DEFINITIONS_VERSION
            },
            next_id: self.next_id,
            next_category: self.next_category,
            categories,
            records,
            assignments: self.has_assignments().then(|| AssignmentsRef {
                locals: self.local_types().iter().collect(),
                memory: self.memory_types().iter().collect(),
            }),
        };
        encode_capped(&doc, MAX_STORE_BYTES, "type store")
    }

    /// Decodes a bounded strict JSON store and validates it against `abi`.
    pub fn decode(bytes: &[u8], abi: Abi) -> Result<Self, String> {
        if bytes.len() > MAX_STORE_BYTES {
            return Err(format!("Type store exceeds {MAX_STORE_BYTES} bytes"));
        }
        crate::bounded::check_json(bytes, MAX_JSON_NODES, MAX_COMMENT)
            .map_err(|e| format!("Invalid type store JSON: {e}"))?;
        let doc: StoreDoc =
            serde_json::from_slice(bytes).map_err(|e| format!("Invalid type store format: {e}"))?;
        let assignments = match (doc.version, doc.assignments) {
            (DEFINITIONS_VERSION, None) => Assignments::default(),
            (ASSIGNMENTS_VERSION, Some(applied)) => applied.into_assignments()?,
            (DEFINITIONS_VERSION | ASSIGNMENTS_VERSION, _) => {
                return Err("Applied types do not match the type store version".into());
            }
            _ => return Err(format!("Unsupported type store version {}", doc.version)),
        };
        if doc.next_id == 0 || doc.next_category == 0 {
            return Err("Type store next identities must be positive".into());
        }
        let mut categories = BTreeMap::new();
        for c in doc.categories {
            let id = CategoryId(c.id);
            if categories.contains_key(&id) {
                return Err(format!("Duplicate category identity {}", c.id));
            }
            categories.insert(
                id,
                Category {
                    id,
                    parent: CategoryId(c.parent),
                    name: c.name,
                },
            );
        }
        let mut records = BTreeMap::new();
        for r in doc.records {
            let id = TypeId(r.id);
            if records.contains_key(&id) {
                return Err(format!("Duplicate type identity {}", r.id));
            }
            records.insert(id, r.into_record());
        }
        let mut store = TypeStore {
            next_id: doc.next_id,
            next_category: doc.next_category,
            records,
            categories,
            names: HashMap::new(),
            overrides: HashMap::new(),
            assignments,
        };
        store.validate(abi)?;
        // Populate internal lookup indexes only after uniqueness is verified.
        let mut names = HashMap::with_capacity(store.records.len());
        for record in store.records.values() {
            names.insert((record.category, record.name.clone()), record.id);
        }
        store.names = names;
        Ok(store)
    }
}

fn check_no_archives(record: &TypeRecord) -> Result<(), String> {
    if matches!(record.origin, Origin::CopiedFrom(_)) {
        return Err(format!(
            "{}: archive origins are not supported in persistent type stores",
            record.name
        ));
    }
    if record.overrides.is_some() {
        return Err(format!(
            "{}: archive overrides are not supported in persistent type stores",
            record.name
        ));
    }
    let mut found_archive = false;
    for_each_ref(&record.kind, &mut |r| {
        if matches!(r, TypeRef::Archive(_)) {
            found_archive = true;
        }
    });
    if found_archive {
        return Err(format!(
            "{}: archive references are not supported in persistent type stores",
            record.name
        ));
    }
    Ok(())
}

pub(super) fn encode_capped(
    value: &impl Serialize,
    maximum: usize,
    what: &str,
) -> Result<Vec<u8>, String> {
    let mut out = Capped {
        bytes: Vec::new(),
        maximum,
    };
    serde_json::to_writer(&mut out, value).map_err(|e| format!("Cannot serialize {what}: {e}"))?;
    Ok(out.bytes)
}

struct Capped {
    bytes: Vec<u8>,
    maximum: usize,
}

impl Write for Capped {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.bytes.len().saturating_add(bytes.len()) > self.maximum {
            return Err(std::io::Error::other(format!(
                "Output exceeds {} bytes",
                self.maximum
            )));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn opt_string<'de, D: Deserializer<'de>, const N: usize>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    struct Bounded<const N: usize>;
    impl<'de, const N: usize> Visitor<'de> for Bounded<N> {
        type Value = Option<String>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "null or a string of at most {N} bytes")
        }
        fn visit_none<E: serde::de::Error>(self) -> Result<Option<String>, E> {
            Ok(None)
        }
        fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Option<String>, D::Error> {
            crate::bounded::string::<_, N>(d).map(Some)
        }
    }
    deserializer.deserialize_option(Bounded::<N>)
}

// --- Shared enum/builtin codecs ---

impl Serialize for BuiltinId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for BuiltinId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let name = crate::bounded::string::<_, MAX_TYPE_NAME>(d)?;
        BuiltinId::from_name(&name)
            .ok_or_else(|| D::Error::custom(format!("unknown built-in type `{name}`")))
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum OriginDoc {
    User,
}

#[derive(Serialize)]
struct StoreDocRef<'a> {
    version: u32,
    next_id: u32,
    next_category: u32,
    categories: Vec<CategoryRef<'a>>,
    records: Vec<RecordRef<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    assignments: Option<AssignmentsRef<'a>>,
}

#[derive(Serialize)]
struct AssignmentsRef<'a> {
    locals: Vec<(&'a LocalIdentity, &'a Ty)>,
    memory: Vec<(&'a u64, &'a Ty)>,
}

#[derive(Serialize)]
struct CategoryRef<'a> {
    id: u32,
    parent: u32,
    name: &'a str,
}

#[derive(Serialize)]
struct RecordRef<'a> {
    id: u32,
    name: &'a str,
    conflict_base: Option<&'a str>,
    category: u32,
    revision: u32,
    origin: OriginDoc,
    comment: &'a str,
    kind: &'a Kind,
}

impl<'a> From<&'a TypeRecord> for RecordRef<'a> {
    fn from(r: &'a TypeRecord) -> Self {
        Self {
            id: r.id.0,
            name: &r.name,
            conflict_base: r.conflict_base.as_deref(),
            category: r.category.0,
            revision: r.revision,
            origin: OriginDoc::User,
            comment: &r.comment,
            kind: &r.kind,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreDoc {
    version: u32,
    next_id: u32,
    next_category: u32,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_CATEGORIES }>")]
    categories: Vec<CategoryDoc>,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_TYPE_RECORDS }>")]
    records: Vec<RecordDoc>,
    #[serde(default, deserialize_with = "assignment_doc")]
    assignments: Option<AssignmentsDoc>,
}

// Absent on v1, required and non-null on v2. Pairs rather than JSON maps
// support structured local keys and allow duplicate detection before insert.
fn assignment_doc<'de, D: Deserializer<'de>>(d: D) -> Result<Option<AssignmentsDoc>, D::Error> {
    AssignmentsDoc::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AssignmentsDoc {
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_LOCAL_TYPES }>")]
    locals: Vec<(LocalIdentity, Ty)>,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_MEMORY_TYPES }>")]
    memory: Vec<(u64, Ty)>,
}

impl AssignmentsDoc {
    fn into_assignments(self) -> Result<Assignments, String> {
        if self.locals.is_empty() && self.memory.is_empty() {
            return Err("An applied type store must have at least one assignment".into());
        }
        let mut applied = Assignments::default();
        for (identity, ty) in self.locals {
            if applied.locals.insert(identity, ty).is_some() {
                return Err("Duplicate local type assignment".into());
            }
        }
        for (address, ty) in self.memory {
            if applied.memory.insert(address, ty).is_some() {
                return Err(format!("Duplicate memory type assignment at {address:#x}"));
            }
        }
        Ok(applied)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CategoryDoc {
    id: u32,
    parent: u32,
    #[serde(deserialize_with = "crate::bounded::string::<_, { MAX_TYPE_NAME }>")]
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordDoc {
    id: u32,
    #[serde(deserialize_with = "crate::bounded::string::<_, { MAX_TYPE_NAME }>")]
    name: String,
    #[serde(deserialize_with = "opt_string::<_, { MAX_TYPE_NAME }>")]
    conflict_base: Option<String>,
    category: u32,
    revision: u32,
    origin: OriginDoc,
    #[serde(deserialize_with = "crate::bounded::string::<_, { MAX_COMMENT }>")]
    comment: String,
    kind: Kind,
}

impl RecordDoc {
    fn into_record(self) -> TypeRecord {
        let origin = match self.origin {
            OriginDoc::User => Origin::User,
        };
        TypeRecord {
            id: TypeId(self.id),
            name: self.name,
            conflict_base: self.conflict_base,
            category: CategoryId(self.category),
            revision: self.revision,
            origin,
            overrides: None,
            comment: self.comment,
            kind: self.kind,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::type_store::*;

    fn assert_stores_match(expected: &TypeStore, actual: &TypeStore) {
        assert_eq!(actual.next_id, expected.next_id);
        assert_eq!(actual.next_category, expected.next_category);
        assert_eq!(actual.categories, expected.categories);
        assert_eq!(actual.records, expected.records);
        assert_eq!(actual.overrides, expected.overrides);
        for record in expected.records.values() {
            assert_eq!(
                actual.find(record.category, &record.name).map(|r| r.id),
                Some(record.id)
            );
        }
        assert_eq!(
            actual.content_hashes().expect("actual hashes"),
            expected.content_hashes().expect("expected hashes")
        );
    }

    fn edit_json(bytes: &[u8], f: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
        let mut value: serde_json::Value = serde_json::from_slice(bytes).expect("valid json");
        f(&mut value);
        serde_json::to_vec(&value).expect("re-encode json")
    }

    #[test]
    fn empty_store_and_identity_gaps_round_trip() {
        let empty = TypeStore::new();
        let bytes = empty.encode(Abi::X64Gcc).expect("encode empty");
        let decoded = TypeStore::decode(&bytes, Abi::X64Gcc).expect("decode empty");
        assert_stores_match(&empty, &decoded);

        let mut store = TypeStore::new();
        let cat1 = store.add_category(CategoryId::ROOT, "temp").expect("cat1");
        let cat2 = store.add_category(CategoryId::ROOT, "kept").expect("cat2");
        store.categories.remove(&cat1);
        let id1 = store
            .insert(TypeRecord::new("removed", Kind::Opaque(OpaqueTag::Unknown)))
            .expect("id1");
        let mut kept = TypeRecord::new("kept_type", Kind::Opaque(OpaqueTag::Struct));
        kept.category = cat2;
        kept.comment = "utf8: αβγ\nline2".into();
        let id2 = store.insert(kept).expect("id2");
        store.remove(id1).expect("remove id1");
        assert!(id2.0 > id1.0);

        let bytes = store.encode(Abi::X64Gcc).expect("encode gaps");
        let decoded = TypeStore::decode(&bytes, Abi::X64Gcc).expect("decode gaps");
        assert_stores_match(&store, &decoded);
        let next = decoded
            .clone()
            .insert(TypeRecord::new("fresh", Kind::Opaque(OpaqueTag::Union)))
            .unwrap();
        assert_eq!(next.0, store.next_id);

        // Preserve non-minimal next_id / next_category all the way to u32::MAX.
        let max_bytes = edit_json(&bytes, |v| {
            v["next_id"] = (u32::MAX - 1).into();
            v["next_category"] = (u32::MAX - 1).into();
        });
        let mut max_decoded = TypeStore::decode(&max_bytes, Abi::X64Gcc).expect("decode max ids");
        assert_eq!(max_decoded.next_id, u32::MAX - 1);
        assert_eq!(max_decoded.next_category, u32::MAX - 1);
        assert_eq!(
            max_decoded
                .insert(TypeRecord::new("last", Kind::Opaque(OpaqueTag::Unknown)))
                .unwrap(),
            TypeId(u32::MAX - 1)
        );
        assert_eq!(max_decoded.next_id, u32::MAX);
        assert!(
            max_decoded
                .insert(TypeRecord::new(
                    "overflow",
                    Kind::Opaque(OpaqueTag::Unknown)
                ))
                .is_err()
        );
        assert_eq!(
            max_decoded
                .add_category(CategoryId::ROOT, "last_cat")
                .unwrap(),
            CategoryId(u32::MAX - 1)
        );
        assert_eq!(max_decoded.next_category, u32::MAX);
        assert!(
            max_decoded
                .add_category(CategoryId::ROOT, "overflow_cat")
                .is_err()
        );
        // u32::MAX itself also round-trips cleanly.
        let maxed_bytes = max_decoded.encode(Abi::X64Gcc).expect("encode u32::MAX");
        let maxed = TypeStore::decode(&maxed_bytes, Abi::X64Gcc).expect("decode u32::MAX");
        assert_eq!(maxed.next_id, u32::MAX);
        assert_eq!(maxed.next_category, u32::MAX);
    }

    #[test]
    fn round_trips_every_kind_attribute_cycle_and_nested_category() {
        let mut store = TypeStore::new();
        let mut parent = CategoryId::ROOT;
        for depth in 0..MAX_CATEGORY_DEPTH {
            parent = store
                .add_category(parent, &format!("lvl_{depth}"))
                .expect("category");
        }
        assert!(store.add_category(parent, "too_deep").is_err());

        // Forward reference (id 1 -> id 2) and mutual pointer cycle.
        let mut node_a = TypeRecord::new(
            "NodeA",
            Kind::Struct(Composite {
                packing: Packing::Default,
                alignment: Alignment::Explicit(8),
                size: 0,
                fields: vec![
                    Field {
                        name: "next".into(),
                        ty: Ty::pointer(Ty::user(TypeId(2))),
                        offset: 0,
                        bits: None,
                        align: None,
                        comment: "forward link".into(),
                    },
                    Field::bitfield("flag", Ty::builtin(BuiltinId::UInt), 3),
                    Field::bitfield("", Ty::builtin(BuiltinId::UInt), 0),
                    Field {
                        name: "tag".into(),
                        ty: Ty::builtin(BuiltinId::UInt16),
                        offset: 0,
                        bits: None,
                        align: Some(4),
                        comment: String::new(),
                    },
                    Field::new("tail", Ty::array(Ty::builtin(BuiltinId::Char), 0)),
                ],
                align_floor: 1,
            }),
        );
        node_a.category = parent;
        node_a.comment = "recursive node".into();
        let a_id = store.insert(node_a).expect("node_a");

        let mut node_b = TypeRecord::new(
            "NodeB_conflict2",
            Kind::Union(Composite {
                packing: Packing::Value(4),
                alignment: Alignment::Machine,
                size: 0,
                fields: vec![
                    Field::new("back", Ty::pointer(Ty::user(a_id))),
                    Field::new(
                        "cb",
                        Ty::Pointer {
                            to: Box::new(Ty::Function(Box::new(FunctionShape {
                                ret: Ty::builtin(BuiltinId::Void),
                                params: vec![Param {
                                    name: "arg".into(),
                                    ty: Ty::pointer(Ty::builtin(BuiltinId::Int)),
                                }],
                                varargs: true,
                                convention: Convention::Stdcall,
                            }))),
                            size: Some(8),
                        },
                    ),
                ],
                align_floor: 1,
            }),
        );
        node_b.conflict_base = Some("NodeB".into());
        let b_id = store.insert(node_b).expect("node_b");
        assert_eq!(b_id, TypeId(2));

        let mut gnu_packed = TypeRecord::new(
            "Packed",
            Kind::Struct(Composite {
                packing: Packing::GnuPacked,
                alignment: Alignment::Default,
                size: 5,
                fields: vec![
                    Field::new("a", Ty::builtin(BuiltinId::UInt8)),
                    Field::new("b", Ty::builtin(BuiltinId::UInt32)),
                ],
                align_floor: 1,
            }),
        );
        gnu_packed.revision = 7;
        store.insert(gnu_packed).expect("gnu_packed");

        store
            .insert(TypeRecord::new(
                "Flags64",
                Kind::Enum {
                    size: 8,
                    signed: false,
                    values: vec![
                        EnumValue {
                            name: "NONE".into(),
                            value: 0,
                        },
                        EnumValue {
                            name: "ALL".into(),
                            value: -1,
                        },
                    ],
                },
            ))
            .expect("unsigned u64 enum");

        store
            .insert(TypeRecord::new(
                "Signed8",
                Kind::Enum {
                    size: 1,
                    signed: true,
                    values: vec![EnumValue {
                        name: "NEG".into(),
                        value: -128,
                    }],
                },
            ))
            .expect("signed i8 enum");

        store
            .insert(TypeRecord::new(
                "AlignedAlias",
                Kind::Typedef(Typedef {
                    ty: Ty::array(Ty::builtin(BuiltinId::UInt32), 4),
                    align: Some(16),
                }),
            ))
            .expect("typedef");

        for (i, conv) in [
            Convention::Default,
            Convention::Cdecl,
            Convention::Stdcall,
            Convention::Fastcall,
            Convention::Thiscall,
            Convention::Vectorcall,
        ]
        .into_iter()
        .enumerate()
        {
            store
                .insert(TypeRecord::new(
                    &format!("Fn{i}"),
                    Kind::FunctionDef(FunctionShape {
                        ret: Ty::builtin(BuiltinId::Int),
                        params: vec![Param {
                            name: String::new(),
                            ty: Ty::builtin(BuiltinId::LongDouble),
                        }],
                        varargs: i % 2 == 0,
                        convention: conv,
                    }),
                ))
                .expect("fn def");
        }

        for (name, tag) in [
            ("OpS", OpaqueTag::Struct),
            ("OpU", OpaqueTag::Union),
            ("OpX", OpaqueTag::Unknown),
        ] {
            store
                .insert(TypeRecord::new(name, Kind::Opaque(tag)))
                .expect("opaque");
        }

        let bytes = store.encode(Abi::X64Gcc).expect("encode");
        let bytes2 = store.encode(Abi::X64Gcc).expect("encode deterministic");
        assert_eq!(bytes, bytes2);
        let decoded = TypeStore::decode(&bytes, Abi::X64Gcc).expect("decode");
        assert_stores_match(&store, &decoded);

        // GNU packed record must be rejected when decoded against MSVC ABI.
        assert!(TypeStore::decode(&bytes, Abi::X64Windows).is_err());

        // Explicit layout with MSVC align_floor and bitfield first offset.
        let mut ms = TypeStore::new();
        ms.insert(TypeRecord::new(
            "ExplicitMs",
            Kind::Struct(Composite {
                packing: Packing::Disabled,
                alignment: Alignment::Explicit(4),
                size: 8,
                fields: vec![
                    Field {
                        name: "bits".into(),
                        ty: Ty::builtin(BuiltinId::UInt32),
                        offset: 0,
                        bits: Some(BitField { width: 5, first: 3 }),
                        align: None,
                        comment: String::new(),
                    },
                    Field {
                        name: "x".into(),
                        ty: Ty::builtin(BuiltinId::UInt32),
                        offset: 4,
                        bits: None,
                        align: None,
                        comment: String::new(),
                    },
                ],
                align_floor: 4,
            }),
        ))
        .expect("explicit ms");
        let ms_bytes = ms.encode(Abi::X64Windows).expect("encode ms");
        let ms_decoded = TypeStore::decode(&ms_bytes, Abi::X64Windows).expect("decode ms");
        assert_stores_match(&ms, &ms_decoded);
        assert!(TypeStore::decode(&ms_bytes, Abi::X64Gcc).is_err());
    }

    #[test]
    fn rejects_archives_on_encode_and_decode() {
        let arch = ArchiveRef { slot: 0, key: 42 };

        let mut copied = TypeStore::new();
        let mut rec = TypeRecord::new("C", Kind::Opaque(OpaqueTag::Struct));
        rec.origin = Origin::CopiedFrom(arch);
        copied.insert(rec).expect("insert copied");
        assert!(
            copied
                .encode(Abi::X64Gcc)
                .unwrap_err()
                .contains("archive origins")
        );

        let mut overridden = TypeStore::new();
        let mut rec = TypeRecord::new("O", Kind::Opaque(OpaqueTag::Struct));
        rec.overrides = Some(arch);
        overridden.insert(rec).expect("insert override");
        overridden
            .insert(TypeRecord::new(
                "UsesArch",
                Kind::typedef(Ty::pointer(Ty::Ref(TypeRef::Archive(arch)))),
            ))
            .expect("insert ref to overridden archive");
        // validate() alone accepts an overridden archive ref; encode() must still reject it.
        overridden
            .validate(Abi::X64Gcc)
            .expect("validate overridden");
        assert!(
            overridden
                .encode(Abi::X64Gcc)
                .unwrap_err()
                .contains("archive overrides")
        );

        let mut arch_ref = TypeStore::new();
        arch_ref
            .insert(TypeRecord::new(
                "R",
                Kind::typedef(Ty::pointer(Ty::Ref(TypeRef::Archive(arch)))),
            ))
            .expect("insert archive ref");
        assert!(
            arch_ref
                .encode(Abi::X64Gcc)
                .unwrap_err()
                .contains("archive references")
        );

        let mut base = TypeStore::new();
        base.insert(TypeRecord::new(
            "T",
            Kind::typedef(Ty::builtin(BuiltinId::Int)),
        ))
        .unwrap();
        let bytes = base.encode(Abi::X64Gcc).unwrap();

        let bad_cases = [
            edit_json(&bytes, |v| {
                v["records"][0]["origin"] =
                    serde_json::json!({"copied_from": {"slot": 0, "key": 1}});
            }),
            edit_json(&bytes, |v| {
                v["records"][0]["overrides"] = serde_json::Value::Null;
            }),
            edit_json(&bytes, |v| {
                v["records"][0]["overrides"] = serde_json::json!({"slot": 0, "key": 1});
            }),
            edit_json(&bytes, |v| {
                v["records"][0]["kind"]["typedef"]["ty"] =
                    serde_json::json!({"ref": {"archive": {"slot": 0, "key": 1}}});
            }),
        ];
        for bad in bad_cases {
            assert!(
                TypeStore::decode(&bad, Abi::X64Gcc).is_err(),
                "must reject {}",
                String::from_utf8_lossy(&bad)
            );
        }
    }

    #[test]
    fn rejects_strict_serde_version_and_syntax_errors() {
        let mut store = TypeStore::new();
        store
            .insert(TypeRecord::new(
                "S",
                Kind::Struct(Composite::packed(vec![Field::new(
                    "a",
                    Ty::pointer(Ty::builtin(BuiltinId::Int)),
                )])),
            ))
            .unwrap();
        let bytes = store.encode(Abi::X64Gcc).unwrap();

        let mut cases = vec![
            edit_json(&bytes, |v| v["version"] = 0.into()),
            edit_json(&bytes, |v| v["version"] = 2.into()),
            edit_json(&bytes, |v| v["extra"] = 1.into()),
            edit_json(&bytes, |v| v["records"][0]["extra"] = true.into()),
            edit_json(&bytes, |v| {
                v["records"][0]["kind"]["struct"]["fields"][0]["ty"]["pointer"]["extra"] = 1.into()
            }),
            edit_json(&bytes, |v| {
                v.as_object_mut().unwrap().remove("next_id");
            }),
            edit_json(&bytes, |v| {
                v["records"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("conflict_base");
            }),
            edit_json(&bytes, |v| {
                v["records"][0].as_object_mut().unwrap().remove("origin");
            }),
            edit_json(&bytes, |v| {
                v["records"][0]["kind"]["struct"]
                    .as_object_mut()
                    .unwrap()
                    .remove("align_floor");
            }),
            edit_json(&bytes, |v| {
                v["records"][0]["kind"]["struct"]["fields"][0]["ty"] =
                    serde_json::json!({"ref": {"builtin": "not_a_builtin"}});
            }),
            edit_json(&bytes, |v| v["records"][0]["id"] = "1".into()),
            edit_json(&bytes, |v| v["records"][0]["revision"] = 1.5.into()),
            edit_json(&bytes, |v| {
                v["records"][0]["kind"]["struct"]["packing"] = "bogus".into();
            }),
            edit_json(&bytes, |v| {
                v["records"][0]["kind"]["struct"]["alignment"] = "bogus".into();
            }),
            edit_json(&bytes, |v| {
                v["records"][0]["kind"] = serde_json::json!({"opaque": "class"});
            }),
            b"\xff\xfe".to_vec(),
        ];

        // Trailing bytes.
        let mut trailing = bytes.clone();
        trailing.extend_from_slice(b" {}");
        cases.push(trailing);

        // Duplicate top-level key.
        cases.push(
            br#"{"version":1,"version":1,"next_id":1,"next_category":1,"categories":[],"records":[]}"#
                .to_vec(),
        );
        // Zero next_id / next_category on empty store.
        cases.push(
            br#"{"version":1,"next_id":0,"next_category":1,"categories":[],"records":[]}"#.to_vec(),
        );
        cases.push(
            br#"{"version":1,"next_id":1,"next_category":0,"categories":[],"records":[]}"#.to_vec(),
        );

        for bad in cases {
            assert!(
                TypeStore::decode(&bad, Abi::X64Gcc).is_err(),
                "must reject {}",
                String::from_utf8_lossy(&bad)
            );
        }
    }

    #[test]
    fn rejects_invalid_ids_references_counts_and_layouts() {
        let mut store = TypeStore::new();
        let cat = store.add_category(CategoryId::ROOT, "c").unwrap();
        let mut rec = TypeRecord::new("A", Kind::Opaque(OpaqueTag::Struct));
        rec.category = cat;
        store.insert(rec).unwrap();
        let bytes = store.encode(Abi::X64Gcc).unwrap();

        let bad_cases = [
            // Duplicate record ID.
            edit_json(&bytes, |v| {
                let first = v["records"][0].clone();
                v["records"].as_array_mut().unwrap().push(first);
            }),
            // Duplicate category ID.
            edit_json(&bytes, |v| {
                let first = v["categories"][0].clone();
                v["categories"].as_array_mut().unwrap().push(first);
            }),
            // ID out of bounds / zero.
            edit_json(&bytes, |v| v["records"][0]["id"] = 0.into()),
            edit_json(&bytes, |v| v["records"][0]["id"] = 2.into()),
            edit_json(&bytes, |v| v["categories"][0]["id"] = 0.into()),
            edit_json(&bytes, |v| v["categories"][0]["id"] = 2.into()),
            // Orphan / cyclic category.
            edit_json(&bytes, |v| v["categories"][0]["parent"] = 99.into()),
            edit_json(&bytes, |v| v["categories"][0]["parent"] = 1.into()),
            // Duplicate record name in same category.
            edit_json(&bytes, |v| {
                v["next_id"] = 3.into();
                let mut dup = v["records"][0].clone();
                dup["id"] = 2.into();
                v["records"].as_array_mut().unwrap().push(dup);
            }),
            // Duplicate category name under same parent.
            edit_json(&bytes, |v| {
                v["next_category"] = 3.into();
                let mut dup = v["categories"][0].clone();
                dup["id"] = 2.into();
                v["categories"].as_array_mut().unwrap().push(dup);
            }),
            // Invalid conflict_base provenance.
            edit_json(&bytes, |v| {
                v["records"][0]["conflict_base"] = "Other".into()
            }),
            // Dangling user reference.
            edit_json(&bytes, |v| {
                v["records"][0]["kind"] = serde_json::json!({
                    "typedef": { "ty": { "ref": { "user": 999 } }, "align": null }
                });
            }),
            // By-value cycle.
            edit_json(&bytes, |v| {
                v["records"][0]["kind"] = serde_json::json!({
                    "struct": {
                        "packing": "default",
                        "alignment": "default",
                        "size": 0,
                        "align_floor": 1,
                        "fields": [{
                            "name": "self_val",
                            "ty": { "ref": { "user": 1 } },
                            "offset": 0,
                            "bits": null,
                            "align": null,
                            "comment": ""
                        }]
                    }
                });
            }),
            // Wrong computed struct size when size != 0.
            edit_json(&bytes, |v| {
                v["records"][0]["kind"] = serde_json::json!({
                    "struct": {
                        "packing": "default",
                        "alignment": "default",
                        "size": 99,
                        "align_floor": 1,
                        "fields": [{
                            "name": "x",
                            "ty": { "ref": { "builtin": "int" } },
                            "offset": 0,
                            "bits": null,
                            "align": null,
                            "comment": ""
                        }]
                    }
                });
            }),
            // Oversized comment string.
            edit_json(&bytes, |v| {
                v["records"][0]["comment"] = "x".repeat(MAX_COMMENT + 1).into();
            }),
            // Oversized type name string.
            edit_json(&bytes, |v| {
                v["records"][0]["name"] = "x".repeat(MAX_TYPE_NAME + 1).into();
            }),
            // Excess categories.
            edit_json(&bytes, |v| {
                let cats: Vec<_> = (1..=MAX_CATEGORIES + 1)
                    .map(|i| serde_json::json!({"id": i, "parent": 0, "name": format!("c{i}")}))
                    .collect();
                v["next_category"] = (MAX_CATEGORIES + 2).into();
                v["categories"] = cats.into();
            }),
        ];
        for bad in bad_cases {
            assert!(
                TypeStore::decode(&bad, Abi::X64Gcc).is_err(),
                "must reject {}",
                String::from_utf8_lossy(&bad)
            );
        }
    }

    #[test]
    fn enforces_record_field_enum_param_and_byte_limits() {
        // Excess records (> MAX_TYPE_RECORDS).
        let records: Vec<_> = (1..=MAX_TYPE_RECORDS + 1)
            .map(|i| {
                serde_json::json!({
                    "id": i,
                    "name": format!("T{i}"),
                    "conflict_base": null,
                    "category": 0,
                    "revision": 0,
                    "origin": "user",
                    "comment": "",
                    "kind": {"opaque": "unknown"}
                })
            })
            .collect();
        let too_many_records = serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "next_id": MAX_TYPE_RECORDS + 2,
            "next_category": 1,
            "categories": [],
            "records": records
        }))
        .unwrap();
        assert!(too_many_records.len() < MAX_STORE_BYTES);
        assert!(TypeStore::decode(&too_many_records, Abi::X64Gcc).is_err());

        // Excess fields (> MAX_FIELDS).
        let fields: Vec<_> = (0..=MAX_FIELDS)
            .map(|i| {
                serde_json::json!({
                    "name": format!("f{i}"),
                    "ty": {"ref": {"builtin": "char"}},
                    "offset": 0,
                    "bits": null,
                    "align": null,
                    "comment": ""
                })
            })
            .collect();
        let too_many_fields = serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "next_id": 2,
            "next_category": 1,
            "categories": [],
            "records": [{
                "id": 1,
                "name": "Big",
                "conflict_base": null,
                "category": 0,
                "revision": 0,
                "origin": "user",
                "comment": "",
                "kind": {
                    "struct": {
                        "packing": "default",
                        "alignment": "default",
                        "size": 0,
                        "align_floor": 1,
                        "fields": fields
                    }
                }
            }]
        }))
        .unwrap();
        assert!(TypeStore::decode(&too_many_fields, Abi::X64Gcc).is_err());

        // Excess enum values (> MAX_ENUM_VALUES).
        let values: Vec<_> = (0..=MAX_ENUM_VALUES)
            .map(|i| serde_json::json!({"name": format!("E{i}"), "value": i}))
            .collect();
        let too_many_values = serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "next_id": 2,
            "next_category": 1,
            "categories": [],
            "records": [{
                "id": 1,
                "name": "BigEnum",
                "conflict_base": null,
                "category": 0,
                "revision": 0,
                "origin": "user",
                "comment": "",
                "kind": {"enum": {"size": 4, "signed": false, "values": values}}
            }]
        }))
        .unwrap();
        assert!(TypeStore::decode(&too_many_values, Abi::X64Gcc).is_err());

        // Excess function parameters (> MAX_FUNCTION_PARAMETERS).
        let params: Vec<_> = (0..=MAX_FUNCTION_PARAMETERS)
            .map(
                |i| serde_json::json!({"name": format!("p{i}"), "ty": {"ref": {"builtin": "int"}}}),
            )
            .collect();
        let too_many_params = serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "next_id": 2,
            "next_category": 1,
            "categories": [],
            "records": [{
                "id": 1,
                "name": "BigFn",
                "conflict_base": null,
                "category": 0,
                "revision": 0,
                "origin": "user",
                "comment": "",
                "kind": {
                    "function_def": {
                        "ret": {"ref": {"builtin": "void"}},
                        "params": params,
                        "varargs": false,
                        "convention": "default"
                    }
                }
            }]
        }))
        .unwrap();
        assert!(TypeStore::decode(&too_many_params, Abi::X64Gcc).is_err());

        // Decode rejects byte length > MAX_STORE_BYTES.
        let oversized = vec![b' '; MAX_STORE_BYTES + 1];
        assert!(
            TypeStore::decode(&oversized, Abi::X64Gcc)
                .unwrap_err()
                .contains("8388608")
        );

        // Encode rejects a valid store whose serialized JSON exceeds MAX_STORE_BYTES.
        let mut huge = TypeStore::new();
        let comment = "a".repeat(MAX_COMMENT);
        for i in 0..9_000 {
            let mut rec = TypeRecord::new(&format!("T{i}"), Kind::Opaque(OpaqueTag::Unknown));
            rec.comment = comment.clone();
            huge.insert(rec).unwrap();
        }
        assert!(huge.encode(Abi::X64Gcc).unwrap_err().contains("8388608"));
    }

    #[test]
    fn deepest_legal_ty_round_trips_and_excess_depth_is_rejected() {
        let mut ty = Ty::builtin(BuiltinId::Int);
        // Alternating pointer/function builds the deepest JSON nesting per Ty depth.
        for _ in 0..7 {
            ty = Ty::pointer(Ty::Function(Box::new(FunctionShape {
                ret: Ty::builtin(BuiltinId::Void),
                params: vec![Param {
                    name: String::new(),
                    ty,
                }],
                varargs: false,
                convention: Convention::Default,
            })));
        }
        ty = Ty::pointer(ty);
        let mut store = TypeStore::new();
        store
            .insert(TypeRecord::new("Deep", Kind::typedef(ty)))
            .expect("insert deepest legal");
        let bytes = store.encode(Abi::X64Gcc).expect("encode deep");
        let decoded = TypeStore::decode(&bytes, Abi::X64Gcc).expect("decode deep");
        assert_stores_match(&store, &decoded);

        // One pointer deeper violates MAX_TY_DEPTH.
        let too_deep = edit_json(&bytes, |v| {
            let inner = v["records"][0]["kind"]["typedef"]["ty"].clone();
            v["records"][0]["kind"]["typedef"]["ty"] = serde_json::json!({
                "pointer": { "to": inner, "size": null }
            });
        });
        assert!(TypeStore::decode(&too_deep, Abi::X64Gcc).is_err());

        // Hostile deeply nested JSON beyond serde_json's recursion limit.
        let mut hostile = Vec::new();
        hostile.extend(std::iter::repeat_n(b'[', 200));
        hostile.extend(std::iter::repeat_n(b']', 200));
        assert!(TypeStore::decode(&hostile, Abi::X64Gcc).is_err());
    }

    #[test]
    fn unsorted_valid_ids_decode_and_encode_canonically() {
        let raw = br#"{
            "version": 1,
            "next_id": 10,
            "next_category": 10,
            "categories": [
                {"id": 5, "parent": 2, "name": "child"},
                {"id": 2, "parent": 0, "name": "parent"}
            ],
            "records": [
                {"id": 8, "name": "B", "conflict_base": null, "category": 5, "revision": 0, "origin": "user", "comment": "", "kind": {"opaque": "union"}},
                {"id": 3, "name": "A", "conflict_base": null, "category": 2, "revision": 0, "origin": "user", "comment": "", "kind": {"typedef": {"ty": {"ref": {"user": 8}}, "align": null}}}
            ]
        }"#;
        let decoded = TypeStore::decode(raw, Abi::X64Gcc).expect("decode unsorted");
        let reencoded = decoded.encode(Abi::X64Gcc).expect("reencode");
        let v: serde_json::Value = serde_json::from_slice(&reencoded).unwrap();
        assert_eq!(v["categories"][0]["id"], 2);
        assert_eq!(v["categories"][1]["id"], 5);
        assert_eq!(v["records"][0]["id"], 3);
        assert_eq!(v["records"][1]["id"], 8);
    }
}
