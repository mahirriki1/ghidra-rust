//! Validation, hostile-input, hashing and conflict tests. Layout values are
//! checked against compilers in `tests/type_layouts.rs`, not here.

use super::conflict::*;
use super::*;

fn org() -> &'static DataOrganization {
    Abi::X64Gcc.organization()
}

fn b(id: BuiltinId) -> Ty {
    Ty::builtin(id)
}

fn st(fields: Vec<Field>) -> Kind {
    Kind::Struct(Composite::packed(fields))
}

fn store_with(records: Vec<(&str, Kind)>) -> (TypeStore, Vec<TypeId>) {
    let mut store = TypeStore::new();
    let ids = records
        .into_iter()
        .map(|(name, kind)| store.insert(TypeRecord::new(name, kind)).expect("insert"))
        .collect();
    (store, ids)
}

fn invalid(kind: Kind) -> String {
    let (store, _) = store_with(vec![("t", kind)]);
    store.validate(org()).expect_err("record must be rejected")
}

#[test]
fn identities_are_never_reused() {
    let (mut store, ids) = store_with(vec![("a", Kind::Opaque), ("b", Kind::Opaque)]);
    store.remove(ids[1]).expect("removed");
    let c = store
        .insert(TypeRecord::new("c", Kind::Opaque))
        .expect("insert");
    assert!(c > ids[1]);
    assert!(
        store.insert(TypeRecord::new("a", Kind::Opaque)).is_err(),
        "names are unique per category"
    );
    let folder = store
        .add_category(CategoryId::ROOT, "net")
        .expect("category");
    let mut a = TypeRecord::new("a", Kind::Opaque);
    a.category = folder;
    store.insert(a).expect("same name in another category");
}

#[test]
fn names_must_be_c_identifiers_and_not_builtins() {
    let mut store = TypeStore::new();
    for bad in [
        "",
        "1x",
        "int",
        "struct",
        "uint8_t",
        "a-b",
        &"x".repeat(MAX_TYPE_NAME + 1),
    ] {
        assert!(
            store.insert(TypeRecord::new(bad, Kind::Opaque)).is_err(),
            "{bad:?}"
        );
    }
    store
        .insert(TypeRecord::new(&"x".repeat(MAX_TYPE_NAME), Kind::Opaque))
        .expect("longest name");
    let dup = st(vec![
        Field::new("a", b(BuiltinId::Int)),
        Field::new("a", b(BuiltinId::Int)),
    ]);
    assert!(store.insert(TypeRecord::new("dup", dup)).is_err());
}

#[test]
fn incomplete_and_empty_types_never_lay_out() {
    assert!(invalid(st(vec![])).contains("empty"));
    assert!(invalid(st(vec![Field::bitfield("", b(BuiltinId::Int), 0)])).contains("empty"));
    assert!(invalid(st(vec![Field::new("v", b(BuiltinId::Void))])).contains("void"));
    let (store, ids) = store_with(vec![
        ("fwd", Kind::Opaque),
        (
            "holder",
            st(vec![Field::new("p", Ty::pointer(Ty::user(TypeId(1))))]),
        ),
        ("by_value", st(vec![Field::new("v", Ty::user(TypeId(1)))])),
    ]);
    assert_eq!(ids[0], TypeId(1));
    let err = store.validate(org()).expect_err("opaque by value");
    assert!(err.starts_with("by_value"), "{err}");
    let mut layouts = store.layouts(org());
    assert!(
        layouts.record(TypeRef::User(ids[1])).is_ok(),
        "opaque behind a pointer is fine"
    );
}

#[test]
fn typedefs_may_name_incomplete_types_but_not_cycles() {
    let (store, _) = store_with(vec![("VOID", Kind::Typedef(b(BuiltinId::Void)))]);
    store.validate(org()).expect("typedef void is valid C");
    let (store, _) = store_with(vec![
        ("A", Kind::Typedef(Ty::user(TypeId(2)))),
        ("B", Kind::Typedef(Ty::user(TypeId(1)))),
    ]);
    assert!(store.validate(org()).expect_err("cycle").contains("itself"));
}

#[test]
fn by_value_cycles_are_rejected_and_pointer_cycles_allowed() {
    let (store, _) = store_with(vec![
        ("a", st(vec![Field::new("x", Ty::user(TypeId(2)))])),
        (
            "b",
            st(vec![Field::new("y", Ty::array(Ty::user(TypeId(1)), 2))]),
        ),
    ]);
    assert!(store.validate(org()).expect_err("cycle").contains("itself"));
    let (store, _) = store_with(vec![
        (
            "a",
            st(vec![Field::new("next", Ty::pointer(Ty::user(TypeId(2))))]),
        ),
        (
            "b",
            st(vec![Field::new("prev", Ty::pointer(Ty::user(TypeId(1))))]),
        ),
    ]);
    store.validate(org()).expect("pointer cycle");
}

#[test]
fn deep_by_value_chains_fail_without_exhausting_the_stack() {
    let mut store = TypeStore::new();
    let mut previous = b(BuiltinId::Int);
    for i in 0..MAX_TYPE_RECORDS {
        let id = store
            .insert(TypeRecord::new(
                &format!("n{i}"),
                st(vec![Field::new("v", previous)]),
            ))
            .expect("insert");
        previous = Ty::user(id);
    }
    assert!(
        store.insert(TypeRecord::new("over", Kind::Opaque)).is_err(),
        "record limit"
    );
    let start = std::time::Instant::now();
    // A 256 KiB stack is far below every platform's thread default.
    let err = std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(move || store.validate(Abi::X86Windows.organization()))
        .expect("thread")
        .join()
        .expect("no stack overflow")
        .expect_err("too deep");
    assert!(err.contains("nest"), "{err}");
    assert!(start.elapsed() < std::time::Duration::from_secs(20));
}

#[test]
fn hostile_type_expressions_are_bounded() {
    let mut deep = b(BuiltinId::Char);
    for _ in 0..MAX_TY_DEPTH {
        deep = Ty::pointer(deep);
    }
    let mut store = TypeStore::new();
    assert!(
        store
            .insert(TypeRecord::new("deep", Kind::Typedef(deep)))
            .is_err()
    );
    // A narrow but bushy function-pointer tree exceeds the node budget.
    let mut bushy = b(BuiltinId::Int);
    for _ in 0..3 {
        bushy = Ty::pointer(Ty::Function(Box::new(FunctionShape {
            ret: b(BuiltinId::Void),
            params: (0..MAX_FUNCTION_PARAMETERS)
                .map(|_| Param {
                    name: String::new(),
                    ty: bushy.clone(),
                })
                .collect(),
            varargs: false,
            convention: Convention::Default,
        })));
    }
    assert!(
        store
            .insert(TypeRecord::new("bushy", Kind::Typedef(bushy)))
            .is_err()
    );
    assert!(
        store
            .insert(TypeRecord::new(
                "fn_value",
                Kind::Typedef(Ty::Function(Box::new(FunctionShape {
                    ret: b(BuiltinId::Void),
                    params: vec![],
                    varargs: false,
                    convention: Convention::Default,
                })))
            ))
            .is_err()
    );
    assert!(invalid(Kind::Typedef(Ty::array(b(BuiltinId::Int64), u32::MAX))).contains("limit"));
    assert!(
        invalid(Kind::Typedef(Ty::array(
            Ty::array(b(BuiltinId::Char), 1 << 20),
            17
        )))
        .contains("limit")
    );
    let too_many = (0..=MAX_FIELDS)
        .map(|i| Field::new(&format!("f{i}"), b(BuiltinId::Int)))
        .collect();
    assert!(store.insert(TypeRecord::new("wide", st(too_many))).is_err());
}

#[test]
fn widest_struct_lays_out_quickly() {
    let fields = (0..MAX_FIELDS)
        .map(|i| {
            if i % 3 == 0 {
                Field::bitfield(&format!("f{i}"), b(BuiltinId::UInt), 5)
            } else {
                Field::new(&format!("f{i}"), b(BuiltinId::Short))
            }
        })
        .collect();
    let (store, ids) = store_with(vec![("wide", st(fields))]);
    let start = std::time::Instant::now();
    for abi in Abi::ALL {
        let mut layouts = store.layouts(abi.organization());
        layouts.record(TypeRef::User(ids[0])).expect("layout");
    }
    eprintln!(
        "7 layouts of a {MAX_FIELDS}-field struct: {:?}",
        start.elapsed()
    );
}

#[test]
fn bitfields_need_integer_bases_that_fit() {
    assert!(invalid(st(vec![Field::bitfield("f", b(BuiltinId::Float), 3)])).contains("integer"));
    assert!(invalid(st(vec![Field::bitfield("f", b(BuiltinId::Short), 17)])).contains("wider"));
    assert!(invalid(st(vec![Field::bitfield("f", b(BuiltinId::Bool), 2)])).contains("bool"));
    let mut store = TypeStore::new();
    let named_zero = st(vec![
        Field::bitfield("z", b(BuiltinId::Int), 0),
        Field::new("a", b(BuiltinId::Int)),
    ]);
    assert!(
        store.insert(TypeRecord::new("t", named_zero)).is_err(),
        "`:0` must be unnamed"
    );
    let flexible_union = Kind::Union(Composite::packed(vec![Field::new(
        "d",
        Ty::array(b(BuiltinId::Int), 0),
    )]));
    assert!(store.insert(TypeRecord::new("u", flexible_union)).is_err());
}

#[test]
fn explicit_layouts_are_checked() {
    let explicit = |size, fields: Vec<(u32, Field)>| {
        Kind::Struct(Composite {
            packing: Packing::Disabled,
            alignment: Alignment::Default,
            size,
            fields: fields
                .into_iter()
                .map(|(offset, field)| Field { offset, ..field })
                .collect(),
        })
    };
    let int = |n| Field::new(n, b(BuiltinId::Int));
    let (store, ids) = store_with(vec![(
        "ok",
        explicit(
            9,
            vec![
                (1, int("a")),
                (5, Field::bitfield("b", b(BuiltinId::Int), 3)),
            ],
        ),
    )]);
    store.validate(org()).expect("packed-by-hand layout");
    let layout = store
        .layouts(org())
        .record(TypeRef::User(ids[0]))
        .expect("layout");
    assert_eq!(layout.layout, Layout { size: 9, align: 1 });
    assert!(invalid(explicit(4, vec![(1, int("a"))])).contains("past the end"));
    assert!(invalid(explicit(8, vec![(0, int("a")), (2, int("b"))])).contains("overlaps"));
    let union = Kind::Union(Composite {
        packing: Packing::Disabled,
        alignment: Alignment::Default,
        size: 8,
        fields: vec![Field {
            offset: 4,
            ..int("a")
        }],
    });
    assert!(invalid(union).contains("offset 0"));
    let mut sized = Composite::packed(vec![int("a")]);
    sized.size = 8;
    assert!(invalid(Kind::Struct(sized)).contains("declared"));
}

#[test]
fn enums_are_checked() {
    let e = |size, signed, value| Kind::Enum {
        size,
        signed,
        values: vec![EnumValue {
            name: "V".into(),
            value,
        }],
    };
    let mut store = TypeStore::new();
    store
        .insert(TypeRecord::new("ok", e(1, true, -128)))
        .expect("fits");
    store
        .insert(TypeRecord::new("ok8", e(8, false, -1)))
        .expect("u64 bit pattern");
    for (name, kind) in [
        ("a", e(1, true, 128)),
        ("b", e(2, false, -1)),
        ("c", e(3, false, 0)),
    ] {
        assert!(store.insert(TypeRecord::new(name, kind)).is_err(), "{name}");
    }
}

#[test]
fn function_shapes_need_complete_types() {
    let shape = |ret, params: Vec<Ty>| {
        Kind::FunctionDef(FunctionShape {
            ret,
            params: params
                .into_iter()
                .map(|ty| Param {
                    name: String::new(),
                    ty,
                })
                .collect(),
            varargs: false,
            convention: Convention::Stdcall,
        })
    };
    let (store, _) = store_with(vec![(
        "f",
        shape(b(BuiltinId::Void), vec![Ty::pointer(b(BuiltinId::Void))]),
    )]);
    store
        .validate(org())
        .expect("void return, pointer parameter");
    assert!(invalid(shape(b(BuiltinId::Int), vec![b(BuiltinId::Void)])).contains("void"));
    let mut store = TypeStore::new();
    assert!(
        store
            .insert(TypeRecord::new(
                "g",
                shape(Ty::array(b(BuiltinId::Int), 2), vec![])
            ))
            .is_err()
    );
    // A struct may take itself by value through a function pointer.
    let (store, _) = store_with(vec![(
        "s",
        st(vec![Field::new(
            "cb",
            Ty::pointer(Ty::Function(Box::new(FunctionShape {
                ret: b(BuiltinId::Void),
                params: vec![Param {
                    name: "self".into(),
                    ty: Ty::user(TypeId(1)),
                }],
                varargs: false,
                convention: Convention::Default,
            }))),
        )]),
    )]);
    store.validate(org()).expect("self by value in a callback");
}

#[test]
fn archive_references_need_a_source() {
    let archive = TypeRef::Archive(ArchiveRef { slot: 0, key: 7 });
    let err = invalid(st(vec![Field::new("p", Ty::pointer(Ty::Ref(archive)))]));
    assert!(err.contains("archive"), "{err}");
}

fn hashes(store: &TypeStore) -> BTreeMap<TypeId, [u8; 32]> {
    store.content_hashes().expect("hashes")
}

fn shape_pair() -> (TypeStore, Vec<TypeId>) {
    store_with(vec![
        (
            "shape",
            st(vec![
                Field::new("kind", b(BuiltinId::Int)),
                Field::new("next", Ty::pointer(Ty::user(TypeId(1)))),
                Field::new("owner", Ty::pointer(Ty::user(TypeId(2)))),
            ]),
        ),
        (
            "owner",
            st(vec![Field::new("first", Ty::pointer(Ty::user(TypeId(1))))]),
        ),
        (
            "user",
            st(vec![Field::new("s", Ty::pointer(Ty::user(TypeId(1))))]),
        ),
    ])
}

#[test]
fn content_hashes_follow_content_through_pointers_and_cycles() {
    let (store, ids) = shape_pair();
    let before = hashes(&store);
    assert_eq!(before, hashes(&shape_pair().0), "deterministic");
    assert_eq!(
        before.values().collect::<BTreeSet<_>>().len(),
        3,
        "distinct records differ"
    );

    let mut edited = store.clone();
    let mut owner = edited.get(ids[1]).expect("owner").clone();
    owner.comment = "documentation only".into();
    owner.category = edited
        .add_category(CategoryId::ROOT, "moved")
        .expect("category");
    edited.replace(owner.clone()).expect("replace");
    assert_eq!(
        hashes(&edited),
        before,
        "comments, categories and revisions are not content"
    );

    // Editing a type in a pointer cycle changes every type that can reach it.
    let Kind::Struct(c) = &mut owner.kind else {
        unreachable!()
    };
    c.fields[0].name = "head".into();
    edited.replace(owner).expect("replace");
    let after = hashes(&edited);
    for id in &ids {
        assert_ne!(before[id], after[id], "{id:?}");
    }

    // Packed members' stored offsets are not content.
    let mut shape = store.get(ids[0]).expect("shape").clone();
    let Kind::Struct(c) = &mut shape.kind else {
        unreachable!()
    };
    c.fields[1].offset = 99;
    let mut moved = store.clone();
    moved.replace(shape).expect("replace");
    assert_eq!(hashes(&moved), before);
}

#[test]
fn equivalence_ignores_identity_and_conflict_suffixes() {
    let (a, ids_a) = shape_pair();
    let (mut b_store, ids_b) = store_with(vec![("filler", Kind::Opaque)]);
    // Same graph, other identities and a conflict-renamed root.
    let base = ids_b[0].0;
    let r = |n: u32| Ty::user(TypeId(base + n));
    for (name, kind) in [
        (
            "shape_conflict2",
            st(vec![
                Field::new("kind", b(BuiltinId::Int)),
                Field::new("next", Ty::pointer(r(1))),
                Field::new("owner", Ty::pointer(r(2))),
            ]),
        ),
        ("owner", st(vec![Field::new("first", Ty::pointer(r(1)))])),
    ] {
        b_store.insert(TypeRecord::new(name, kind)).expect("insert");
    }
    let (ra, rb) = (TypeRef::User(ids_a[0]), TypeRef::User(TypeId(base + 1)));
    assert!(equivalent(ra, &a, rb, &b_store));
    assert_eq!(
        resolve(ConflictPolicy::RenameAndAdd, rb, &b_store, ra, &a),
        ConflictResult::UseExisting
    );
    let mut changed = b_store.clone();
    let mut owner = changed.get(TypeId(base + 2)).expect("owner").clone();
    owner.kind = st(vec![Field::new("first", Ty::pointer(b(BuiltinId::Void)))]);
    changed.replace(owner).expect("replace");
    assert!(
        !equivalent(ra, &a, rb, &changed),
        "a difference behind a pointer counts"
    );
}

#[test]
fn replace_empty_policy_prefers_definitions() {
    let (store, ids) = store_with(vec![
        ("fwd", Kind::Opaque),
        ("def", st(vec![Field::new("a", b(BuiltinId::Int))])),
        ("other", st(vec![Field::new("b", b(BuiltinId::Int))])),
        ("alias", Kind::Typedef(b(BuiltinId::Int))),
    ]);
    let r = |i: usize| TypeRef::User(ids[i]);
    let policy = ConflictPolicy::ReplaceEmptyOrRenameAndAdd;
    assert_eq!(
        resolve(policy, r(1), &store, r(0), &store),
        ConflictResult::ReplaceExisting
    );
    assert_eq!(
        resolve(policy, r(0), &store, r(1), &store),
        ConflictResult::UseExisting
    );
    assert_eq!(
        resolve(policy, r(2), &store, r(1), &store),
        ConflictResult::RenameAndAdd
    );
    assert_eq!(
        resolve(policy, r(3), &store, r(0), &store),
        ConflictResult::RenameAndAdd
    );
}

#[test]
fn conflict_names_are_valid_identifiers() {
    assert_eq!(base_name("shape_conflict2"), "shape");
    assert_eq!(base_name("shape_conflict1"), "shape_conflict1");
    assert_eq!(base_name("shape_conflict02"), "shape_conflict02");
    assert_eq!(base_name("_conflict3"), "_conflict3");
    let mut names = ConflictNames::default();
    let taken: BTreeSet<String> = ["shape", "shape_conflict2", "shape_conflict3"]
        .map(String::from)
        .into();
    assert_eq!(
        names.assign("other", |n| taken.contains(n)).expect("free"),
        "other"
    );
    assert_eq!(
        names.assign("shape", |n| taken.contains(n)).expect("next"),
        "shape_conflict4"
    );
    assert_eq!(
        names
            .assign("shape_conflict2", |n| taken.contains(n))
            .expect("next"),
        "shape_conflict5"
    );
    let long = "x".repeat(MAX_TYPE_NAME);
    let renamed = names.assign(&long, |n| n == long).expect("renamed");
    assert_eq!(renamed.len(), MAX_TYPE_NAME);
    let mut store = TypeStore::new();
    store
        .insert(TypeRecord::new(&renamed, Kind::Opaque))
        .expect("still a valid type name");
}
