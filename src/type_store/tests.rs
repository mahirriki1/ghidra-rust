//! Validation, hostile-input, hashing and conflict tests. Layout values are
//! checked against compilers in `tests/type_layouts.rs`, not here.

use std::collections::BTreeMap as Map;

use super::conflict::*;
use super::*;

const ABI: Abi = Abi::X64Gcc;

fn b(id: BuiltinId) -> Ty {
    Ty::builtin(id)
}

fn int() -> Ty {
    b(BuiltinId::Int)
}

fn st(fields: Vec<Field>) -> Kind {
    Kind::Struct(Composite::packed(fields))
}

fn un(fields: Vec<Field>) -> Kind {
    Kind::Union(Composite::packed(fields))
}

fn opaque() -> Kind {
    Kind::Opaque(OpaqueTag::Struct)
}

fn shape(ret: Ty, params: Vec<Ty>) -> FunctionShape {
    FunctionShape {
        ret,
        params: params
            .into_iter()
            .enumerate()
            .map(|(i, ty)| Param {
                name: format!("p{i}"),
                ty,
            })
            .collect(),
        varargs: false,
        convention: Convention::Default,
    }
}

fn callback(ret: Ty, params: Vec<Ty>) -> Ty {
    Ty::pointer(Ty::Function(Box::new(shape(ret, params))))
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
    store.validate(ABI).expect_err("record must be rejected")
}

/// The last record of a store must be rejected by validation and by a
/// standalone layout request.
fn last_rejected(records: Vec<(&str, Kind)>) -> String {
    let (store, ids) = store_with(records);
    let err = store.validate(ABI).expect_err("store must be rejected");
    let standalone = store
        .layouts(ABI)
        .check(TypeRef::User(*ids.last().expect("record")))
        .expect_err("record must be rejected on its own");
    assert!(!standalone.is_empty());
    err
}

#[test]
fn identities_are_never_reused() {
    let (mut store, ids) = store_with(vec![("a", opaque()), ("b", opaque())]);
    store.remove(ids[1]).expect("removed");
    let c = store
        .insert(TypeRecord::new("c", opaque()))
        .expect("insert");
    assert!(c > ids[1]);
    assert!(
        store.insert(TypeRecord::new("a", opaque())).is_err(),
        "names are unique per category"
    );
    let folder = store
        .add_category(CategoryId::ROOT, "net")
        .expect("category");
    let mut a = TypeRecord::new("a", opaque());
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
            store.insert(TypeRecord::new(bad, opaque())).is_err(),
            "{bad:?}"
        );
    }
    store
        .insert(TypeRecord::new(&"x".repeat(MAX_TYPE_NAME), opaque()))
        .expect("longest name");
    let dup = st(vec![Field::new("a", int()), Field::new("a", int())]);
    assert!(store.insert(TypeRecord::new("dup", dup)).is_err());
}

#[test]
fn incomplete_and_empty_types_never_lay_out() {
    assert!(invalid(st(vec![])).contains("empty"));
    assert!(invalid(st(vec![Field::bitfield("", int(), 0)])).contains("empty"));
    assert!(invalid(st(vec![Field::new("v", b(BuiltinId::Void))])).contains("void"));
    let (store, ids) = store_with(vec![
        ("fwd", opaque()),
        (
            "holder",
            st(vec![Field::new("p", Ty::pointer(Ty::user(TypeId(1))))]),
        ),
        ("by_value", st(vec![Field::new("v", Ty::user(TypeId(1)))])),
    ]);
    assert_eq!(ids[0], TypeId(1));
    let err = store.validate(ABI).expect_err("opaque by value");
    assert!(err.starts_with("by_value"), "{err}");
    let mut layouts = store.layouts(ABI);
    assert!(
        layouts.record(TypeRef::User(ids[1])).is_ok(),
        "opaque behind a pointer is fine"
    );
    assert!(layouts.record(TypeRef::User(ids[0])).is_err());
}

#[test]
fn typedefs_may_name_incomplete_types_but_not_cycles() {
    let (store, _) = store_with(vec![("VOID", Kind::typedef(b(BuiltinId::Void)))]);
    store.validate(ABI).expect("typedef void is valid C");
    let (store, _) = store_with(vec![
        ("A", Kind::typedef(Ty::user(TypeId(2)))),
        ("B", Kind::typedef(Ty::user(TypeId(1)))),
    ]);
    assert!(store.validate(ABI).expect_err("cycle").contains("itself"));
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
    assert!(store.validate(ABI).expect_err("cycle").contains("itself"));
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
    store.validate(ABI).expect("pointer cycle");
}

#[test]
fn deep_by_value_chains_fail_without_exhausting_the_stack() {
    let mut store = TypeStore::new();
    let mut previous = int();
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
        store.insert(TypeRecord::new("over", opaque())).is_err(),
        "record limit"
    );
    let start = std::time::Instant::now();
    // A 256 KiB stack is far below every platform's thread default.
    let err = std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(move || store.validate(Abi::X86Windows))
        .expect("thread")
        .join()
        .expect("no stack overflow")
        .expect_err("too deep");
    assert!(err.contains("nest"), "{err}");
    assert!(start.elapsed() < std::time::Duration::from_secs(20));
}

/// `count` records, root first: record i holds record i + 1 by value
/// through 15 one-element arrays; the last holds an int.
fn forward_chain(count: usize) -> TypeStore {
    let mut store = TypeStore::new();
    for i in 0..count {
        let mut ty = if i + 1 == count {
            int()
        } else {
            Ty::user(TypeId(i as u32 + 2))
        };
        for _ in 0..15 {
            ty = Ty::array(ty, 1);
        }
        store
            .insert(TypeRecord::new(
                &format!("c{i}"),
                st(vec![Field::new("v", ty)]),
            ))
            .expect("insert");
    }
    store
}

fn on_small_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(f)
        .expect("thread")
        .join()
        .expect("no stack overflow")
}

#[test]
fn cold_forward_chains_stop_at_the_nesting_limit_in_any_order() {
    let over = on_small_stack(|| {
        let store = forward_chain(MAX_NESTING + 1);
        let validate = store.validate(ABI);
        let root = store
            .layouts(ABI)
            .record(TypeRef::User(TypeId(1)))
            .map(|_| ());
        let mut warmed = store.layouts(ABI);
        let leaf = TypeRef::User(TypeId(MAX_NESTING as u32 + 1));
        let leaf_ok = warmed.record(leaf).is_ok();
        let warm_root = warmed.record(TypeRef::User(TypeId(1))).map(|_| ());
        (validate, root, leaf_ok, warm_root)
    });
    for err in [over.0, over.1, over.3] {
        assert!(err.expect_err("too deep").contains("nest"));
    }
    assert!(over.2, "the leaf alone is fine");
    let at_limit = on_small_stack(|| forward_chain(MAX_NESTING).validate(ABI));
    at_limit.expect("exactly the limit is valid");
}

#[test]
fn public_layout_entry_points_check_their_input() {
    let (store, ids) = store_with(vec![
        ("ok", st(vec![Field::new("a", int())])),
        (
            "dangling",
            st(vec![Field::new("p", Ty::pointer(Ty::user(TypeId(99))))]),
        ),
    ]);
    let mut layouts = store.layouts(ABI);
    let mut deep = int();
    for _ in 0..MAX_TY_DEPTH {
        deep = Ty::array(deep, 1);
    }
    for (ty, what) in [
        (Ty::array(int(), 0), "zero-count standalone array"),
        (
            Ty::Pointer {
                to: Box::new(int()),
                size: Some(0),
            },
            "zero-size pointer",
        ),
        (
            Ty::Pointer {
                to: Box::new(int()),
                size: Some(9),
            },
            "oversized pointer",
        ),
        (deep, "over-deep inline array"),
        (
            Ty::pointer(Ty::user(TypeId(99))),
            "missing behind a pointer",
        ),
        (Ty::pointer(Ty::user(ids[1])), "second hop missing"),
        (b(BuiltinId::Void), "void"),
        (Ty::Function(Box::new(shape(int(), vec![]))), "function"),
    ] {
        assert!(layouts.of(&ty).is_err(), "{what}");
        let ok = layouts
            .of(&Ty::user(ids[0]))
            .expect("a good request after a bad one");
        assert_eq!(ok, Layout { size: 4, align: 4 });
    }
    assert!(layouts.record(TypeRef::User(ids[1])).is_err());
    assert!(layouts.record(TypeRef::User(TypeId(42))).is_err());
    // Empty and invalid records arrive only through unchecked archives.
    let archive = archive_of(vec![
        (1, "empty", st(vec![])),
        (
            2,
            "bad_align",
            Kind::Struct(Composite {
                alignment: Alignment::Explicit(0),
                ..Composite::packed(vec![Field::new("a", int())])
            }),
        ),
    ]);
    let empty = TypeStore::new();
    let mut layouts = empty.layouts_with(&archive, ABI);
    for key in [1, 2] {
        assert!(layouts.of(&aref(key)).is_err(), "archive record {key}");
        assert!(
            layouts
                .record(TypeRef::Archive(ArchiveRef { slot: 0, key }))
                .is_err()
        );
    }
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
            .insert(TypeRecord::new("deep", Kind::typedef(deep)))
            .is_err()
    );
    // A narrow but bushy function-pointer tree exceeds the node budget.
    let mut bushy = int();
    for _ in 0..3 {
        bushy = callback(
            b(BuiltinId::Void),
            (0..MAX_FUNCTION_PARAMETERS)
                .map(|_| bushy.clone())
                .collect(),
        );
    }
    assert!(
        store
            .insert(TypeRecord::new("bushy", Kind::typedef(bushy)))
            .is_err()
    );
    assert!(
        store
            .insert(TypeRecord::new(
                "fn_value",
                Kind::typedef(Ty::Function(Box::new(shape(b(BuiltinId::Void), vec![]))))
            ))
            .is_err()
    );
    assert!(invalid(Kind::typedef(Ty::array(b(BuiltinId::Int64), u32::MAX))).contains("limit"));
    assert!(
        invalid(Kind::typedef(Ty::array(
            Ty::array(b(BuiltinId::Char), 1 << 20),
            17
        )))
        .contains("limit")
    );
    let too_many = (0..=MAX_FIELDS)
        .map(|i| Field::new(&format!("f{i}"), int()))
        .collect();
    assert!(store.insert(TypeRecord::new("wide", st(too_many))).is_err());
}

#[test]
fn arrays_behind_pointers_obey_the_size_limit() {
    let empty = TypeStore::new();
    let mut layouts = empty.layouts(ABI);
    assert_eq!(
        layouts.of(&int()).expect("int"),
        Layout { size: 4, align: 4 }
    );
    let cap = MAX_TYPE_SIZE / 4;
    let big = || Ty::pointer(Ty::array(int(), cap + 1));
    let too_big = |r: Result<Layout, String>| {
        let err = r.expect_err("over the size limit");
        assert!(err.contains("type size limit"), "{err}");
    };
    assert_eq!(
        layouts.of(&Ty::array(int(), cap)).expect("exactly the cap"),
        Layout {
            size: MAX_TYPE_SIZE,
            align: 4
        }
    );
    layouts
        .of(&Ty::pointer(Ty::array(int(), cap)))
        .expect("a pointer to the cap");
    too_big(layouts.of(&Ty::array(int(), cap + 1)));
    too_big(layouts.of(&big()));
    too_big(layouts.of(&Ty::pointer(Ty::array(Ty::array(int(), 2048), 2049))));
    too_big(layouts.of(&callback(b(BuiltinId::Void), vec![big()])));
    for kind in [
        st(vec![Field::new("p", big())]),
        Kind::typedef(big()),
        Kind::FunctionDef(shape(b(BuiltinId::Void), vec![big()])),
    ] {
        let err = last_rejected(vec![("t", kind)]);
        assert!(err.contains("type size limit"), "{err}");
    }
    let archive = archive_of(vec![(1, "a", st(vec![Field::new("p", big())]))]);
    let err = empty
        .layouts_with(&archive, ABI)
        .check(TypeRef::Archive(ArchiveRef { slot: 0, key: 1 }))
        .expect_err("archive record over the size limit");
    assert!(err.contains("type size limit"), "{err}");
}

#[test]
fn rejected_deep_type_expressions_drop_without_recursion() {
    // Recursive drop glue would overflow this stack many times over.
    let errors = on_small_stack(|| {
        let deep = || {
            let mut ty = int();
            for _ in 0..200_000 {
                ty = Ty::pointer(ty);
            }
            ty
        };
        let mut store = TypeStore::new();
        let ok = store
            .insert(TypeRecord::new("ok", opaque()))
            .expect("plain record");
        let mut errors = vec![
            store.insert(TypeRecord::new("t", Kind::typedef(deep()))),
            store.insert(TypeRecord::new("s", st(vec![Field::new("f", deep())]))),
            store.insert(TypeRecord::new(
                "f",
                Kind::FunctionDef(shape(b(BuiltinId::Void), vec![deep()])),
            )),
            store.insert(TypeRecord::new("ok", Kind::typedef(deep()))),
        ];
        let mut replacement = TypeRecord::new("ok", Kind::typedef(deep()));
        replacement.id = ok;
        errors.push(store.replace(replacement).map(|()| ok));
        errors
    });
    assert_eq!(errors.len(), 5);
    for e in errors {
        e.expect_err("too deep or a duplicate name");
    }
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
        let mut layouts = store.layouts(abi);
        layouts.record(TypeRef::User(ids[0])).expect("layout");
    }
    eprintln!(
        "{} layouts of a {MAX_FIELDS}-field struct: {:?}",
        Abi::ALL.len(),
        start.elapsed()
    );
}

#[test]
fn bitfields_need_integer_bases_that_fit() {
    assert!(invalid(st(vec![Field::bitfield("f", b(BuiltinId::Float), 3)])).contains("integer"));
    assert!(invalid(st(vec![Field::bitfield("f", b(BuiltinId::Short), 17)])).contains("wider"));
    assert!(invalid(st(vec![Field::bitfield("f", b(BuiltinId::Bool), 2)])).contains("bool"));
    let narrow = Kind::Enum {
        size: 1,
        signed: false,
        values: vec![],
    };
    let err = last_rejected(vec![
        ("e8", narrow),
        ("t", st(vec![Field::bitfield("f", Ty::user(TypeId(1)), 9)])),
    ]);
    assert!(err.contains("wider"), "{err}");
    let mut store = TypeStore::new();
    let named_zero = st(vec![Field::bitfield("z", int(), 0), Field::new("a", int())]);
    assert!(
        store.insert(TypeRecord::new("t", named_zero)).is_err(),
        "`:0` must be unnamed"
    );
}

#[test]
fn alignment_attributes_are_checked() {
    let mut store = TypeStore::new();
    for align in [0, 3, 8192] {
        let field = st(vec![Field::new("a", int()).aligned(align)]);
        assert!(
            store.insert(TypeRecord::new("f", field)).is_err(),
            "{align}"
        );
        let td = Kind::Typedef(Typedef {
            ty: int(),
            align: Some(align),
        });
        assert!(store.insert(TypeRecord::new("t", td)).is_err(), "{align}");
    }
    let aligned_bits = st(vec![Field::bitfield("a", int(), 3).aligned(4)]);
    assert!(store.insert(TypeRecord::new("b", aligned_bits)).is_err());
    let td = |align| {
        Kind::Typedef(Typedef {
            ty: b(BuiltinId::Void),
            align: Some(align),
        })
    };
    assert!(invalid(td(8)).contains("complete"));

    let packed = Kind::Struct(Composite {
        packing: Packing::GnuPacked,
        ..Composite::packed(vec![
            Field::new("a", b(BuiltinId::Char)),
            Field::new("b", int()),
        ])
    });
    let (store, ids) = store_with(vec![("p", packed)]);
    let gnu = store
        .layouts(ABI)
        .record(TypeRef::User(ids[0]))
        .expect("GNU");
    assert_eq!(gnu.layout, Layout { size: 5, align: 1 });
    let err = store.validate(Abi::X64Windows).expect_err("MSVC");
    assert!(err.contains("GNU packed"), "{err}");

    // An aligned typedef as a bitfield base: GCC and Clang disagree.
    let (store, _) = store_with(vec![
        (
            "u8a",
            Kind::Typedef(Typedef {
                ty: b(BuiltinId::UInt),
                align: Some(8),
            }),
        ),
        ("t", st(vec![Field::bitfield("x", Ty::user(TypeId(1)), 5)])),
    ]);
    for abi in Abi::ALL {
        let err = store.validate(abi).expect_err("aligned bitfield base");
        assert!(err.contains("not supported"), "{err}");
    }
}

#[test]
fn aligned_typedefs_keep_their_size_and_need_a_legal_stride() {
    let int16 = Kind::Typedef(Typedef {
        ty: int(),
        align: Some(16),
    });
    let (store, ids) = store_with(vec![
        ("int16", int16.clone()),
        ("holder", st(vec![Field::new("x", Ty::user(TypeId(1)))])),
        ("pointer", Kind::typedef(Ty::pointer(Ty::user(TypeId(1))))),
    ]);
    store.validate(ABI).expect("scalar and pointer uses");
    let mut layouts = store.layouts(ABI);
    let alias = layouts.record(TypeRef::User(ids[0])).expect("alias");
    assert_eq!(alias.layout, Layout { size: 4, align: 16 });
    assert_eq!(
        layouts
            .record(TypeRef::User(ids[1]))
            .expect("holder")
            .layout,
        Layout {
            size: 16,
            align: 16
        }
    );
    for array in [
        Kind::typedef(Ty::array(Ty::user(TypeId(1)), 2)),
        st(vec![Field::new("a", Ty::array(Ty::user(TypeId(1)), 2))]),
        Kind::typedef(Ty::pointer(Ty::array(Ty::user(TypeId(1)), 2))),
    ] {
        let err = last_rejected(vec![("int16", int16.clone()), ("bad", array)]);
        assert!(err.contains("cannot keep"), "{err}");
    }
}

#[test]
fn explicit_layouts_are_checked() {
    let explicit = |size, align, fields: Vec<(u32, Field)>| {
        Kind::Struct(Composite {
            packing: Packing::Disabled,
            alignment: align,
            size,
            fields: fields
                .into_iter()
                .map(|(offset, field)| Field { offset, ..field })
                .collect(),
            align_floor: 1,
        })
    };
    let field = |n| Field::new(n, int());
    let (store, ids) = store_with(vec![(
        "ok",
        explicit(
            9,
            Alignment::Default,
            vec![(1, field("a")), (5, Field::bitfield("b", int(), 3))],
        ),
    )]);
    store.validate(ABI).expect("packed-by-hand layout");
    let layout = store
        .layouts(ABI)
        .record(TypeRef::User(ids[0]))
        .expect("layout");
    assert_eq!(layout.layout, Layout { size: 9, align: 1 });
    assert_eq!(layout.members[0].expect("a").offset, 1, "offsets are kept");
    assert!(
        invalid(explicit(4, Alignment::Default, vec![(1, field("a"))])).contains("past the end")
    );
    assert!(
        invalid(explicit(
            8,
            Alignment::Default,
            vec![(0, field("a")), (2, field("b"))]
        ))
        .contains("overlaps")
    );
    let union = |size, align, offset| {
        Kind::Union(Composite {
            packing: Packing::Disabled,
            alignment: align,
            size,
            fields: vec![Field {
                offset,
                ..Field::new("c", b(BuiltinId::Char))
            }],
            align_floor: 1,
        })
    };
    assert!(invalid(union(8, Alignment::Default, 4)).contains("offset 0"));
    let mut sized = Composite::packed(vec![field("a")]);
    sized.size = 8;
    assert!(invalid(Kind::Struct(sized)).contains("declared"));

    // Explicit size and alignment must give a legal array stride, directly,
    // through an alias and in an array.
    let char_at = |o| (o, Field::new("c", b(BuiltinId::Char)));
    for bad in [
        explicit(3, Alignment::Explicit(4), vec![char_at(0)]),
        union(3, Alignment::Explicit(4), 0),
    ] {
        let err = invalid(bad.clone());
        assert!(err.contains('3') && err.contains('4'), "{err}");
        for user in [
            Kind::typedef(Ty::user(TypeId(1))),
            st(vec![Field::new("a", Ty::array(Ty::user(TypeId(1)), 2))]),
        ] {
            last_rejected(vec![("odd", bad.clone()), ("user", user)]);
        }
    }
    let (store, _) = store_with(vec![
        (
            "four",
            explicit(4, Alignment::Explicit(4), vec![char_at(0)]),
        ),
        (
            "arr",
            st(vec![Field::new("a", Ty::array(Ty::user(TypeId(1)), 2))]),
        ),
    ]);
    store.validate(ABI).expect("legal stride");

    // A stored pack floor: a power of two, only on explicit layouts, only
    // on MSVC ABIs and never above the alignment.
    let floored = |floor| {
        let mut c = Composite::packed(vec![Field::new("x", b(BuiltinId::LongLong))]);
        (c.packing, c.alignment, c.size, c.align_floor) =
            (Packing::Disabled, Alignment::Explicit(8), 8, floor);
        Kind::Struct(c)
    };
    let rejected = |kind| {
        TypeStore::new()
            .insert(TypeRecord::new("t", kind))
            .expect_err("rejected at insert")
    };
    for bad in [3, 8192] {
        assert!(rejected(floored(bad)).contains("power of two"));
    }
    let mut computed = Composite::packed(vec![field("a")]);
    computed.align_floor = 2;
    assert!(rejected(Kind::Struct(computed)).contains("pack floor"));
    let windows = Abi::X64Windows;
    let (store, ids) = store_with(vec![("n", floored(16))]);
    let err = store.validate(windows).expect_err("floor above alignment");
    assert!(err.contains("exceeds"), "{err}");
    assert!(
        store
            .layouts(windows)
            .record(TypeRef::User(ids[0]))
            .is_err()
    );
    let (store, ids) = store_with(vec![("n", floored(2))]);
    let err = store.validate(ABI).expect_err("GNU has no pack floor");
    assert!(err.contains("MSVC"), "{err}");
    assert!(store.layouts(ABI).record(TypeRef::User(ids[0])).is_err());
    for floor in [1, 2] {
        let (store, ids) = store_with(vec![("n", floored(floor))]);
        let layout = store
            .layouts(windows)
            .record(TypeRef::User(ids[0]))
            .expect("explicit layout");
        assert_eq!(layout.layout, Layout { size: 8, align: 8 });
        assert_eq!(layout.align_floor, floor, "the stored floor, exactly");
    }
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
        ("d", e(0, false, 0)),
    ] {
        assert!(store.insert(TypeRecord::new(name, kind)).is_err(), "{name}");
    }
}

#[test]
fn flexible_array_members_follow_c11() {
    let flex = |fields: Vec<Field>| st(fields);
    let data = || Field::new("data", Ty::array(int(), 0));
    let n = || Field::new("n", int());
    // Positive: a named bitfield before it, a typedef element, a pointer to
    // a flexible struct, a union holding one.
    let (store, ids) = store_with(vec![
        ("f", flex(vec![n(), data()])),
        ("bits", flex(vec![Field::bitfield("a", int(), 3), data()])),
        ("elem", Kind::typedef(int())),
        (
            "typed",
            flex(vec![
                n(),
                Field::new("data", Ty::array(Ty::user(TypeId(3)), 0)),
            ]),
        ),
        (
            "ptr",
            st(vec![Field::new("p", Ty::pointer(Ty::user(TypeId(1))))]),
        ),
        (
            "holder",
            un(vec![Field::new("f", Ty::user(TypeId(1))), n()]),
        ),
        (
            "outer_union",
            un(vec![Field::new("u", Ty::user(TypeId(6)))]),
        ),
        ("alias", Kind::typedef(Ty::user(TypeId(1)))),
    ]);
    store.validate(ABI).expect("valid flexible uses");
    let mut layouts = store.layouts(ABI);
    let f = layouts.record(TypeRef::User(ids[0])).expect("flexible");
    assert!(f.flexible);
    assert_eq!(f.members[1].expect("tail").length, 0);
    assert!(
        layouts
            .record(TypeRef::User(ids[5]))
            .expect("union")
            .flexible
    );
    assert!(
        !layouts
            .record(TypeRef::User(ids[4]))
            .expect("pointer")
            .flexible
    );

    // Negative structural rules, computed and explicit.
    let explicit = |fields: Vec<Field>| {
        Kind::Struct(Composite {
            packing: Packing::Disabled,
            alignment: Alignment::Default,
            size: 8,
            fields,
            align_floor: 1,
        })
    };
    let at = |offset, field: Field| Field { offset, ..field };
    let mut store = TypeStore::new();
    for (what, kind) in [
        (
            "middle",
            flex(vec![n(), data(), Field::new("tail", b(BuiltinId::Char))]),
        ),
        ("sole", flex(vec![data()])),
        (
            "unnamed",
            flex(vec![n(), Field::new("", Ty::array(int(), 0))]),
        ),
        (
            "only unnamed before",
            flex(vec![Field::bitfield("", int(), 3), data()]),
        ),
        ("in a union", un(vec![n(), data()])),
        (
            "explicit middle",
            explicit(vec![
                at(0, n()),
                at(4, data()),
                at(4, Field::new("t", b(BuiltinId::Char))),
            ]),
        ),
        ("explicit sole", explicit(vec![at(0, data())])),
    ] {
        assert!(
            store.insert(TypeRecord::new("bad", kind)).is_err(),
            "{what}"
        );
    }
    let (store, _) = store_with(vec![("e", explicit(vec![at(0, n()), at(4, data())]))]);
    store
        .validate(ABI)
        .expect("explicit flexible tail with padding");

    // C11 6.7.2.1p13: names promoted from anonymous structs and unions
    // count as preceding named members, through nesting and typedefs.
    let anon = |ty| Field::new("", ty);
    let short_n = || un(vec![n(), Field::new("s", b(BuiltinId::Short))]);
    for (what, records) in [
        (
            "anonymous struct",
            vec![
                ("inner", st(vec![n()])),
                ("f", flex(vec![anon(Ty::user(TypeId(1))), data()])),
            ],
        ),
        (
            "anonymous union",
            vec![
                ("inner", short_n()),
                ("f", flex(vec![anon(Ty::user(TypeId(1))), data()])),
            ],
        ),
        (
            "nested",
            vec![
                ("inner", short_n()),
                ("nest", st(vec![anon(Ty::user(TypeId(1)))])),
                ("f", flex(vec![anon(Ty::user(TypeId(2))), data()])),
            ],
        ),
        (
            "typedef of the inner record",
            vec![
                ("inner", st(vec![n()])),
                ("t", Kind::typedef(Ty::user(TypeId(1)))),
                ("f", flex(vec![anon(Ty::user(TypeId(2))), data()])),
            ],
        ),
    ] {
        let (store, ids) = store_with(records);
        for abi in Abi::ALL {
            store.validate(abi).expect(what);
            let layout = store
                .layouts(abi)
                .record(TypeRef::User(*ids.last().expect("f")))
                .expect(what);
            assert!(layout.flexible, "{what}");
        }
    }
    // Unnamed members that promote no name do not count.
    for (what, records) in [
        ("unnamed int", vec![("f", flex(vec![anon(int()), data()]))]),
        (
            "only an unnamed bitfield inside",
            vec![
                ("inner", st(vec![Field::bitfield("", int(), 3)])),
                ("f", flex(vec![anon(Ty::user(TypeId(1))), data()])),
            ],
        ),
        (
            "opaque",
            vec![
                ("o", opaque()),
                ("f", flex(vec![anon(Ty::user(TypeId(1))), data()])),
            ],
        ),
        (
            "enum",
            vec![
                (
                    "e",
                    Kind::Enum {
                        size: 4,
                        signed: true,
                        values: vec![],
                    },
                ),
                ("f", flex(vec![anon(Ty::user(TypeId(1))), data()])),
            ],
        ),
        (
            "explicit container",
            vec![("f", explicit(vec![at(0, anon(int())), at(4, data())]))],
        ),
    ] {
        let err = last_rejected(records);
        assert!(
            err.contains("flexible") || err.contains("opaque"),
            "{what}: {err}"
        );
    }

    // Containment: never an array element or a by-value struct member,
    // through unions and aliases too; an incomplete element is invalid.
    let base = || ("f", flex(vec![n(), data()]));
    for (what, records) in [
        (
            "embedded",
            vec![
                base(),
                ("s", st(vec![n(), Field::new("f", Ty::user(TypeId(1)))])),
            ],
        ),
        (
            "embedded last",
            vec![
                base(),
                ("s", st(vec![Field::new("f", Ty::user(TypeId(1))), n()])),
            ],
        ),
        (
            "array",
            vec![
                base(),
                (
                    "s",
                    st(vec![Field::new("a", Ty::array(Ty::user(TypeId(1)), 2))]),
                ),
            ],
        ),
        (
            "array behind a pointer",
            vec![
                base(),
                (
                    "s",
                    st(vec![Field::new(
                        "p",
                        Ty::pointer(Ty::array(Ty::user(TypeId(1)), 2)),
                    )]),
                ),
            ],
        ),
        (
            "union in a struct",
            vec![
                base(),
                ("u", un(vec![Field::new("f", Ty::user(TypeId(1)))])),
                ("s", st(vec![n(), Field::new("u", Ty::user(TypeId(2)))])),
            ],
        ),
        (
            "alias in a struct",
            vec![
                base(),
                ("a", Kind::typedef(Ty::user(TypeId(1)))),
                ("s", st(vec![n(), Field::new("a", Ty::user(TypeId(2)))])),
            ],
        ),
        (
            "explicit embedding",
            vec![
                base(),
                (
                    "s",
                    explicit(vec![at(0, Field::new("f", Ty::user(TypeId(1))))]),
                ),
            ],
        ),
        (
            "incomplete element",
            vec![
                ("o", opaque()),
                (
                    "s",
                    flex(vec![
                        n(),
                        Field::new("d", Ty::array(Ty::user(TypeId(1)), 0)),
                    ]),
                ),
            ],
        ),
    ] {
        last_rejected(records);
        let _ = what;
    }
}

#[test]
fn promoted_member_names_must_be_unique() {
    let u = |n| Ty::user(TypeId(n));
    let anon = |n| Field::new("", u(n));
    let n = || Field::new("n", int());
    let data = || Field::new("data", Ty::array(b(BuiltinId::Char), 0));
    // 1: struct { int n; }, 2: union { short n; int s; }, 3: union { int m; },
    // 4: typedef of 1, 5: struct { <1>; } (promotes n through two levels).
    let base = || {
        vec![
            ("a", st(vec![n()])),
            (
                "b",
                un(vec![
                    Field::new("n", b(BuiltinId::Short)),
                    Field::new("s", int()),
                ]),
            ),
            ("c", un(vec![Field::new("m", int())])),
            ("t", Kind::typedef(u(1))),
            ("nest", st(vec![anon(1)])),
        ]
    };
    for (what, last) in [
        ("promoted twice", st(vec![anon(1), anon(2), data()])),
        ("direct and promoted", st(vec![n(), anon(1)])),
        ("promoted then direct", un(vec![anon(2), n()])),
        ("through a typedef", st(vec![anon(4), n()])),
        (
            "two levels down",
            st(vec![anon(5), Field::new("x", int()), n()]),
        ),
        ("the same member twice", st(vec![anon(3), anon(3)])),
    ] {
        let mut records = base();
        records.push(("f", last));
        let err = last_rejected(records);
        assert!(err.contains("more than once"), "{what}: {err}");
    }
    let mut records = base();
    records.extend([
        ("ok", st(vec![anon(1), anon(3), data()])),
        // Unnamed bitfields and unnamed arrays promote nothing.
        (
            "ok_bits",
            st(vec![
                n(),
                Field::bitfield("", int(), 3),
                Field::new("", Ty::array(u(1), 2)),
            ]),
        ),
    ]);
    let (store, _) = store_with(records);
    store.validate(ABI).expect("distinct promoted names");
}

#[test]
fn anonymous_member_names_are_reused_across_layout_requests() {
    let mut store = TypeStore::new();
    let wide = store
        .insert(TypeRecord::new("wide", ints(MAX_FIELDS, None)))
        .expect("wide struct");
    let alias = store
        .insert(TypeRecord::new("wide_alias", Kind::typedef(Ty::user(wide))))
        .expect("typedef of wide struct");
    let wrappers: Vec<_> = (0..MAX_FIELDS)
        .map(|i| {
            let child = if i % 2 == 0 { wide } else { alias };
            let wrapper = st(vec![Field::new("", Ty::user(child))]);
            let id = store
                .insert(TypeRecord::new(&format!("wrapper{i}"), wrapper))
                .expect("wrapper");
            TypeRef::User(id)
        })
        .collect();
    let last = *wrappers.last().expect("wrapper");
    let expected = store.layouts(ABI).record(last).expect("last wrapper first");
    let mut layouts = store.layouts(ABI);
    for root in wrappers {
        assert_eq!(layouts.record(root).expect("wrapper layout"), expected);
    }
    store.validate(ABI).expect("all wrappers validate together");
}

#[test]
fn direct_and_promoted_names_have_a_per_composite_limit() {
    let (mut store, ids) = store_with(vec![
        ("left", ints(MAX_FIELDS, None)),
        (
            "right",
            st((0..MAX_MEMBER_NAMES - MAX_FIELDS)
                .map(|i| Field::new(&format!("r{i}"), int()))
                .collect()),
        ),
    ]);
    let anon = |id| Field::new("", Ty::user(id));
    let exact = store
        .insert(TypeRecord::new(
            "exact",
            un(vec![anon(ids[0]), anon(ids[1])]),
        ))
        .expect("union at the limit");
    let wrapper = store
        .insert(TypeRecord::new("wrapper", st(vec![anon(exact)])))
        .expect("single contributor at the limit");
    store.validate(ABI).expect("all names fit");
    let wide = store
        .insert(TypeRecord::new(
            "wide",
            st(vec![anon(exact), Field::new("extra", int())]),
        ))
        .expect("limit needs contextual validation");
    let mut layouts = store.layouts(ABI);
    let error = layouts
        .check(TypeRef::User(wide))
        .expect_err("one name over the limit");
    assert!(error.contains("member namespace limit"), "{error}");
    layouts
        .check(TypeRef::User(wrapper))
        .expect("the exact limit still works after a rejected request");
    assert!(store.validate(ABI).is_err());
}

#[test]
fn function_shapes_are_checked_by_resolved_kind() {
    let fdef = |ret, params| Kind::FunctionDef(shape(ret, params));
    let a4 = || Kind::typedef(Ty::array(int(), 4));
    let void_t = || Kind::typedef(b(BuiltinId::Void));
    let u = |n| Ty::user(TypeId(n));
    // typedef void V; V good(void); and a chained alias of void.
    let (store, _) = store_with(vec![
        ("V", void_t()),
        ("V2", Kind::typedef(u(1))),
        ("good", fdef(u(1), vec![])),
        ("good2", fdef(u(2), vec![Ty::pointer(int())])),
        ("cb", st(vec![Field::new("f", callback(u(2), vec![]))])),
    ]);
    store.validate(ABI).expect("void aliases return");
    // Array and function spellings, direct or aliased, must be adjusted.
    let mut store = TypeStore::new();
    for bad in [
        fdef(Ty::array(int(), 4), vec![]),
        fdef(int(), vec![Ty::array(int(), 4)]),
        fdef(int(), vec![Ty::array(Ty::array(int(), 3), 2)]),
        fdef(int(), vec![Ty::Function(Box::new(shape(int(), vec![])))]),
    ] {
        let err = store
            .insert(TypeRecord::new("bad", bad))
            .expect_err("direct spelling");
        assert!(err.contains("adjusted") || err.contains("return"), "{err}");
    }
    for (what, records, needle) in [
        (
            "A4 badret(void)",
            vec![("A4", a4()), ("badret", fdef(u(1), vec![]))],
            "return arrays",
        ),
        (
            "void f(A4 items)",
            vec![("A4", a4()), ("f", fdef(int(), vec![u(1)]))],
            "adjusted",
        ),
        (
            "chained alias",
            vec![
                ("A4", a4()),
                ("A4b", Kind::typedef(u(1))),
                ("f", fdef(int(), vec![u(2)])),
            ],
            "adjusted",
        ),
        (
            "void f(F g)",
            vec![("F", fdef(int(), vec![])), ("f", fdef(int(), vec![u(1)]))],
            "function pointer",
        ),
        (
            "F f(void)",
            vec![("F", fdef(int(), vec![])), ("f", fdef(u(1), vec![]))],
            "return functions",
        ),
        (
            "void f(V v)",
            vec![("V", void_t()), ("f", fdef(int(), vec![u(1)]))],
            "void",
        ),
        (
            "callback with an array parameter",
            vec![
                ("A4", a4()),
                ("s", st(vec![Field::new("cb", callback(int(), vec![u(1)]))])),
            ],
            "adjusted",
        ),
        (
            "opaque by value",
            vec![("o", opaque()), ("f", fdef(int(), vec![u(1)]))],
            "opaque",
        ),
    ] {
        let err = last_rejected(records);
        assert!(err.contains(needle), "{what}: {err}");
    }
    // Adjusted forms are accepted: element and function pointers, and a
    // pointer to an array (one level of adjustment).
    let (store, _) = store_with(vec![
        ("F", fdef(int(), vec![])),
        ("A3", Kind::typedef(Ty::array(int(), 3))),
        (
            "f",
            fdef(
                int(),
                vec![
                    Ty::pointer(int()),
                    Ty::pointer(u(1)),
                    Ty::pointer(u(2)),
                    Ty::pointer(Ty::array(int(), 3)),
                ],
            ),
        ),
    ]);
    store.validate(ABI).expect("adjusted parameters");
    // Arrays need complete elements, behind aliases and pointers too.
    for records in [
        vec![("bad", Kind::typedef(Ty::array(b(BuiltinId::Void), 2)))],
        vec![("V", void_t()), ("bad", Kind::typedef(Ty::array(u(1), 2)))],
        vec![
            ("o", opaque()),
            ("bad", Kind::typedef(Ty::pointer(Ty::array(u(1), 2)))),
        ],
        vec![
            ("F", fdef(int(), vec![])),
            ("bad", Kind::typedef(Ty::pointer(Ty::array(u(1), 2)))),
        ],
    ] {
        let err = last_rejected(records);
        assert!(err.contains("size") || err.contains("layout"), "{err}");
    }
    // A struct may take itself by value through a function pointer.
    let (store, _) = store_with(vec![(
        "s",
        st(vec![Field::new(
            "cb",
            callback(b(BuiltinId::Void), vec![u(1)]),
        )]),
    )]);
    store.validate(ABI).expect("self by value in a callback");
}

#[test]
fn zero_width_barriers_have_no_placement() {
    let (store, ids) = store_with(vec![(
        "z",
        st(vec![
            Field::new("x", b(BuiltinId::Char)),
            Field::bitfield("", b(BuiltinId::UShort), 0),
            Field::bitfield("", b(BuiltinId::UInt), 3),
            Field::bitfield("", b(BuiltinId::UInt), 0),
            Field::new("y", b(BuiltinId::Double)),
            Field::new("tail", Ty::array(int(), 0)),
        ]),
    )]);
    for abi in Abi::ALL {
        let layout = store
            .layouts(abi)
            .record(TypeRef::User(ids[0]))
            .expect("layout");
        let present: Vec<bool> = layout.members.iter().map(Option::is_some).collect();
        assert_eq!(present, [true, false, true, false, true, true], "{abi:?}");
    }
}

/// An in-memory archive for tests.
struct Archive(Map<ArchiveRef, TypeRecord>);

impl ArchiveSource for Archive {
    fn archive(&self, r: ArchiveRef) -> Option<&TypeRecord> {
        self.0.get(&r)
    }
}

fn aref(key: u64) -> Ty {
    Ty::Ref(TypeRef::Archive(ArchiveRef { slot: 0, key }))
}

fn archive_of(records: Vec<(u64, &str, Kind)>) -> Archive {
    Archive(
        records
            .into_iter()
            .map(|(key, name, kind)| (ArchiveRef { slot: 0, key }, TypeRecord::new(name, kind)))
            .collect(),
    )
}

#[test]
fn archive_records_get_the_same_checks() {
    let bad_enum = || Kind::Enum {
        size: 0,
        signed: false,
        values: vec![],
    };
    let char_then = |ty| {
        st(vec![
            Field::new("c", b(BuiltinId::Char)),
            Field::new("e", ty),
        ])
    };
    // The same zero-width enum, local and external, by value and via a pointer.
    let mut store = TypeStore::new();
    assert!(store.insert(TypeRecord::new("e", bad_enum())).is_err());
    let archive = archive_of(vec![(1, "e", bad_enum())]);
    for ty in [aref(1), Ty::pointer(aref(1))] {
        let (store, ids) = store_with(vec![("s", char_then(ty.clone()))]);
        assert!(store.validate_with(&archive, ABI).is_err());
        let mut layouts = store.layouts_with(&archive, ABI);
        assert!(layouts.record(TypeRef::User(ids[0])).is_err());
        assert!(layouts.of(&ty).is_err());
    }
    let archive = archive_of(vec![
        (1, "hop", st(vec![Field::new("p", Ty::pointer(aref(99)))])),
        (
            2,
            "cb",
            st(vec![Field::new(
                "f",
                callback(int(), vec![b(BuiltinId::Void)]),
            )]),
        ),
        (3, "fwd", opaque()),
        (4, "ping", st(vec![Field::new("p", Ty::pointer(aref(5)))])),
        (5, "pong", st(vec![Field::new("p", Ty::pointer(aref(4)))])),
        (6, "loop_a", st(vec![Field::new("b", aref(7))])),
        (7, "loop_b", st(vec![Field::new("a", aref(6))])),
        (
            8,
            "top",
            st(vec![Field::new("l", aref(9)), Field::new("r", aref(10))]),
        ),
        (9, "left", st(vec![Field::new("x", aref(11))])),
        (10, "right", st(vec![Field::new("x", aref(11))])),
        (11, "bottom", st(vec![Field::new("v", int())])),
        (12, "unrelated", bad_enum()),
        (13, "sneaky", st(vec![Field::new("u", Ty::user(TypeId(1)))])),
    ]);
    let empty = TypeStore::new();
    let check = |key| {
        let mut layouts = empty.layouts_with(&archive, ABI);
        layouts.check(TypeRef::Archive(ArchiveRef { slot: 0, key }))
    };
    for (key, ok) in [
        (1, false),
        (2, false),
        (3, true),
        (4, true),
        (6, false),
        (8, true),
        (13, false),
    ] {
        assert_eq!(
            check(key).is_ok(),
            ok,
            "archive record {key}: {:?}",
            check(key)
        );
    }
    // A store reaching only good archive records validates; an unrelated
    // bad one is never materialised.
    let (store, _) = store_with(vec![(
        "user",
        st(vec![
            Field::new("p", Ty::pointer(aref(4))),
            Field::new("t", aref(8)),
        ]),
    )]);
    store.validate_with(&archive, ABI).expect("good closure");
    let layout = store
        .layouts_with(&archive, ABI)
        .record(TypeRef::User(TypeId(1)))
        .expect("layout");
    assert_eq!(layout.layout, Layout { size: 16, align: 8 });
    // A valid local record lays out even if an unrelated one is bad.
    let (store, ids) = store_with(vec![
        ("good", st(vec![Field::new("a", int())])),
        ("bad", st(vec![Field::new("o", aref(12))])),
    ]);
    assert!(store.validate_with(&archive, ABI).is_err());
    store
        .layouts_with(&archive, ABI)
        .record(TypeRef::User(ids[0]))
        .expect("independent record");
}

/// A pointer chain one record longer than the archive closure cap, keys 0
/// to [`MAX_TYPE_RECORDS`], plus an unrelated `lonely` record at `1 << 40`.
fn archive_chain() -> Archive {
    let mut chain: Map<ArchiveRef, TypeRecord> = (0..=MAX_TYPE_RECORDS as u64)
        .map(|k| {
            let kind = if k == MAX_TYPE_RECORDS as u64 {
                st(vec![Field::new("v", int())])
            } else {
                st(vec![
                    Field::new("p", Ty::pointer(aref(k + 1))),
                    Field::new("v", int()),
                ])
            };
            (
                ArchiveRef { slot: 0, key: k },
                TypeRecord::new(&format!("n{k}"), kind),
            )
        })
        .collect();
    chain.insert(
        ArchiveRef {
            slot: 0,
            key: 1 << 40,
        },
        TypeRecord::new("lonely", st(vec![Field::new("v", int())])),
    );
    Archive(chain)
}

#[test]
fn archive_record_count_is_checked_before_admission() {
    let chain = archive_chain();
    let at = |key| TypeRef::Archive(ArchiveRef { slot: 0, key });
    let (store, ids) = store_with(vec![
        ("U", st(vec![Field::new("p", Ty::pointer(aref(0)))])),
        ("G", st(vec![Field::new("v", int())])),
    ]);
    let (u, g) = (TypeRef::User(ids[0]), TypeRef::User(ids[1]));
    let mut layouts = store.layouts_with(&chain, ABI);
    let first = layouts.check(u).expect_err("closure cap");
    assert!(first.contains("more than"), "{first}");
    assert_eq!(layouts.check(u), Err(first), "a retry is refused alike");
    assert!(layouts.record(u).is_err());
    layouts.check(g).expect("no archive record needed");
    let err = layouts.check(at(1 << 40)).expect_err("budget exhausted");
    assert!(err.contains("more than"), "{err}");

    let empty = TypeStore::new();
    empty
        .layouts_with(&chain, ABI)
        .check(at(1 << 40))
        .expect("a fresh evaluator");
    let mut fresh = empty.layouts_with(&chain, ABI);
    fresh.check(at(1)).expect("exactly at the cap");
    fresh.check(at(1)).expect("again");
}

/// `n` plain `int` fields, the last with `last_align`: `n` nodes.
fn ints(n: usize, last_align: Option<u32>) -> Kind {
    st((0..n)
        .map(|i| {
            let field = Field::new(&format!("f{i}"), int());
            match last_align {
                Some(a) if i + 1 == n => field.aligned(a),
                _ => field,
            }
        })
        .collect())
}

#[test]
fn archive_work_budget_is_sticky_and_debited_as_records_are_walked() {
    const BUDGET: usize = 10;
    let bad_enum = Kind::Enum {
        size: 0,
        signed: false,
        values: vec![],
    };
    let archive = archive_of(vec![
        (1, "three", ints(3, None)),
        // Three nodes of its own and four through the pointer: with
        // `three`, exactly the budget.
        (
            2,
            "hop",
            st(vec![
                Field::new("p", Ty::pointer(aref(3))),
                Field::new("v", int()),
            ]),
        ),
        (3, "four", ints(4, None)),
        (4, "empty", opaque()),
        (5, "eleven", ints(11, None)),
        (6, "wide_bad", ints(40, Some(3))),
        (7, "small_bad", ints(3, Some(3))),
        (
            8,
            "root",
            st(vec![
                Field::new("bad", Ty::pointer(aref(9))),
                Field::new("later", Ty::pointer(aref(10))),
            ]),
        ),
        (9, "bad_enum", bad_enum),
        (10, "pending", opaque()),
        (11, "six", ints(6, None)),
    ]);
    let at = |key| TypeRef::Archive(ArchiveRef { slot: 0, key });
    let spent = |r: Result<(), String>| {
        let err = r.expect_err("work budget spent");
        assert!(err.contains("work budget"), "{err}");
    };
    let (store, ids) = store_with(vec![
        ("U", st(vec![Field::new("p", Ty::pointer(aref(1)))])),
        ("G", st(vec![Field::new("v", int())])),
    ]);
    let (u, g) = (TypeRef::User(ids[0]), TypeRef::User(ids[1]));
    let fresh = || store.layouts_with(&archive, ABI).with_work_budget(BUDGET);

    // Exactly the budget, then nothing new is admitted, not even a record
    // with no nodes; validated closures and user-only requests still work.
    let mut layouts = fresh();
    layouts.check(at(1)).expect("three nodes");
    layouts.check(at(2)).expect("exactly at the budget");
    spent(layouts.check(at(4)));
    spent(layouts.check(at(4)));
    spent(layouts.check(at(5)));
    layouts.check(at(1)).expect("cached");
    layouts.check(at(3)).expect("cached through the pointer");
    assert_eq!(
        layouts.record(at(2)).expect("cached layout").layout,
        Layout { size: 16, align: 8 }
    );
    layouts.check(u).expect("closure already validated");
    layouts.check(g).expect("no archive record needed");
    spent(layouts.of(&aref(4)).map(|_| ()));

    // One node past the budget fails while it is walked.
    spent(fresh().check(at(5)));

    // A malformed record wider than the budget stops at the budget, and
    // the spent state sticks.
    let mut layouts = fresh();
    spent(layouts.check(at(6)));
    spent(layouts.check(at(1)));
    layouts.check(g).expect("no archive record needed");
    // A malformed record within the budget fails on its own error but
    // keeps its nodes debited: 3 + 4 + 3 = 10 leaves nothing for `hop`.
    let mut layouts = fresh();
    let err = layouts.check(at(7)).expect_err("bad alignment");
    assert!(!err.contains("work budget"), "{err}");
    layouts.check(at(3)).expect("four nodes");
    layouts.check(at(1)).expect("exactly at the budget");
    spent(layouts.check(at(2)));

    // A key discovered by a failed request but never walked validates while
    // work remains, and fails like a new key once it is spent.
    let mut layouts = fresh();
    assert!(layouts.check(at(8)).is_err());
    layouts.check(at(10)).expect("pending key, budget left");
    let mut layouts = fresh();
    assert!(layouts.check(at(8)).is_err());
    layouts
        .check(at(11))
        .expect("4 + 6 nodes: exactly the budget");
    spent(layouts.check(at(10)));
}

#[test]
fn failed_archive_closures_do_not_resolve_wide_prefixes_again_at_the_work_cap() {
    use std::cell::Cell;

    struct CountedArchive {
        source: Archive,
        prefix_lookups: Cell<usize>,
        missing_lookups: Cell<usize>,
    }

    impl ArchiveSource for CountedArchive {
        fn archive(&self, r: ArchiveRef) -> Option<&TypeRecord> {
            let count = match r.key {
                1 => &self.prefix_lookups,
                99 => &self.missing_lookups,
                _ => return self.source.archive(r),
            };
            count.set(count.get() + 1);
            self.source.archive(r)
        }
    }

    const BUDGET: usize = 2 * MAX_FIELDS;
    let wide = |last| {
        st((0..MAX_FIELDS)
            .map(|i| {
                let key = if i + 1 == MAX_FIELDS { last } else { 1 };
                Field::new(&format!("p{i}"), Ty::pointer(aref(key)))
            })
            .collect())
    };
    let archive = CountedArchive {
        source: archive_of(vec![
            (1, "base", opaque()),
            (2, "wide_bad", wide(99)),
            (3, "wide_good", wide(1)),
            (4, "bad", st(vec![Field::new("p", Ty::pointer(aref(99)))])),
            (5, "pending", opaque()),
        ]),
        prefix_lookups: Cell::new(0),
        missing_lookups: Cell::new(0),
    };
    let (store, ids) = store_with(vec![
        (
            "through_bad",
            st(vec![Field::new("p", Ty::pointer(aref(2)))]),
        ),
        (
            "two_paths",
            st(vec![
                Field::new("wide", Ty::pointer(aref(3))),
                Field::new("bad", Ty::pointer(aref(4))),
            ]),
        ),
    ]);
    let at = |key| TypeRef::Archive(ArchiveRef { slot: 0, key });
    let mut layouts = store.layouts_with(&archive, ABI).with_work_budget(BUDGET);
    layouts.check(at(1)).expect("already validated");
    let first = layouts
        .check(at(2))
        .expect_err("missing reference at the cap");
    assert!(first.contains("unavailable archive type"), "{first}");
    let prefix = archive.prefix_lookups.get();
    let missing = archive.missing_lookups.get();
    for _ in 0..3 {
        assert_eq!(layouts.check(at(2)), Err(first.clone()));
    }
    assert!(layouts.check(TypeRef::User(ids[0])).is_err());
    assert_eq!(archive.prefix_lookups.get(), prefix);
    assert_eq!(archive.missing_lookups.get(), missing);
    let err = layouts.check(at(5)).expect_err("work budget spent");
    assert!(err.contains("work budget"), "{err}");

    // A wide record on a different branch of a failed closure can still
    // close independently, without replaying reference resolution.
    let mut layouts = store
        .layouts_with(&archive, ABI)
        .with_work_budget(BUDGET + 2);
    layouts.check(at(1)).expect("already validated");
    let err = layouts
        .check(TypeRef::User(ids[1]))
        .expect_err("the second branch fails after the wide record");
    assert!(err.contains("unavailable archive type"), "{err}");
    let prefix = archive.prefix_lookups.get();
    layouts.check(at(3)).expect("independent good branch");
    assert_eq!(archive.prefix_lookups.get(), prefix);
}

#[test]
fn overrides_replace_archive_types_and_closures_are_bounded() {
    let archive = archive_of(vec![(
        1,
        "thing",
        st(vec![Field::new("a", b(BuiltinId::Char))]),
    )]);
    let mut store = TypeStore::new();
    let mut user = TypeRecord::new("thing", st(vec![Field::new("a", b(BuiltinId::Double))]));
    user.overrides = Some(ArchiveRef { slot: 0, key: 1 });
    store.insert(user.clone()).expect("override");
    user.name = "again".into();
    assert!(store.insert(user).is_err(), "one override per archive type");
    let mut layouts = store.layouts_with(&archive, ABI);
    assert_eq!(
        layouts.of(&aref(1)).expect("override"),
        Layout { size: 8, align: 8 }
    );

    let chain = archive_chain();
    let empty = TypeStore::new();
    let err = empty
        .layouts_with(&chain, ABI)
        .check(TypeRef::Archive(ArchiveRef { slot: 0, key: 0 }))
        .expect_err("closure cap");
    assert!(err.contains("more than"), "{err}");
    empty
        .layouts_with(&chain, ABI)
        .check(TypeRef::Archive(ArchiveRef { slot: 0, key: 1 }))
        .expect("exactly at the cap");
}

#[test]
fn archive_references_need_a_source() {
    let archive = TypeRef::Archive(ArchiveRef { slot: 0, key: 7 });
    let err = invalid(st(vec![Field::new("p", Ty::pointer(Ty::Ref(archive)))]));
    assert!(err.contains("archive"), "{err}");
}

fn hashes(store: &TypeStore) -> Map<TypeId, [u8; 32]> {
    store.content_hashes().expect("hashes")
}

fn shape_pair() -> (TypeStore, Vec<TypeId>) {
    store_with(vec![
        (
            "shape",
            st(vec![
                Field::new("kind", int()),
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
fn content_hashes_ignore_identity_allocation() {
    // Alpha <-> Beta, inserted in opposite orders with fillers and a
    // deleted-identity gap.
    let build = |alpha_first: bool| {
        let mut store = TypeStore::new();
        let filler = store
            .insert(TypeRecord::new("filler", opaque()))
            .expect("filler");
        store.remove(filler);
        store.insert(TypeRecord::new("pad", opaque())).expect("pad");
        let names = if alpha_first {
            ["Alpha", "Beta"]
        } else {
            ["Beta", "Alpha"]
        };
        let first = store
            .insert(TypeRecord::new(names[0], opaque()))
            .expect("first");
        let second = store
            .insert(TypeRecord::new(names[1], opaque()))
            .expect("second");
        for (id, other) in [(first, second), (second, first)] {
            let mut record = store.get(id).expect("record").clone();
            record.kind = st(vec![Field::new("p", Ty::pointer(Ty::user(other)))]);
            store.replace(record).expect("define");
        }
        let h = hashes(&store);
        let by_name = |n| h[&store.find(CategoryId::ROOT, n).expect(n).id];
        (by_name("Alpha"), by_name("Beta"))
    };
    let (a1, b1) = build(true);
    let (a2, b2) = build(false);
    assert_eq!((a1, b1), (a2, b2));
    assert_ne!(a1, b1);
}

#[test]
fn content_hashes_canonicalise_symmetric_cycles() {
    let mut store = TypeStore::new();
    let cats: Vec<CategoryId> = (0..4)
        .map(|i| {
            store
                .add_category(CategoryId::ROOT, &format!("c{i}"))
                .expect("cat")
        })
        .collect();
    let add = |store: &mut TypeStore, cat, name: &str| {
        let mut record = TypeRecord::new(name, opaque());
        record.category = cat;
        store.insert(record).expect("insert")
    };
    // Three same-named records in a ring are indistinguishable.
    let ring: Vec<TypeId> = (0..3).map(|i| add(&mut store, cats[i], "n")).collect();
    // Two same-named records whose ordered edges tell them apart.
    let x = add(&mut store, cats[0], "m");
    let y = add(&mut store, cats[1], "m");
    let define = |store: &mut TypeStore, id, fields| {
        let mut record = store.get(id).expect("record").clone();
        record.kind = st(fields);
        store.replace(record).expect("define");
    };
    for i in 0..3 {
        let next = ring[(i + 1) % 3];
        define(
            &mut store,
            ring[i],
            vec![Field::new("p", Ty::pointer(Ty::user(next)))],
        );
    }
    define(
        &mut store,
        x,
        vec![
            Field::new("a", Ty::pointer(Ty::user(y))),
            Field::new("b", Ty::pointer(b(BuiltinId::Int))),
        ],
    );
    define(
        &mut store,
        y,
        vec![
            Field::new("a", Ty::pointer(b(BuiltinId::Int))),
            Field::new("b", Ty::pointer(Ty::user(x))),
        ],
    );
    let h = hashes(&store);
    assert_eq!(h[&ring[0]], h[&ring[1]]);
    assert_eq!(h[&ring[1]], h[&ring[2]]);
    assert_ne!(h[&x], h[&y]);

    // A downstream pointer edit changes every caller, an unrelated edit
    // changes nothing else.
    let caller = add(&mut store, cats[3], "caller");
    define(
        &mut store,
        caller,
        vec![Field::new("r", Ty::pointer(Ty::user(ring[0])))],
    );
    let before = hashes(&store);
    let mut edited = store.clone();
    define(
        &mut edited,
        ring[2],
        vec![Field::new("p", Ty::pointer(b(BuiltinId::Void)))],
    );
    let after = hashes(&edited);
    for id in ring.iter().chain([&caller]) {
        assert_ne!(before[id], after[id]);
    }
    assert_eq!(before[&x], after[&x]);
    let mut unrelated = store.clone();
    add(&mut unrelated, cats[3], "other");
    let mut x_record = unrelated.get(x).expect("x").clone();
    x_record.comment = "note".into();
    unrelated.replace(x_record).expect("comment");
    let h2 = hashes(&unrelated);
    for (id, hash) in &before {
        assert_eq!(h2[id], *hash);
    }
}

#[test]
fn content_hashes_of_a_broad_repeated_name_cycle_are_fast() {
    // Same-named records in a ring, one in each category. With one odd
    // member every distance from it is a distinct class; without, all are
    // indistinguishable.
    let ring = |count: usize, odd: bool| {
        let mut store = TypeStore::new();
        let mut ids = Vec::new();
        for i in 0..count {
            let cat = store
                .add_category(CategoryId::ROOT, &format!("c{i}"))
                .expect("category");
            let mut record = TypeRecord::new(if odd && i == 0 { "odd" } else { "n" }, opaque());
            record.category = cat;
            ids.push(store.insert(record).expect("insert"));
        }
        for i in 0..count {
            let mut record = store.get(ids[i]).expect("record").clone();
            record.kind = st(vec![Field::new(
                "next",
                Ty::pointer(Ty::user(ids[(i + 1) % count])),
            )]);
            store.replace(record).expect("define");
        }
        (store, ids)
    };
    let (odd, odd_ids) = ring(MAX_CATEGORIES, true);
    let (even, even_ids) = ring(MAX_CATEGORIES, false);
    let start = std::time::Instant::now();
    let h = hashes(&odd);
    assert_eq!(h.values().collect::<BTreeSet<_>>().len(), odd_ids.len());
    let h = hashes(&even);
    assert!(even_ids.iter().all(|id| h[id] == h[&even_ids[0]]));
    // Quadratic refinement would take minutes here even in release builds.
    eprintln!(
        "hashed two {MAX_CATEGORIES}-record rings in {:?}",
        start.elapsed()
    );
    assert!(start.elapsed() < std::time::Duration::from_secs(30));
}

/// `2n + E(⌊log₂ n⌋ + 2)`: the refinement's documented work bound plus slack.
fn refinement_bound(n: usize, edges: usize) -> usize {
    2 * n + edges * (n.ilog2() as usize + 2)
}

#[test]
fn hash_refinement_work_is_bounded_by_edges() {
    // A ring with one wide node and one repeated signature: the old
    // per-label splitters queued every (class, label) pair.
    let n = 4_096;
    let mut targets: Vec<Vec<usize>> = (0..n).map(|i| vec![(i + 1) % n]).collect();
    targets[0].extend((0..1_023).map(|j| (j * 7 + 3) % n));
    let signatures: Vec<Vec<u8>> = (0..n)
        .map(|i| match i {
            0 => b"wide".to_vec(),
            _ if i == 1 || i == n / 2 + 1 => b"twin".to_vec(),
            _ => format!("n{i}").into_bytes(),
        })
        .collect();
    let edges: usize = targets.iter().map(Vec::len).sum();
    assert_eq!(edges, 5_119);
    let (class, work) = super::hash::refine(&signatures, &targets);
    assert_eq!(
        class.iter().collect::<BTreeSet<_>>().len(),
        n,
        "twins split"
    );
    assert!(work <= refinement_bound(n, edges), "work {work}");
}

#[test]
fn content_hashes_of_a_wide_sparse_cycle_are_bounded() {
    let n = MAX_TYPE_RECORDS;
    let mut store = TypeStore::new();
    let a = store.add_category(CategoryId::ROOT, "a").expect("category");
    let b_cat = store.add_category(CategoryId::ROOT, "b").expect("category");
    let twins = [1, n / 2 + 1];
    for i in 0..n {
        let next = Field::new(
            "next",
            Ty::pointer(Ty::user(TypeId(((i + 1) % n + 1) as u32))),
        );
        let mut fields = vec![next];
        let name = if i == 0 {
            fields.extend((0..MAX_FIELDS - 1).map(|j| {
                Field::new(
                    &format!("p{j}"),
                    Ty::pointer(Ty::user(TypeId(((j * 7 + 3) % n + 1) as u32))),
                )
            }));
            "wide".to_owned()
        } else if twins.contains(&i) {
            "twin".to_owned()
        } else {
            format!("r{i}")
        };
        let mut record = TypeRecord::new(&name, st(fields));
        if i == twins[0] {
            record.category = a;
        } else if i == twins[1] {
            record.category = b_cat;
        }
        assert_eq!(store.insert(record).expect("insert"), TypeId(i as u32 + 1));
    }
    let start = std::time::Instant::now();
    let (h, work, edges) = super::hash::content_hashes_with_work(&store).expect("hashes");
    let elapsed = start.elapsed();
    assert_eq!(edges, n + MAX_FIELDS - 1);
    assert!(work <= refinement_bound(n, edges), "work {work}");
    assert_eq!(h.values().collect::<BTreeSet<_>>().len(), n);
    eprintln!("hashed a {n}-record wide sparse cycle in {elapsed:?} ({work} work)");
    assert!(elapsed < std::time::Duration::from_secs(30));
}

#[test]
fn attributes_are_content() {
    let explicit_floor = |floor| {
        Kind::Struct(Composite {
            packing: Packing::Disabled,
            alignment: Alignment::Explicit(8),
            size: 8,
            align_floor: floor,
            ..Composite::packed(vec![Field::new("x", b(BuiltinId::LongLong))])
        })
    };
    let base = || {
        Composite::packed(vec![
            Field::new("a", b(BuiltinId::Char)),
            Field::new("b", int()),
        ])
    };
    let variants = [
        Kind::Struct(base()),
        Kind::Struct(Composite {
            packing: Packing::GnuPacked,
            ..base()
        }),
        Kind::Struct(Composite {
            packing: Packing::Value(1),
            ..base()
        }),
        Kind::Struct(Composite {
            fields: vec![
                Field::new("a", b(BuiltinId::Char)),
                Field::new("b", int()).aligned(8),
            ],
            ..base()
        }),
        Kind::typedef(int()),
        Kind::Typedef(Typedef {
            ty: int(),
            align: Some(8),
        }),
        Kind::Opaque(OpaqueTag::Struct),
        Kind::Opaque(OpaqueTag::Union),
        Kind::Opaque(OpaqueTag::Unknown),
        explicit_floor(1),
        explicit_floor(2),
    ];
    let mut seen = BTreeSet::new();
    let stores: Vec<TypeStore> = variants
        .iter()
        .map(|kind| store_with(vec![("t", kind.clone())]).0)
        .collect();
    for (i, store) in stores.iter().enumerate() {
        assert!(
            seen.insert(hashes(store)[&TypeId(1)]),
            "variant {i} hashes alike"
        );
        for (j, other) in stores.iter().enumerate() {
            let same = equivalent(
                TypeRef::User(TypeId(1)),
                store.resolver(),
                TypeRef::User(TypeId(1)),
                other.resolver(),
            );
            assert_eq!(same, i == j, "{i} vs {j}");
        }
    }
}

#[test]
fn equivalence_ignores_identity_and_generated_aliases() {
    let (a, ids_a) = shape_pair();
    let (mut b_store, ids_b) = store_with(vec![("filler", opaque())]);
    // Same graph, other identities and a generated alias for the root.
    let base = ids_b[0].0;
    let r = |n: u32| Ty::user(TypeId(base + n));
    let mut root = TypeRecord::new(
        "shape_conflict2",
        st(vec![
            Field::new("kind", int()),
            Field::new("next", Ty::pointer(r(1))),
            Field::new("owner", Ty::pointer(r(2))),
        ]),
    );
    root.conflict_base = Some("shape".into());
    b_store.insert(root.clone()).expect("insert");
    b_store
        .insert(TypeRecord::new(
            "owner",
            st(vec![Field::new("first", Ty::pointer(r(1)))]),
        ))
        .expect("insert");
    let (ra, rb) = (TypeRef::User(ids_a[0]), TypeRef::User(TypeId(base + 1)));
    assert!(equivalent(ra, a.resolver(), rb, b_store.resolver()));
    assert_eq!(
        resolve(
            ConflictPolicy::RenameAndAdd,
            rb,
            b_store.resolver(),
            ra,
            a.resolver()
        ),
        ConflictResult::UseExisting
    );
    // A literal `_conflict2` name without provenance stays literal.
    let mut literal = b_store.clone();
    literal
        .rename(TypeId(base + 1), "shape_conflict2")
        .expect("rename");
    assert_eq!(
        literal.get(TypeId(base + 1)).expect("root").conflict_base,
        None
    );
    assert!(!equivalent(ra, a.resolver(), rb, literal.resolver()));
    let mut changed = b_store.clone();
    let mut owner = changed.get(TypeId(base + 2)).expect("owner").clone();
    owner.kind = st(vec![Field::new("first", Ty::pointer(b(BuiltinId::Void)))]);
    changed.replace(owner).expect("replace");
    assert!(
        !equivalent(ra, a.resolver(), rb, changed.resolver()),
        "a difference behind a pointer counts"
    );
}

#[test]
fn replace_empty_policy_respects_tags() {
    use ConflictResult::*;
    let policy = ConflictPolicy::ReplaceEmptyOrRenameAndAdd;
    let kinds = |tag: &str| -> Kind {
        match tag {
            "struct" => st(vec![Field::new("a", int())]),
            "union" => un(vec![Field::new("a", int())]),
            "other_struct" => st(vec![Field::new("b", int())]),
            "fwd_struct" => Kind::Opaque(OpaqueTag::Struct),
            "fwd_union" => Kind::Opaque(OpaqueTag::Union),
            "fwd_unknown" => Kind::Opaque(OpaqueTag::Unknown),
            "typedef" => Kind::typedef(int()),
            "enum" => Kind::Enum {
                size: 4,
                signed: true,
                values: vec![],
            },
            _ => unreachable!(),
        }
    };
    // The same name from two sources.
    let decide = |added: &str, existing: &str| {
        let (sa, _) = store_with(vec![("x", kinds(added))]);
        let (se, _) = store_with(vec![("x", kinds(existing))]);
        let r = TypeRef::User(TypeId(1));
        resolve(policy, r, sa.resolver(), r, se.resolver())
    };
    for (added, existing, want) in [
        ("struct", "fwd_struct", ReplaceExisting),
        ("fwd_struct", "struct", UseExisting),
        ("union", "fwd_union", ReplaceExisting),
        ("fwd_union", "union", UseExisting),
        ("union", "fwd_struct", RenameAndAdd),
        ("fwd_struct", "union", RenameAndAdd),
        ("struct", "fwd_union", RenameAndAdd),
        ("fwd_union", "struct", RenameAndAdd),
        ("fwd_struct", "fwd_struct", UseExisting),
        ("fwd_struct", "fwd_union", RenameAndAdd),
        ("fwd_unknown", "fwd_unknown", UseExisting),
        ("fwd_unknown", "struct", RenameAndAdd),
        ("struct", "fwd_unknown", RenameAndAdd),
        ("fwd_unknown", "union", RenameAndAdd),
        ("fwd_unknown", "fwd_struct", RenameAndAdd),
        ("other_struct", "struct", RenameAndAdd),
        ("typedef", "fwd_struct", RenameAndAdd),
        ("fwd_struct", "enum", RenameAndAdd),
    ] {
        assert_eq!(decide(added, existing), want, "{added} onto {existing}");
    }
    // Explicit unconditional policies keep their meaning.
    let (sa, _) = store_with(vec![("x", kinds("union"))]);
    let (se, _) = store_with(vec![("x", kinds("fwd_struct"))]);
    let r = TypeRef::User(TypeId(1));
    assert_eq!(
        resolve(
            ConflictPolicy::ReplaceExisting,
            r,
            sa.resolver(),
            r,
            se.resolver()
        ),
        ReplaceExisting
    );
}

#[test]
fn conflict_names_keep_their_full_original_name() {
    // Two 128-byte bases sharing the truncated prefix stay distinct.
    let one = format!("{}a", "x".repeat(MAX_TYPE_NAME - 1));
    let two = format!("{}b", "x".repeat(MAX_TYPE_NAME - 1));
    let taken = std::cell::RefCell::new(BTreeSet::from([one.clone(), two.clone()]));
    let mut names = ConflictNames::new(|n: &str| taken.borrow().contains(n));
    let first = names.assign(&one).expect("first");
    taken.borrow_mut().insert(first.display.clone());
    let second = names.assign(&two).expect("second");
    taken.borrow_mut().insert(second.display.clone());
    assert_eq!(first.conflict_base.as_deref(), Some(one.as_str()));
    assert_eq!(second.conflict_base.as_deref(), Some(two.as_str()));
    assert_ne!(first.display, second.display);
    for assigned in [&first, &second] {
        assert!(assigned.display.len() <= MAX_TYPE_NAME);
        let mut record = TypeRecord::new(&assigned.display, opaque());
        record.conflict_base = assigned.conflict_base.clone();
        check_record(&record).expect("a valid generated alias");
    }
    let (a, b) = (
        store_with(vec![("t", opaque())]).0,
        store_with(vec![("t", opaque())]).0,
    );
    let mut ra = a.get(TypeId(1)).expect("t").clone();
    let mut rb = b.get(TypeId(1)).expect("t").clone();
    (ra.name, ra.conflict_base) = (first.display.clone(), first.conflict_base.clone());
    (rb.name, rb.conflict_base) = (second.display.clone(), second.conflict_base.clone());
    let (mut a, mut b) = (a, b);
    a.replace(ra).expect("alias");
    b.replace(rb).expect("alias");
    let r = TypeRef::User(TypeId(1));
    assert!(
        !equivalent(r, a.resolver(), r, b.resolver()),
        "colliding originals differ"
    );

    // One base across suffixes 2 through 10, in one namespace.
    let taken = std::cell::RefCell::new(BTreeSet::from(["shape".to_owned()]));
    let mut names = ConflictNames::new(|n: &str| taken.borrow().contains(n));
    for n in 2..=10 {
        let assigned = names.assign("shape").expect("alias");
        assert_eq!(assigned.display, format!("shape_conflict{n}"));
        assert_eq!(assigned.conflict_base.as_deref(), Some("shape"));
        taken.borrow_mut().insert(assigned.display);
    }
    // A literal `_conflictN` name is free and stays literal.
    let literal = names.assign("other_conflict2").expect("literal");
    assert_eq!(literal.conflict_base, None);
    // Each fresh namespace starts at suffix 2.
    for _ in 0..2 {
        let mut fresh = ConflictNames::new(|n: &str| n == "shape");
        assert_eq!(
            fresh.assign("shape").expect("alias").display,
            "shape_conflict2"
        );
    }
    // The allocator reserves what it issues, without caller insertion,
    // literal `_conflictN` names included.
    let mut names = ConflictNames::new(|_: &str| false);
    assert_eq!(names.assign("a").expect("free").display, "a");
    let second = names.assign("a").expect("alias");
    assert_eq!(second.display, "a_conflict2");
    assert_eq!(second.conflict_base.as_deref(), Some("a"));
    let literal = names.assign("a_conflict2").expect("alias of the literal");
    assert_eq!(literal.display, "a_conflict2_conflict2");
    assert_eq!(literal.conflict_base.as_deref(), Some("a_conflict2"));
    assert_eq!(names.assign("a").expect("alias").display, "a_conflict3");
    // Provenance must reproduce the displayed name; renames clear it.
    for (name, base) in [
        ("shape_conflict2", "other"),
        ("shape", "shape"),
        ("shape_conflict1", "shape"),
    ] {
        let mut record = TypeRecord::new(name, opaque());
        record.conflict_base = Some(base.into());
        assert!(check_record(&record).is_err(), "{name} from {base}");
    }
    let mut store = TypeStore::new();
    let mut record = TypeRecord::new("shape_conflict3", opaque());
    record.conflict_base = Some("shape".into());
    let id = store.insert(record).expect("alias");
    store.rename(id, "renamed").expect("rename");
    assert_eq!(store.get(id).expect("record").logical_name(), "renamed");
}

#[test]
fn conflict_probing_is_shared_across_truncated_stems() {
    // Long names sharing their first 118 bytes share every candidate, so
    // the second of each pair continues where the last one stopped.
    let prefix = format!("p{}", "x".repeat(117));
    let long = |i: usize| format!("{prefix}{i:010}");
    let mut names = ConflictNames::new(|_: &str| false);
    let a = names.assign(&long(0)).expect("free");
    assert_eq!(a.display, long(0));
    let a2 = names.assign(&long(0)).expect("alias");
    assert_eq!(a2.display, format!("{prefix}_conflict2"));
    let b2 = (
        names.assign(&long(1)).expect("free"),
        names.assign(&long(1)).expect("alias"),
    )
        .1;
    assert_eq!(b2.display, format!("{prefix}_conflict3"));
    assert_eq!(b2.conflict_base.as_deref(), Some(long(1).as_str()));

    // Mixed long and short names, twice each, up to the issuance limit.
    let mut names = ConflictNames::new(|_: &str| false);
    let mut assigns = 0;
    for i in 0..MAX_TYPE_RECORDS / 2 {
        let name = if i % 8 == 0 { format!("s{i}") } else { long(i) };
        for _ in 0..2 {
            let assigned = names.assign(&name).expect("free name");
            assert!(assigned.display.len() <= MAX_TYPE_NAME);
            assigns += 1;
        }
    }
    let (_, probes) = names.cost();
    assert!(probes <= 2 * assigns, "{probes} probes for {assigns} names");
    assert!(names.assign("one_more").is_err(), "issuance limit");

    // Failed calls retain no cursor.
    let mut names = ConflictNames::new(|_: &str| true);
    for i in 0..4 {
        let before = names.cost().1;
        assert!(names.assign(&long(i)).is_err());
        assert_eq!(names.cost(), (0, before + 1 + 32_769));
    }
}
