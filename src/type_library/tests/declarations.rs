use super::*;

#[test]
fn guide_example_imports_only_the_selected_structure_and_its_callback() {
    let guide = include_str!("../../../docs/type-imports.md");
    let (_, example) = guide.split_once("```c\n").unwrap();
    let (declarations, _) = example.split_once("```").unwrap();
    for abi in [Abi::X64Gcc, Abi::X64Windows] {
        let project = ProjectTypes::default();
        let catalog = parse_headers(&[header(declarations)], abi, &project, ROOT).unwrap();
        let mut options = catalog.all(ROOT);
        options.selected = BTreeSet::from([id(catalog.store(), "Node")]);
        let plan = catalog.preview(&project, abi, &options).unwrap();
        let store = plan.result().store();
        let node = id(store, "Node");
        let layout = store.layouts(abi).record(TypeRef::User(node)).unwrap();
        assert_eq!(layout.layout, Layout { size: 24, align: 1 });
        assert_eq!(layout.members[4].unwrap().offset, 8);
        assert_eq!(layout.members[5].unwrap().offset, 16);
        assert!(record(store, "Visit").refers_to(node));
        assert!(store.find(ROOT, "State").is_none());
        assert_eq!(store.len(), 2);
    }
}

#[test]
fn ordered_headers_match_native_c_offsets_and_bind_forward_and_callback_references() {
    for abi in Abi::ALL {
        let project = ProjectTypes::default();
        let catalog = fixture(&project, abi);
        let ptr = abi.organization().pointer_size();
        let store = catalog.store();
        let frame = id(store, "Frame");
        let Kind::Struct(c) = &record(store, "Frame").kind else {
            panic!()
        };
        assert_eq!(c.packing, Packing::Value(1));
        assert_eq!(c.fields[6].ty, Ty::pointer(Ty::user(frame)));
        let f = store.layouts(abi).record(TypeRef::User(frame)).unwrap();
        assert!(f.flexible);
        assert_eq!(
            f.layout,
            Layout {
                size: 16 + 2 * ptr,
                align: 1
            }
        );
        let m = |i: usize| f.members[i].unwrap();
        assert_eq!((m(1).offset, m(1).first_bit, m(2).first_bit), (4, 0, 3));
        assert_eq!((m(4).offset, m(5).offset, m(6).offset), (6, 10, 16));
        assert_eq!(m(8).offset, 16 + 2 * ptr);
        assert_eq!(
            layout(store, "Queue", abi),
            Layout {
                size: 4 * ptr,
                align: ptr
            }
        );
        let Kind::Struct(c) = &record(store, "Queue").kind else {
            panic!()
        };
        assert_eq!(
            c.fields[1].ty,
            Ty::pointer(Ty::array(Ty::builtin(B::UInt16), 3))
        );
        assert_eq!(c.fields[2].ty, Ty::array(Ty::user(id(store, "Visitor")), 2));
        let visitor = callback(store, "Visitor");
        assert_eq!(visitor.params[0].ty, Ty::pointer(Ty::user(frame)));
        assert_eq!(visitor.params[1].ty, Ty::pointer(Ty::builtin(B::UChar)));
        let Kind::FunctionDef(shape) = &record(store, "inspect").kind else {
            panic!()
        };
        assert!(shape.varargs);
        let Kind::Enum { signed, values, .. } = &record(store, "Attributes").kind else {
            panic!()
        };
        assert!(*signed);
        assert_eq!(
            values.iter().map(|v| v.value).collect::<Vec<_>>(),
            [-1, 0, 4, 7, 6]
        );
        let sources = &catalog.provenance(frame).unwrap().sources;
        assert_eq!(sources[0].kind, SourceKind::Header);
        assert_eq!(sources[0].name, "frame.h");
        assert_eq!(sources[0].line, Some(6));
        assert!(
            catalog
                .diagnostics()
                .iter()
                .any(|d| d.contains("Ignored #include"))
        );
        assert!(
            catalog
                .diagnostics()
                .iter()
                .any(|d| d.contains("qualifiers"))
        );
        assert!(
            catalog
                .diagnostics()
                .iter()
                .any(|d| d.contains("prototypes"))
        );
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn native_gcc_accepts_fixture_layout_assertions() {
    // Only this checked-in fixture goes to a compiler. The application
    // never invokes a compiler or processes a header's include paths.
    let result = std::process::Command::new("gcc")
        .args(["-std=c11", "-pedantic-errors", "-fsyntax-only"])
        .arg(fixtures().join("layout.c"))
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn header_order_is_explicit_and_includes_cannot_supply_definitions() {
    let types = ProjectTypes::default();
    let frame = read_header(&fixtures().join("frame.h")).unwrap();
    let shared = read_header(&fixtures().join("shared.h")).unwrap();
    for files in [vec![frame.clone()], vec![frame, shared]] {
        let error = parse_headers(&files, ABI, &types, ROOT).unwrap_err();
        assert!(
            error.contains("frame.h:7:") && error.contains("Unknown type Ticket"),
            "{error}"
        );
    }
    let invalid = read_header(&fixtures().join("unsupported.h")).unwrap();
    let error = parse_headers(&[invalid], ABI, &types, ROOT).unwrap_err();
    assert!(
        error.contains("unsupported.h:3:1") && error.contains("Conditional"),
        "{error}"
    );
    assert!(types.pristine());
}

#[test]
fn enum_arithmetic_obeys_integer_width_suffixes_and_precedence() {
    let c = read(
        "
        typedef unsigned short Small;
        enum Mode : Small { BASE = 010 + 0b11, MASK = (BASE << 2) ^ (2 * 3 + 1), LETTER = 'A', };
        enum Wide : uint64_t { HIGH = 1ULL << 63, ALL = ~0ULL, WRAP = ALL + 1ULL };
        typedef uint8_t Message[(LETTER - 64) + MASK];
    ",
        ABI,
    )
    .unwrap();
    let Kind::Enum {
        size,
        signed,
        values,
    } = &record(c.store(), "Wide").kind
    else {
        panic!()
    };
    assert_eq!((*size, *signed), (8, false));
    assert_eq!(
        values.iter().map(|v| v.value as u64).collect::<Vec<_>>(),
        [1 << 63, u64::MAX, 0]
    );
    assert_eq!(layout(c.store(), "Mode", ABI).size, 2);
    assert_eq!(layout(c.store(), "Message", ABI).size, 44);
    let source = "enum Width : uint64_t { LAST = ~0UL };";
    for (abi, last) in [(ABI, u64::MAX), (Abi::X64Windows, u32::MAX as u64)] {
        let c = read(source, abi).unwrap();
        let Kind::Enum { values, .. } = &record(c.store(), "Width").kind else {
            panic!()
        };
        assert_eq!(values[0].value as u64, last);
    }
}

#[test]
fn abstract_function_parameters_adjust_to_pointers_without_stealing_grouped_names() {
    let declarations = "
        typedef int Word;
        typedef void Accept(int (Word));
        typedef void Explicit(int (*)(Word));
        typedef void Register(int ());
        typedef void Empty(int (*)(void));
        typedef void Complex(int *(const Word *, unsigned long));
        typedef void ExplicitComplex(int *(*)(const Word *, unsigned long));
        int helper(void);
        struct Tag;
        typedef void Numbers(int (value), int (helper), int (Tag));
        typedef void Hidden(int Word, void (*callback)(int (Word)));
        typedef void Scalar(int Word, void (*callback)(int Word));
        typedef void Visible(void (*callback)(int Word), int (Word));
        typedef void Pointer(void (*callback)(int Word), int (*)(Word));
    ";
    for abi in [Abi::X64Gcc, Abi::X64Windows, Abi::X86Windows] {
        for parser in [parse_headers, parse_preprocessed_headers] {
            let catalog =
                parser(&[header(declarations)], abi, &ProjectTypes::default(), ROOT).unwrap();
            let store = catalog.store();
            let params = |name| {
                let Kind::FunctionDef(shape) = &record(store, name).kind else {
                    panic!("expected a function definition");
                };
                &shape.params
            };
            for (abstract_name, explicit) in [
                ("Accept", "Explicit"),
                ("Register", "Empty"),
                ("Complex", "ExplicitComplex"),
            ] {
                let args = params(abstract_name);
                assert_eq!(args, params(explicit), "{abi:?} {abstract_name}");
                assert_eq!(args.len(), 1);
                assert!(args[0].name.is_empty());
                assert!(
                    matches!(&args[0].ty, Ty::Pointer { to, .. } if matches!(**to, Ty::Function(_)))
                );
            }
            let numbers = params("Numbers");
            assert_eq!(numbers.len(), 3);
            for (param, name) in numbers.iter().zip(["value", "helper", "Tag"]) {
                assert_eq!(param.name, name);
                assert_eq!(param.ty, Ty::builtin(B::Int));
            }
            // A parameter hides a typedef only until its prototype ends.
            assert_eq!(params("Hidden"), params("Scalar"));
            assert_eq!(params("Visible"), params("Pointer"));
        }
    }
}

#[test]
fn abstract_callback_parameters_resolve_project_typedefs() {
    let types = installed(&ProjectTypes::default(), "typedef unsigned long Word;");
    let c = parse(
        &types,
        "typedef void (*Accept)(int (Word)); typedef void (*Explicit)(int (*)(Word));",
    );
    assert_eq!(
        callback(c.store(), "Accept"),
        callback(c.store(), "Explicit")
    );
}

#[test]
fn attributes_alignment_width_and_conventions_use_the_binary_abi() {
    let c = read(
        "
        typedef unsigned int uint32_t;
        typedef unsigned short wchar_t;
        #pragma pack(push, 1)
        typedef struct { char a; uint32_t b; } Tiny;
        #pragma pack(pop)
        struct Wide { char a; _Alignas(16) int value; };
        typedef struct __declspec(align(16)) Aligned { int n; } Aligned;
        typedef void VOID;
        typedef unsigned __int64 (WINAPI *Hook)(VOID);
    ",
        Abi::X86Windows,
    )
    .unwrap();
    let store = c.store();
    assert_eq!(layout(store, "Tiny", c.abi()), Layout { size: 5, align: 1 });
    assert_eq!(
        layout(store, "Wide", c.abi()),
        Layout {
            size: 32,
            align: 16
        }
    );
    assert_eq!(
        layout(store, "Aligned", c.abi()),
        Layout {
            size: 16,
            align: 16
        }
    );
    assert!(store.find(ROOT, "uint32_t").is_none());
    assert!(c.diagnostics().iter().any(|d| d.contains("built-in")));
    assert_eq!(callback(store, "Hook").convention, Convention::Stdcall);
    assert!(callback(store, "Hook").params.is_empty());
    let packed = "typedef struct __attribute__((packed)) { char a; uint32_t b; } Tiny;";
    assert_eq!(
        layout(read(packed, ABI).unwrap().store(), "Tiny", ABI),
        Layout { size: 5, align: 1 }
    );
    assert!(
        read(packed, Abi::X86Windows)
            .unwrap_err()
            .contains("ABI mismatch")
    );
    assert!(
        read(
            "typedef int (__stdcall *Log)(const char *fmt, ...);",
            Abi::X86Windows
        )
        .unwrap_err()
        .contains("variadic")
    );
    for text in [
        "typedef int (WINAPI *F)(int);",
        "typedef unsigned long uint32_t;",
        "typedef short uint16_t;",
    ] {
        assert!(
            read(text, ABI).unwrap_err().contains("ABI mismatch"),
            "{text}"
        );
    }
}

#[test]
fn fixed_enum_types_survive_constant_references_and_narrow_values_promote_to_int() {
    let catalog = read(
        "
        enum Counts : uint32_t { ZERO = 0, MAXIMUM = ~ZERO };
        enum Small : uint8_t { BYTE = 1 };
        enum Big : uint64_t { ONE = 1, LARGE = ONE << 40 };
        typedef char Bytes[(~ZERO / 268435456) + 1];
        typedef char Promoted[3 + ~BYTE];
    ",
        ABI,
    )
    .unwrap();
    assert_eq!(layout(catalog.store(), "Bytes", ABI).size, 16);
    assert_eq!(layout(catalog.store(), "Promoted", ABI).size, 1);
    let Kind::Enum { values, .. } = &record(catalog.store(), "Big").kind else {
        panic!()
    };
    assert_eq!(values[1].value, 1 << 40);
    for source in [
        "typedef uint32_t size_t;",
        "typedef uint64_t ptrdiff_t;",
        "typedef uint16_t wchar_t;",
        "enum Bad { BAD = (-2147483647 - 1) % -1 };",
    ] {
        assert!(read(source, ABI).is_err(), "{source}");
    }
}

#[test]
fn an_aligned_inline_member_keeps_its_unpadded_type_and_its_own_alignment() {
    let source = "struct S { char a; _Alignas(16) struct { int x; } m; char b; };";
    let catalog = read(source, ABI).unwrap();
    let store = catalog.store();
    let s = store
        .layouts(ABI)
        .record(TypeRef::User(id(store, "S")))
        .unwrap();
    assert_eq!(
        s.layout,
        Layout {
            size: 32,
            align: 16
        }
    );
    assert_eq!(s.members[1].unwrap().offset, 16);
    assert_eq!(s.members[2].unwrap().offset, 20);
    assert_eq!(layout(store, "S_m", ABI).size, 4);
}

#[test]
fn tags_are_separate_from_aliases_and_anonymous_names_are_relative_to_their_parent() {
    let c = read(
        "typedef struct { int x; } T; struct Holder { struct T *p; T *q; };",
        ABI,
    )
    .unwrap();
    let store = c.store();
    assert!(matches!(record(store, "T").kind, Kind::Struct(_)));
    assert!(matches!(record(store, "struct_T").kind, Kind::Opaque(_)));
    let holder = record(store, "Holder");
    assert!(holder.refers_to(id(store, "T")) && holder.refers_to(id(store, "struct_T")));
    assert!(c.diagnostics().iter().any(|d| d.contains("share a name")));

    let packet = "struct Packet { union { int x; }; union { char y; }; };";
    let before = installed(&ProjectTypes::default(), packet);
    let after = installed(&before, &format!("typedef int Extra; {packet}"));
    assert_eq!(after.store().len(), before.store().len() + 1);
    assert_eq!(id(before.store(), "Packet"), id(after.store(), "Packet"));
}

#[test]
fn forwards_embedded_by_value_use_a_concrete_project_type_and_bad_layouts_locate_the_source() {
    let original = installed(&ProjectTypes::default(), "struct X { int i; };");
    let c = parse(
        &original,
        "typedef struct X X; typedef X Alias; struct W { Alias x; };",
    );
    let after = c.preview(&original, ABI, &c.all(ROOT)).unwrap().after;
    assert_eq!(layout(after.store(), "W", ABI).size, 4);
    assert!(record(after.store(), "Alias").refers_to(id(original.store(), "X")));
    assert_eq!(c.ids().len(), 2);
    let error = read("\nstruct Bad { struct Missing member; };", ABI).unwrap_err();
    assert!(
        error.starts_with("example.h:2:1:") && error.contains("Bad"),
        "{error}"
    );
}

#[test]
fn project_type_lookup_pins_only_reachable_definitions_and_adjusts_typedef_parameters() {
    let types = installed(
        &ProjectTypes::default(),
        "
        struct Element { int key; };
        typedef struct Element Array[8];
        typedef int Compare(const struct Element *, const struct Element *);
        struct Other { int unused; };
    ",
    );
    let catalog = parse(
        &types,
        "
        struct Container { struct Element item; };
        typedef void (*Work)(Array, Compare comparator, void (*done)(int));
    ",
    );
    assert_eq!(catalog.ids().len(), 2);
    let plan = catalog.preview(&types, ABI, &catalog.all(ROOT)).unwrap();
    assert_eq!(plan.changes(), 2);
    assert_eq!(
        plan.rows
            .iter()
            .filter(|r| r.decision == Decision::ProjectDependency)
            .count(),
        2
    );
    let store = plan.result().store();
    let args = &callback(store, "Work").params;
    assert_eq!(
        args[0].ty,
        Ty::pointer(Ty::user(id(types.store(), "Element")))
    );
    assert_eq!(
        args[1].ty,
        Ty::pointer(Ty::user(id(types.store(), "Compare")))
    );
    assert_eq!(layout(store, "Container", ABI).size, 4);
    assert!(
        catalog
            .preview(plan.result(), ABI, &catalog.all(ROOT))
            .is_err()
    );
    assert!(
        catalog
            .preview(&types, ABI, &catalog.all(CategoryId(7)))
            .is_err()
    );
}

#[test]
fn category_disambiguation_does_not_guess_an_arbitrary_project_record() {
    let mut project = ProjectTypes::default();
    let (folder, _) = project
        .commit(ABI, |edit| {
            let mut add = |name, base| {
                let category = edit.add_category(ROOT, name)?;
                let mut r = TypeRecord::new("Counter", Kind::typedef(Ty::builtin(base)));
                r.category = category;
                edit.insert(r)?;
                Ok::<_, String>(category)
            };
            add("One", B::UInt16)?;
            add("Two", B::UInt64)
        })
        .unwrap();
    let headers = [header("typedef Counter Counts[3];")];
    assert!(
        parse_headers(&headers, ABI, &project, ROOT)
            .unwrap_err()
            .contains("Ambiguous")
    );
    let c = parse_headers(&headers, ABI, &project, folder).unwrap();
    let plan = c.preview(&project, ABI, &c.all(folder)).unwrap();
    let store = plan.result().store();
    let counts = store.find(folder, "Counts").unwrap();
    assert_eq!(
        store
            .layouts(ABI)
            .record(TypeRef::User(counts.id))
            .unwrap()
            .layout
            .size,
        24
    );
}

#[test]
fn invalid_and_unsupported_inputs_fail_without_a_partial_result() {
    for text in [
        "#define N 3\nstruct A { int n[N]; };",
        "#import \"file\"\ntypedef int X;",
        "#pragma pack(push, 1)\ntypedef char T;",
        "#pragma pack(pop)\ntypedef int X;",
        "#pragma pack(3)\ntypedef int T;",
        "#ifndef F\n#define G\ntypedef int X;\n#endif",
        "struct A {\n#pragma pack(1)\n int a; };",
        "struct A { int a; /*",
        "struct Node { struct Node n; };",
        "struct Bad { struct Unknown member; };",
        "union U; struct U { int a; };",
        "struct S { int duplicate, duplicate; };",
        "typedef short Good; typedef unsigned short Good;",
        "class A { int n; };",
        "typedef struct Bad { int n[]; int more; } Bad;",
        "struct S { int n[0]; };",
        "struct B { char n:10; };",
        "struct B { void thing; };",
        "typedef int A[0x1000000];",
        "typedef void (*Call)(void x);",
        "int code(void) { return 1; }",
        "int x = 1;",
        "enum Big : uint8_t { N = 256 };",
        "enum E { N = 1 / 0 };",
        "enum E { N = 1 << 32 };",
        "enum E { N = 1++1 };",
        "enum E { N = 0xfffffffffffffffffULL };",
        "enum E { N = 2147483647 + 1 };",
        "enum E { N = sizeof(int) };",
        "typedef int Alpha;\0typedef int Beta;",
        "typedef int T __attribute__((mode(QI)));",
        "#include <fake.h>\n",
        "typedef int A[EXTERNAL];",
        "typedef int *;",
    ] {
        let error = read(text, ABI).unwrap_err();
        assert!(!error.is_empty(), "{text}");
    }
}

#[test]
fn directive_state_is_local_and_diagnostics_stay_bounded_across_a_batch() {
    let packed = header("#pragma pack(1)\nstruct Packed { char flag; int value; };");
    let natural = header("struct Natural { char flag; int value; };");
    let c = parse_headers(&[packed, natural], ABI, &ProjectTypes::default(), ROOT).unwrap();
    assert_eq!(layout(c.store(), "Packed", ABI).size, 5);
    assert_eq!(layout(c.store(), "Natural", ABI).size, 8);
    let too_deep = format!(
        "{}typedef char Byte;\n{}",
        "#pragma pack(push, 1)\n".repeat(33),
        "#pragma pack(pop)\n".repeat(33)
    );
    assert!(
        read(&too_deep, ABI)
            .unwrap_err()
            .contains("Too many nested")
    );
    let headers: Vec<_> = (0..MAX_HEADERS).map(|i| Header {
        name: format!("file{i}.h"),
        text: format!("#include <unavailable.h>\n#include \"still-ignored.h\"\nextern const int *get{i}();"),
    }).collect();
    let c = parse_headers(&headers, ABI, &ProjectTypes::default(), ROOT).unwrap();
    assert_eq!(c.ids().len(), MAX_HEADERS);
    assert_eq!(c.diagnostics().len(), 65);
    assert!(c.diagnostics().last().unwrap().contains("omitted"));
}

#[test]
fn aggregate_byte_token_depth_and_file_budgets_are_enforced() {
    for text in [
        format!(
            "typedef void Call({}void{});",
            "int (".repeat(500),
            ")".repeat(500)
        ),
        format!("typedef int {}X;", "*".repeat(500)),
        format!("typedef int {}X{};", "(".repeat(500), ")".repeat(500)),
        format!("enum E {{ N = {}0 }};", "~".repeat(500)),
        format!("{}int n; {};", "struct { ".repeat(500), "} x;".repeat(500)),
        format!("typedef int {};", "a".repeat(129)),
        format!("{}typedef int X;", ";".repeat(200_001)),
    ] {
        assert!(read(&text, ABI).is_err());
    }
    for headers in [
        vec![header(";"); MAX_HEADERS + 1],
        vec![header(&" ".repeat(MAX_HEADER_BYTES / 2 + 1)); 2],
    ] {
        assert!(parse_headers(&headers, ABI, &ProjectTypes::default(), ROOT).is_err());
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("local.h");
    std::fs::write(&path, [0xff, 0xfe]).unwrap();
    assert!(read_header(&path).is_err());
    std::fs::File::create(&path)
        .unwrap()
        .set_len(MAX_HEADER_BYTES as u64 + 1)
        .unwrap();
    assert!(read_header(&path).is_err());
    assert!(read_header(dir.path()).is_err());
    #[cfg(unix)]
    assert!(read_header(Path::new("/dev/null")).is_err());
}
