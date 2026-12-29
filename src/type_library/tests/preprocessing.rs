use super::*;

fn preprocessed(files: &[Header], abi: Abi) -> Result<Catalog, String> {
    parse_preprocessed_headers(files, abi, &ProjectTypes::default(), ROOT)
}

#[test]
fn selected_root_expands_only_supplied_files_and_preserves_batch_history() {
    let files = ["selected.h", "slot.h"].map(|name| read_header(&fixtures().join(name)).unwrap());
    let error = preprocessed(&files[..1], ABI).expect_err("missing include");
    assert!(error.contains("Missing selected header slot.h"), "{error}");
    for (abi, size) in [
        (Abi::X86Windows, 24),
        (Abi::X64Windows, 40),
        (Abi::X64Darwin, 64),
        (Abi::X64Gcc, 64),
    ] {
        let project = ProjectTypes::default();
        let catalog = parse_preprocessed_headers(&files, abi, &project, ROOT).unwrap();
        let mut choices = catalog.all(ROOT);
        choices.selected = [id(catalog.store(), "RegisterBank")].into();
        let copied = catalog.preview(&project, abi, &choices).unwrap().after;
        let store = copied.store();
        assert_eq!(layout(store, "Slot", abi), Layout { size: 5, align: 1 });
        assert_eq!(layout(store, "RegisterBank", abi).size, size);
        let source = |name| &copied.provenance(id(store, name)).unwrap().sources[0];
        assert_eq!(source("Slot").name, "slot.h");
        assert_eq!(source("RegisterBank").line, Some(12));
        assert_eq!(source("Slot").sha256, source("RegisterBank").sha256);
        assert_eq!(source("Slot").kind, SourceKind::Preprocessed);
    }
}

#[test]
fn selected_headers_use_target_branches_macros_and_original_source_lines() {
    let root = header(
        r#"#define LENGTH(n) ((n) * 2)
#define ALIAS LENGTH
#define ROW(t, name, n) \
    t name[ALIAS(n)]
#if defined(_WIN64) && __SIZEOF_LONG__ == 4
# define COUNT 4
#elif defined(__LP64__) && !defined(_WIN32)
# define COUNT 8
#elif __SIZEOF_POINTER__ == 4
# define COUNT 2
#else
# error unsupported layout
#endif
#define SCALE 1
#include "row.h"
#include <row.h>
#undef SCALE
#define SCALE 8
struct Index { char tags[SCALE]; };
"#,
    );
    let row = Header {
        name: "row.h".into(),
        text: r#"#ifndef ROW_H
#define ROW_H 1
#include "row.h"
#pragma pack(push, SCALE)
struct Row {
    ROW(unsigned char, bytes, COUNT+1);
    unsigned int flags;
};
#pragma pack(pop)
#endif
"#
        .into(),
    };
    let mut files = [root, row];
    assert!(parse_headers(&files, ABI, &ProjectTypes::default(), ROOT).is_err());
    for (abi, count) in [
        (Abi::X64Windows, 4),
        (Abi::Aarch64Windows, 4),
        (Abi::X86Windows, 2),
        (Abi::X64Darwin, 8),
        (Abi::Aarch64Apple, 8),
        (Abi::X64Gcc, 8),
        (Abi::X86Gcc, 2),
    ] {
        let catalog = preprocessed(&files, abi).unwrap();
        let store = catalog.store();
        let source = |name| &catalog.provenance(id(store, name)).unwrap().sources[0];
        assert_eq!(
            layout(store, "Row", abi),
            Layout {
                size: (count + 1) * 2 + 4,
                align: 1
            }
        );
        assert_eq!(layout(store, "Index", abi).size, 8);
        assert_eq!(source("Row").kind, SourceKind::Preprocessed);
        assert_eq!(source("Row").name, "row.h");
        assert_eq!(source("Row").line, Some(5));
        assert_eq!(source("Index").line, Some(19));
        assert_eq!(source("Index").sha256, source("Row").sha256);
    }
    let digest = |files: &[Header], abi| {
        let c = preprocessed(files, abi).unwrap();
        c.provenance(id(c.store(), "Row")).unwrap().sources[0]
            .sha256
            .clone()
    };
    let before = digest(&files, ABI);
    assert_ne!(before, digest(&files, Abi::X64Darwin));
    files[0].text.push_str("// an input changed\n");
    assert_ne!(before, digest(&files, ABI));
}

#[test]
fn preprocessing_respects_guarded_includes_and_short_circuits_checked_conditions() {
    let files = [
        header(
            r#"#if (0xffffffff > -1) && (-1 < 1) && (0xffffffffffffffffU == -1) && (3 << 1) == 6
# if 0 && (1 / 0)
#  error unreachable
# elif 1 || (1 / 0)
#  include "valid.h"
#  include "valid.h"
# endif
#elif 1/0
# error later branch
#endif
#if UNKNOWN
# include "not-selected.h"
# pragma comment(lib, "untrusted.lib")
#endif
"#,
        ),
        Header {
            name: "valid.h".into(),
            text: "#pragma once\n/*a*/typedef/**/unsigned int Token;\n".into(),
        },
        Header {
            name: "unused.h".into(),
            text: "#error not included".into(),
        },
    ];
    let project = ProjectTypes::default();
    let catalog = parse_preprocessed_headers(&files, ABI, &project, ROOT).unwrap();
    assert_eq!(layout(catalog.store(), "Token", ABI).size, 4);
    assert!(catalog.diagnostics().iter().any(|m| m.contains("unused.h")));
    let plan = catalog.preview(&project, ABI, &catalog.all(ROOT)).unwrap();
    let after = plan.result();
    assert_eq!(
        after
            .provenance(id(after.store(), "Token"))
            .unwrap()
            .sources[0]
            .line,
        Some(2)
    );
}

#[test]
fn conditional_types_and_target_sizes_follow_the_selected_image() {
    let root = header(
        r#"#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__ || __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
# error requires little endian
#endif
#if __CHAR_BIT__ != 8 || __SIZEOF_SIZE_T__ != __SIZEOF_PTRDIFF_T__
# error missing target macros
#endif
#if (1 ? -1 : 1U/0) < 0 || (0 ? 1U << 64 : -1) < 0
# error unsigned conditional conversion lost
#endif
#if (1 ? -1 : (1U < 0)) >= 0 || (1 ? -1 : (1 << 1U)) >= 0
# error result type of a skipped operator was wrong
#endif
#if defined(_WIN32) ? __SIZEOF_WCHAR_T__ == 2 : defined(__APPLE__) ? __SIZEOF_WCHAR_T__ == 4 : __SIZEOF_LONG_LONG__ == 8
struct SystemWord {
    unsigned char wide[__SIZEOF_WCHAR_T__];
    unsigned char index[__SIZEOF_SIZE_T__];
};
#else
# error wrong target
#endif"#,
    );
    for (abi, size) in [
        (Abi::X86Windows, 6),
        (Abi::X64Windows, 10),
        (Abi::Aarch64Windows, 10),
        (Abi::X86Darwin, 8),
        (Abi::X64Darwin, 12),
        (Abi::Aarch64Apple, 12),
        (Abi::X86Gcc, 8),
        (Abi::X64Gcc, 12),
        (Abi::Aarch64Default, 12),
    ] {
        let catalog = preprocessed(std::slice::from_ref(&root), abi).unwrap();
        assert_eq!(layout(catalog.store(), "SystemWord", abi).size, size);
    }
}

#[test]
fn preprocessing_fails_closed_on_external_inputs_unsupported_forms_and_work_limits() {
    for bad in [
        "#include \"example.h\"",
        "#include \"../extra.h\"",
        "#include <absent.h>",
        "#include \"C:\\foo.h\"",
        "#include SOMETHING",
        "#include_next <loop.h>",
        "#pragma comment(lib, \"untrusted.lib\")",
        "#define BAD(x) #x",
        "#define PASTE(a,b) a##b",
        "#define F(...) int",
        "#define CYCLE NEXT\n#define NEXT CYCLE\nCYCLE",
        "#define F(a,b) int a;\nF(x)",
        "#define _WIN32 7\n#undef __SIZEOF_POINTER__",
        "#if __has_include(\"foo.h\")\n#endif",
        "#if 1\n#else\n#elif 0\n#endif",
        "#if 1 / 0\n#endif",
        "#if 0 ? 0 : (1 / 0)\n#endif",
        "#if 1 ? 1 : (1 + )\n#endif",
        "#if 1 ? 0\n#endif",
        "#if 1 ?: 2\n#endif",
        "#if 1 ? 1 : 2 : 3\n#endif",
        "#undef __BYTE_ORDER__",
        "#if 1 << 64\n#endif",
        "#if 9223372036854775807 + 1\n#endif",
        "#if TRUE",
        "#else",
        "#endif",
        "/*",
        "int x;\\",
        "#define A(x) x x x x x x x x\nA(A(A(A(A(A(A(A(A(1)))))))))",
    ] {
        let text = format!("typedef int Safe;\n{bad}");
        assert!(
            preprocessed(&[header(&text)], ABI).is_err(),
            "unexpectedly accepted {bad}"
        );
    }
    let duplicate = [header("typedef int X;"), header("typedef int Y;")];
    assert!(
        preprocessed(&duplicate, ABI)
            .unwrap_err()
            .contains("Duplicate")
    );
    let mut supplied = [
        header("#include \"err.h\""),
        header("//one\n//two\nstruct Broken { Unknown n; };"),
    ];
    supplied[1].name = "err.h".into();
    assert!(
        preprocessed(&supplied, ABI)
            .unwrap_err()
            .contains("err.h:3:")
    );
    supplied[1].text = "//one\n//two\nstruct Broken { $invalid; };".into();
    assert!(
        preprocessed(&supplied, ABI)
            .unwrap_err()
            .contains("err.h:3:")
    );
}
