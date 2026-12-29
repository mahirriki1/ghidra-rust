use super::*;
use crate::{
    analysis::tests::raw_x86,
    semantic::{AccessKind, SemanticInfo},
};

fn decompile(code: &[u8]) -> (String, SemanticInfo) {
    let mut program = raw_x86(code.to_vec());
    program.program.set_function_name(0x1000, "sample").unwrap();
    let (text, mappings, semantics) =
        crate::decompile::render(&mut program.program, 0x1000, &program.info.sections).unwrap();
    crate::selection::validate_mappings(&text, &mappings, &program.info.sections).unwrap();
    semantics
        .validate(&text, 0x1000, &program.info.sections)
        .unwrap();
    (text, semantics)
}

#[test]
fn read_only_calls_need_a_full_immutable_aligned_nonimport_slot() {
    let image = |slot: u64, ro: bool, size: u64| {
        // call qword ptr [rip+disp32]; ret ... leaf: ret ... pointer
        let mut bytes = vec![0xff, 0x15];
        bytes.extend(((slot - 0x1006) as u32).to_le_bytes());
        bytes.extend([0xc3, 0x90, 0xc3]);
        bytes.resize((slot - 0x1000) as usize, 0);
        bytes.extend(0x1008u64.to_le_bytes());
        let mut p = raw_x86(bytes);
        p.info.format = "PE".into();
        p.info.sections[0].size = 9;
        p.info.sections[0].file_size = 9;
        p.info.sections.push(SectionInfo {
            name: ".pointers".into(),
            address: slot,
            size: 8,
            file_size: size,
            executable: false,
            file_offset: slot - 0x1000,
        });
        p.info.functions = vec![FunctionInfo {
            address: 0x1008,
            name: "leaf".into(),
        }];
        p.native = Image {
            read_only: if ro {
                vec![(slot, slot + size)]
            } else {
                vec![]
            },
            pe_base: Some(0x1000),
        };
        p
    };
    let mut p = image(0x1010, true, 8);
    assert_eq!(
        p.graph(0x1000).unwrap().calls[0].inferred,
        Some(IndirectTarget {
            target: 0x1008,
            pointer_slot: Some(0x1010)
        })
    );
    for mut negative in [
        image(0x1010, false, 8),
        image(0x1010, true, 7),
        image(0x1011, true, 8),
    ] {
        assert_eq!(
            negative.graph(0x1000).unwrap().calls[0].navigation_target(),
            None
        );
    }
    p.pe_imports.insert(0x1010, "external".into());
    assert_eq!(p.graph(0x1000).unwrap().calls[0].navigation_target(), None);
    p.pe_imports.clear();
    p.info.functions.clear();
    assert_eq!(p.graph(0x1000).unwrap().calls[0].navigation_target(), None);
}

#[test]
fn fixed_table_lookups_require_both_links_and_a_constant_in_range_slot() {
    let make = |op: &[u8], vector: u64, split: u64| {
        // mov rax,[rip+0x19] ; call [rax+8] ; ret
        let mut bytes = vec![0x48, 0x8b, 5, 0x19, 0, 0, 0];
        bytes.extend_from_slice(op);
        bytes.push(0xc3);
        bytes.resize(0x10, 0x90);
        bytes.extend([0xc3, 0xc3]);
        bytes.resize(0x20, 0);
        bytes.extend(vector.to_le_bytes());
        bytes.extend(0x1010u64.to_le_bytes());
        bytes.extend(0x1011u64.to_le_bytes());
        let mut p = raw_x86(bytes);
        p.info.format = "PE".into();
        p.info.sections[0].size = 0x12;
        p.info.sections[0].file_size = 0x12;
        p.info.sections.push(SectionInfo {
            name: ".callbacks".into(),
            address: 0x1020,
            size: 24,
            file_size: 24,
            executable: false,
            file_offset: 0x20,
        });
        p.info.functions = vec![
            FunctionInfo {
                address: 0x1010,
                name: "one".into(),
            },
            FunctionInfo {
                address: 0x1011,
                name: "two".into(),
            },
        ];
        p.native = Image {
            read_only: if split == 0 {
                vec![(0x1020, 0x1038)]
            } else {
                vec![(0x1020, split), (split, 0x1038)]
            },
            pe_base: Some(0x1000),
        };
        p
    };
    let second = [0xff, 0x50, 8];
    let mut p = make(&second, 0x1028, 0);
    assert_eq!(
        p.graph(0x1000).unwrap().calls[0].inferred,
        Some(IndirectTarget {
            target: 0x1011,
            pointer_slot: Some(0x1030),
        })
    );
    for mut rejected in [
        make(&second, 0x1028, 0x1030), // crosses a read-only range boundary
        make(&[0xff, 0x14, 0xc8], 0x1028, 0), // dynamic index
        make(&[0x48, 0x83, 0xc0, 1, 0xff, 0xd0], 0x1010, 0), // shifted code
    ] {
        assert!(
            rejected.graph(0x1000).unwrap().calls[0]
                .navigation_target()
                .is_none()
        );
    }
    for imported in [0x1020, 0x1030] {
        let mut p = make(&second, 0x1028, 0);
        p.pe_imports.insert(imported, "external".into());
        assert!(p.graph(0x1000).unwrap().calls[0].inferred.is_none());
    }
}

#[test]
fn mixed_member_loads_have_exact_sites_without_assigning_a_structure() {
    // movzx eax, byte [rdi]; add eax, dword [rdi+4]; ret
    let (text, semantics) = decompile(&[0x0f, 0xb6, 7, 3, 0x47, 4, 0xc3]);
    let reads: Vec<_> = semantics
        .recovery
        .iter()
        .filter(|f| f.kind == AccessKind::FieldRead)
        .map(|f| (f.offset, f.bytes, f.pc))
        .collect();
    assert_eq!(
        reads,
        [(0, 1, 0x1000), (4, 4, 0x1003)],
        "{text}\n{semantics:#?}"
    );
    assert!(!text.contains("field_"));
}

#[test]
fn indexed_uniform_and_conflicting_loads_do_not_become_fields() {
    for code in [
        &[0x8b, 7, 3, 0x47, 4, 0xc3][..],   // two same-width words
        &[0x0f, 0xb6, 7, 3, 4, 0xb7, 0xc3], // [rdi+rsi*4]
        &[0x8b, 7, 0x0f, 0xb6, 0x4f, 2, 1, 0xc8, 0xc3], // byte overlapping dword
    ] {
        let (text, semantics) = decompile(code);
        assert!(
            !semantics.recovery.iter().any(|f| f.kind.field()),
            "{text}\n{semantics:#?}"
        );
    }
}

#[test]
fn slot_call_shape_does_not_resolve_an_unknown_object() {
    // mov rax,[rdi]; call [rax+8]; ret
    let code = [0x48, 0x8b, 7, 0xff, 0x50, 8, 0xc3];
    let mut program = raw_x86(code.to_vec());
    let graph = program.graph(0x1000).unwrap();
    assert_eq!(graph.calls.len(), 1);
    assert_eq!(graph.calls[0].navigation_target(), None);
    let (text, semantics) = decompile(&code);
    assert!(
        semantics.recovery.iter().any(|f| {
            f.kind == AccessKind::TableCall && f.offset == 8 && f.bytes == 8 && f.pc == 0x1003
        }),
        "{text}\n{semantics:#?}"
    );
    let (_, plain) = decompile(&[0xff, 0x57, 8, 0xc3]); // direct load of one callback field
    assert!(
        !plain
            .recovery
            .iter()
            .any(|f| f.kind == AccessKind::TableCall)
    );
}

#[test]
fn two_address_taken_stack_locals_keep_distinct_storage_and_verified_print_marks() {
    // Two initialized four-byte slots followed by a call consuming their addresses.
    let mut code = vec![
        0x48, 0x83, 0xec, 0x18, // sub rsp,24
        0x89, 0x7c, 0x24, 0x0c, // [rsp+12] = edi
        0x89, 0x74, 0x24, 0x08, // [rsp+8] = esi
        0x48, 0x8d, 0x7c, 0x24, 0x0c, // rdi = &first
        0x48, 0x8d, 0x74, 0x24, 0x08, // rsi = &second
        0xe8, 0x15, 0, 0, 0, // call 1030
        0x03, 0x44, 0x24, 0x08, // add eax,[rsp+8]
        0x03, 0x44, 0x24, 0x0c, // add eax,[rsp+12]
        0x48, 0x83, 0xc4, 0x18, 0xc3,
    ];
    code.resize(0x30, 0x90);
    code.extend([0x8b, 7, 3, 6, 0xc3]);
    let (text, semantics) = decompile(&code);
    let mut offsets = BTreeSet::new();
    for fact in &semantics.recovery {
        if fact.kind != AccessKind::StackAddress {
            continue;
        }
        let local = &semantics.locals[fact.local];
        offsets.insert(local.identity.offset as i64);
        assert_eq!(fact.bytes, 4);
        let mut uses = semantics.tokens.iter().filter(|t| {
            t.kind
                == crate::semantic::TokenKind::Local {
                    local: Some(fact.local),
                }
        });
        assert!(
            uses.any(|t| text[..t.start].ends_with('&')),
            "{text}\n{semantics:#?}"
        );
    }
    assert_eq!(
        offsets,
        BTreeSet::from([-16, -12]),
        "{text}\n{semantics:#?}"
    );
}
