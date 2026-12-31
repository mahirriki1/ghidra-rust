use super::*;
use crate::{
    analysis::tests::{raw_aarch64, raw_x86},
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
fn aarch64_constant_blr_requires_a_known_aligned_nonfallthrough_destination() {
    let candidate = |destination: u32| {
        let bytes = [
            0xd2800008 | (destination << 5), // movz x8, #destination
            0xd63f0100,                      // blr x8
            0xd65f03c0,                      // ret
            0xd503201f,                      // nop
            0xd65f03c0,                      // leaf: ret
        ]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
        let mut program = raw_aarch64(bytes);
        program.info.functions = [0x1000, 0x1008, 0x1010]
            .map(|address| FunctionInfo {
                address,
                name: format!("f{address:x}"),
            })
            .into();
        let graph = program.graph(0x1000).unwrap();
        let listing = program
            .listing(&[0x1000], ListingLimits::default())
            .unwrap();
        assert_eq!(graph.calls, listing[0].view.as_ref().unwrap().calls);
        let call = graph.call_at(0x1004).unwrap();
        assert_eq!(call.target, None);
        if destination == 0x1010 {
            let removed = program
                .definitions
                .prepare(
                    program.info.clone(),
                    Default::default(),
                    crate::listing_edits::Change::Remove(0x1010),
                    &[],
                    std::iter::once(&graph),
                    None,
                )
                .unwrap();
            assert!(removed.definitions.validate_view(&graph).is_err());
            program.definitions = removed.definitions;
            // Even during an inventory transition an excluded target cannot
            // be reintroduced from a pointer observed in the displayed walk.
            let refreshed = program.graph(0x1000).unwrap();
            assert_eq!(refreshed.call_at(0x1004).unwrap().navigation_target(), None);
            program.info.functions = removed.functions;
            let listing = program
                .listing(&[0x1000], ListingLimits::default())
                .unwrap();
            assert_eq!(listing[0].view.as_ref().unwrap().calls, refreshed.calls);
        }
        call.navigation_target()
    };
    assert_eq!(candidate(0x1010), Some(0x1010));
    for ambiguous in [0x1011, 0x1008, 0x100c, 0x1020] {
        assert_eq!(candidate(ambiguous), None);
    }
}

#[test]
fn aarch64_byte_and_word_loads_retain_their_exact_instruction_addresses() {
    let bytes = [
        0x39400009, // ldrb w9,[x0]
        0xb9400408, // ldr w8,[x0,#4]
        0x0b090100, // add w0,w8,w9
        0xd65f03c0, // ret
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    let mut p = raw_aarch64(bytes);
    p.program.set_function_name(0x1000, "read_pair").unwrap();
    let (text, mappings, code) =
        crate::decompile::render(&mut p.program, 0x1000, &p.info.sections).unwrap();
    crate::selection::validate_mappings(&text, &mappings, &p.info.sections).unwrap();
    code.validate_in_image(&text, 0x1000, &p.info.sections, Some(&p.info.architecture))
        .unwrap();
    let reads: Vec<_> = code
        .recovery
        .iter()
        .filter(|f| f.kind == AccessKind::FieldRead)
        .map(|f| (f.offset, f.bytes, f.pc))
        .collect();
    assert_eq!(
        reads,
        [(0, 1, 0x1000), (4, 4, 0x1004)],
        "{text}\n{code:#x?}"
    );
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
            arm_mode: None,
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
fn a_spilled_callback_must_survive_every_intervening_memory_write() {
    let test = |middle: &[u8]| {
        let mut bytes = vec![
            0x48, 0x83, 0xec, 0x28, // sub rsp,40
            0xb8, 0x40, 0x10, 0, 0, // mov eax,1040h
            0x48, 0x89, 0x44, 0x24, 0x18, // mov [rsp+24],rax
            0x31, 0xc0, // xor eax,eax
        ];
        bytes.extend_from_slice(middle);
        bytes.extend([
            0x48, 0x8b, 0x54, 0x24, 0x18, // mov rdx,[rsp+24]
            0xff, 0xd2, // call rdx
            0x48, 0x83, 0xc4, 0x28, 0xc3,
        ]);
        bytes.resize(0x40, 0x90);
        bytes.push(0xc3);
        let mut p = raw_x86(bytes);
        p.info.functions = vec![FunctionInfo {
            name: "callback".into(),
            address: 0x1040,
        }];
        p.graph(0x1000)
            .unwrap()
            .calls
            .last()
            .unwrap()
            .navigation_target()
    };
    assert_eq!(test(&[]), Some(0x1040));
    assert_eq!(test(&[0x48, 0x89, 0x4c, 0x24, 0x10]), Some(0x1040)); // adjacent spill
    assert_eq!(test(&[0x88, 0x4c, 0x24, 0x1f]), None); // high byte overwritten
    assert_eq!(test(&[0x89, 0x4c, 0x24, 0x17]), None); // unaligned overlap
    assert_eq!(test(&[0x89, 0x0f]), None); // unknown pointer
    assert_eq!(test(&[0xff, 0xd1]), None); // another call
    assert_eq!(test(&[0x48, 0x89, 0xcc]), None); // replace SP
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
            arm_mode: None,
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
fn an_indexed_access_vetoes_a_mixed_width_header_only_on_its_own_base() {
    // The same first two instructions as mixed_member_loads, followed
    // by a dynamically indexed dword. The last instruction can refer to
    // the same buffer (RDI) or an independent array (RDX).
    let fields = |sib| {
        let (_, code) = decompile(&[0x0f, 0xb6, 7, 3, 0x47, 4, 3, 4, sib, 0xc3]);
        code.recovery
            .into_iter()
            .filter(|f| f.kind.field())
            .map(|f| (f.offset, f.bytes))
            .collect::<Vec<_>>()
    };
    assert!(fields(0xb7).is_empty()); // [rdi+rsi*4]
    assert_eq!(fields(0xb2), [(0, 1), (4, 4)]); // [rdx+rsi*4]
}

#[test]
fn a_joined_pointer_only_vetoes_the_layout_of_possible_inputs() {
    // The first two reads have mixed widths at constant offsets from RDI.
    // The indexed load after the join may also use RDI in the first case.
    let fields = |copy: [u8; 3]| {
        let mut code = vec![
            0x0f, 0xb6, 7, 3, 0x47, 4, // byte [rdi] + dword [rdi+4]
            0x85, 0xc9, 0x74, 3, // if ecx == 0 keep rdx
        ];
        code.extend(copy);
        code.extend([3, 4, 0xb2, 0xc3]); // add eax,[rdx+rsi*4]; ret
        let (_, result) = decompile(&code);
        result
            .recovery
            .into_iter()
            .filter(|fact| fact.kind.field())
            .map(|fact| (fact.offset, fact.bytes))
            .collect::<Vec<_>>()
    };
    assert!(fields([0x48, 0x89, 0xfa]).is_empty()); // rdx = rdi
    assert_eq!(fields([0x4c, 0x89, 0xc2]), [(0, 1), (4, 4)]); // rdx = r8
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
fn an_overwritten_stack_initializer_is_not_the_defining_instruction() {
    // The overwrite may be adjacent or hidden beyond a long run of
    // unrelated stores. A partially observed prefix cannot establish it.
    for intervening in [0, 70, 210] {
        let mut code = vec![
            0x48, 0x83, 0xec, 0x18, // sub rsp,24
            0x89, 0x7c, 0x24, 0x08, // [rsp+8] = edi (overwritten)
        ];
        for _ in 0..intervening {
            code.extend([0x89, 0x54, 0x24, 0x10]); // [rsp+16] = edx
        }
        code.extend([
            0x89, 0x74, 0x24, 0x08, // [rsp+8] = esi
            0x48, 0x8d, 0x7c, 0x24, 0x08, // rdi = &slot
            0xe8, 0x09, 0, 0, 0, // call leaf
            0x03, 0x44, 0x24, 0x08, // add eax,[rsp+8]
            0x48, 0x83, 0xc4, 0x18, 0xc3, 0x8b, 7, 0xc3, // leaf: mov eax,[rdi]; ret
        ]);
        let (text, info) = decompile(&code);
        let slot = info
            .recovery
            .iter()
            .find(|f| f.kind == AccessKind::StackAddress)
            .unwrap_or_else(|| panic!("{text}"));
        assert_eq!(info.locals[slot.local].identity.offset as i64, -16);
        assert!(!info.recovery.iter().any(|f| f.local == slot.local
            && f.kind == AccessKind::StackDefinition
            && f.pc == 0x1004));
    }
}

#[test]
fn an_overlapping_push_cannot_leave_an_older_stack_initializer_live() {
    let (text, info) = decompile(&[
        0x89, 0x7c, 0x24, 0xe8, // [rsp-24] = edi
        0x48, 0x83, 0xec, 0x10, // sub rsp,16
        0x56, // push rsi over the old initializer
        0x48, 0x8d, 0x3c, 0x24, // rdi = &slot
        0xe8, 8, 0, 0, 0, // call leaf
        0x03, 0x04, 0x24, // add eax,[rsp]
        0x48, 0x83, 0xc4, 0x18, 0xc3, 0x8b, 7, 0xc3, // leaf: mov eax,[rdi]; ret
    ]);
    let slot = info
        .recovery
        .iter()
        .find(|f| f.kind == AccessKind::StackAddress)
        .unwrap_or_else(|| panic!("{text}"));
    assert_eq!(info.locals[slot.local].identity.offset as i64, -24);
    assert!(
        !info.recovery.iter().any(|f| f.local == slot.local
            && f.kind == AccessKind::StackDefinition
            && f.pc == 0x1000),
        "{text}\n{info:x?}"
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
    let call = semantics
        .tokens
        .iter()
        .position(|t| t.kind == crate::semantic::TokenKind::Call { target: 0x1030 })
        .unwrap();
    let mut offsets = BTreeSet::new();
    for fact in &semantics.recovery {
        if fact.kind != AccessKind::StackAddress {
            continue;
        }
        let local = &semantics.locals[fact.local];
        offsets.insert(local.identity.offset as i64);
        assert_eq!(fact.bytes, local.identity.size);
        let (argument, definition_pc, address_pc, use_pc) = match local.identity.offset as i64 {
            -12 => (1, 0x1004, 0x100c, 0x101f),
            -16 => (2, 0x1008, 0x1011, 0x101b),
            offset => panic!("unexpected stack base {offset}"),
        };
        assert_eq!(fact.pc, address_pc);
        assert!(
            semantics.recovery.iter().any(|def| {
                def.local == fact.local
                    && def.kind == AccessKind::StackDefinition
                    && def.bytes == 4
                    && def.pc == definition_pc
            }),
            "{text}\n{semantics:#?}"
        );
        assert!(
            semantics.recovery.iter().any(|used| {
                used.local == fact.local
                    && used.kind == AccessKind::StackUse
                    && used.bytes == 4
                    && used.pc == use_pc
            }),
            "{text}\n{semantics:#?}"
        );
        let arg = &semantics.tokens[call + argument];
        assert_eq!(
            arg.kind,
            crate::semantic::TokenKind::Local {
                local: Some(fact.local)
            }
        );
        assert_eq!(&text[arg.start..arg.end], local.name);
        // Either an explicit address or an array decaying to its address.
        if !text[..arg.start].ends_with('&') {
            assert!(
                text[..arg.start].contains(&format!("{} [", local.name)),
                "{text}"
            );
        }
    }
    assert_eq!(
        offsets,
        BTreeSet::from([-16, -12]),
        "{text}\n{semantics:#?}"
    );
}
