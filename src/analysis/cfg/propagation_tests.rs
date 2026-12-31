//! Real engine lifts and the same graph builder used in discovery.
use super::*;
use crate::data_analysis::{DataCollector, address_sinks};

fn analyze(language: &str, bytes: Vec<u8>) -> (DataAnalysis, AddressAnalysis) {
    let (arch, width) = match language {
        "x86:LE:32:default:gcc" => ("x86", 4),
        "x86:LE:64:default:gcc" => ("x86-64", 8),
        _ => ("AArch64", 8),
    };
    let sections = [
        SectionInfo {
            arm_mode: None,
            name: ".text".into(),
            address: 0x1000,
            size: bytes.len() as u64,
            file_offset: 0,
            file_size: bytes.len() as u64,
            executable: true,
        },
        SectionInfo {
            arm_mode: None,
            name: ".data".into(),
            address: 0x2000,
            size: 64,
            file_offset: 512,
            file_size: 64,
            executable: false,
        },
    ];
    let mut program = Program::from_raw_bytes(bytes, language, 0x1000).unwrap();
    let sinks = address_sinks(&mut program, arch, width).unwrap();
    let mut data = DataCollector::new(&sections, "ram", width)
        .with_addresses(sinks)
        .with_propagation();
    let mut budget = MAX_INSTRUCTIONS;
    recover_graph_budgeted(
        &program,
        &Bounds {
            definitions: &Default::default(),
            sections: &sections,
            is_function: &|_| false,
            pe_ranges: &[],
            tail_entry: None,
        },
        0x1000,
        &mut budget,
        &Arc::default(),
        Some(&mut data),
    )
    .unwrap();
    let (data, addresses) = data.finish_all();
    (data, addresses.unwrap())
}

const PAGE: u32 = 0xb000_0001; // adrp x1, 0x2000
const ADD: u32 = 0x9100_4021; // add x1, x1, #0x10
const READ: u32 = 0xf940_0022; // ldr x2, [x1]
const NOP: u32 = 0xd503_201f;
const RET: u32 = 0xd65f_03c0;
const SKIP: u32 = 0xb400_0040; // cbz x0, .+8

fn arm(words: &[u32]) -> (DataAnalysis, AddressAnalysis) {
    analyze(
        "AARCH64:LE:64:v8A:default",
        words.iter().flat_map(|word| word.to_le_bytes()).collect(),
    )
}

#[test]
fn agreed_paths_complete_a_page_and_publish_each_access_once() {
    let (data, addresses) = arm(&[PAGE, SKIP, NOP, ADD, READ, RET]);
    assert_eq!(data.accesses_examined, 1);
    assert_eq!(data.unresolved_accesses, 0);
    assert_eq!(
        data.references,
        [DataReference {
            function: 0x1000,
            address: 0x1010,
            target: 0x2010,
            size: 8,
            access: DataAccess::Read,
            provenance: DataProvenance::Propagated,
        }]
    );
    assert_eq!(addresses.candidates_examined, 1);
    assert_eq!(
        addresses.references,
        [AddressReference {
            function: 0x1000,
            address: 0x100c,
            target: 0x2010,
            provenance: DataProvenance::Propagated,
        }]
    );
}

#[test]
fn late_conflict_missing_definition_call_and_partial_graph_veto_a_join() {
    for words in [
        [PAGE, SKIP, ADD, READ, RET],
        [NOP, SKIP, PAGE, READ, RET],
        [PAGE, SKIP, 0x9400_0002, READ, RET], // bl
        [PAGE, SKIP, 0xd63f_0100, READ, RET], // blr x8
        [PAGE, SKIP, 0x2a07_03e1, READ, RET], // mov w1, w7
        [PAGE, SKIP, 0xd400_0001, READ, RET], // svc #0
        [PAGE, SKIP, 0xd61f_0100, READ, RET], // br x8: missing successor
        [PAGE, SKIP, 0x1400_0008, READ, RET], // b outside the section
    ] {
        let (data, _) = arm(&words);
        assert!(data.references.is_empty(), "{words:x?}: {data:?}");
        assert_eq!(data.unresolved_accesses, 1);
    }
}

#[test]
fn back_edges_preserve_invariants_but_retract_changing_values_downstream() {
    for (body, resolved) in [(NOP, true), (ADD, false)] {
        // cbnz x0, .-8 returns to the first load. The load after the loop
        // must also lose its provisional constant when the induction changes.
        let (data, _) = arm(&[PAGE, READ, body, 0xb5ff_ffc0, READ, RET]);
        assert_eq!(data.accesses_examined, 2);
        assert_eq!(data.references.len(), if resolved { 2 } else { 0 });
        assert_eq!(data.unresolved_accesses, if resolved { 0 } else { 2 });
    }
    // The implicit caller of the entry supplies an unknown x1.
    let (data, _) = arm(&[READ, PAGE, 0xb5ff_ffc0, RET]);
    assert!(data.references.is_empty());
}

#[test]
fn x86_register_addresses_flow_across_branches_but_not_partial_writes_or_loads() {
    for language in ["x86:LE:32:default:gcc", "x86:LE:64:default:gcc"] {
        for (middle, resolved) in [
            ([0x90, 0x90], true),  // two nops
            ([0xb4, 0x20], false), // mov ah, 0x20
            ([0x8b, 0x00], false), // mov eax, [eax/rax]
            ([0xff, 0xd1], false), // call ecx/rcx
        ] {
            // mov eax, 0x2000; jz join; middle; join: mov [eax/rax+4], edx; ret
            let mut bytes = vec![0xb8, 0, 0x20, 0, 0, 0x74, 2];
            bytes.extend(middle);
            bytes.extend([0x89, 0x50, 4, 0xc3]);
            let (data, _) = analyze(language, bytes);
            let writes: Vec<_> = data
                .references
                .iter()
                .filter(|r| r.address == 0x1009)
                .map(|r| (r.target, r.access, r.size, r.provenance))
                .collect();
            if resolved {
                assert_eq!(
                    writes,
                    [(0x2004, DataAccess::Write, 4, DataProvenance::Propagated)],
                    "{language}: {data:?}"
                );
            } else {
                assert!(writes.is_empty(), "{language}: {data:?}");
            }
        }
    }
}

#[test]
fn x86_scaled_index_uses_constant_registers_and_keeps_width() {
    // mov ecx, 3; mov eax, 0x2000; jmp next; mov edx, [rax+rcx*4+8]; ret
    let (data, _) = analyze(
        "x86:LE:64:default:gcc",
        vec![
            0xb9, 3, 0, 0, 0, 0xb8, 0, 0x20, 0, 0, 0xeb, 0, 0x8b, 0x54, 0x88, 8, 0xc3,
        ],
    );
    assert_eq!(
        data.references,
        [DataReference {
            function: 0x1000,
            address: 0x100c,
            target: 0x2014,
            size: 4,
            access: DataAccess::Read,
            provenance: DataProvenance::Propagated,
        }]
    );
}

#[test]
fn slowly_changing_loop_exhaustion_never_leaks_provisional_evidence() {
    // Every iteration shifts x2..x17 down to x1..x16. Initially x1..x16
    // agree on 0x2000, but the unknown x17 eventually reaches the load.
    let mut words: Vec<u32> = (1..=16).map(|r| 0xd284_0000 | r).collect(); // movz
    words.push(READ);
    for r in 1..=16 {
        words.push(0xaa00_03e0 | ((r + 1) << 16) | r); // mov xr, x(r+1)
    }
    words.push(0xb5ff_fde0); // cbnz x0, .-68
    words.extend([READ, RET]);
    let (data, addresses) = arm(&words);
    assert!(data.partial && addresses.partial);
    assert_eq!(data.unresolved_accesses, 2);
    assert!(data.references.is_empty());
    assert_eq!(addresses.references.len(), 16); // block-local formations survive
}
