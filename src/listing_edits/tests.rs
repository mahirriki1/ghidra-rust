use super::*;
use crate::model::{BasicBlock, FunctionInfo};
use crate::program_listing::{Expansions, Position, ProgramRows, Rank, Row};
use crate::type_store::{BuiltinId, Ty, history::ProjectTypes};

pub(super) fn info() -> BinaryInfo {
    BinaryInfo {
        loader: Default::default(),
        architecture: "x86-64".into(),
        format: "ELF".into(),
        path: "listing fixture".into(),
        entry: 0x1000,
        file_len: 0x180,
        sha256: "a".repeat(64),
        source_identity: None,
        sections: vec![
            SectionInfo {
                arm_mode: None,
                name: ".text".into(),
                address: 0x1000,
                size: 0x180,
                file_size: 0x100,
                file_offset: 0,
                executable: true,
            },
            SectionInfo {
                arm_mode: None,
                name: ".data".into(),
                address: 0x2000,
                size: 0x100,
                file_size: 0x80,
                file_offset: 0x100,
                executable: false,
            },
        ],
        functions: vec![FunctionInfo {
            address: 0x1000,
            name: "start".into(),
        }],
        functions_truncated: false,
        warnings: vec![],
    }
}

fn one(address: u64) -> Instruction {
    Instruction {
        address,
        bytes: vec![0xc3],
        mnemonic: "RET".into(),
        operands: String::new(),
    }
}

fn view(address: u64, instructions: Vec<Instruction>) -> FunctionView {
    FunctionView {
        address,
        blocks: vec![BasicBlock {
            address,
            instructions,
        }],
        edges: vec![],
        calls: vec![],
        warnings: vec![],
    }
}

fn span(start: u64, end: u64) -> Span {
    Span { start, end }
}

fn select(ranges: &[Span]) -> Selection {
    Selection::Ranges {
        ranges: ranges.to_vec(),
    }
}

fn range(start: u64, end: u64) -> Selection {
    select(&[span(start, end)])
}

fn change(
    defs: &Definitions,
    info: &BinaryInfo,
    types: &ProjectTypes,
    action: Change,
    stream: &[Instruction],
) -> Result<Prepared, String> {
    defs.prepare(
        info.clone(),
        types.clone(),
        action,
        stream,
        std::iter::empty(),
        None,
    )
}

#[test]
fn multi_page_listing_round_trips_and_preserves_large_undo_and_redo() {
    let mut image = info();
    image.sections.truncate(1);
    image.file_len = MAX_INSTRUCTIONS as u64 + 4;
    image.sections[0].size = image.file_len;
    image.sections[0].file_size = image.file_len;
    let defs = Definitions::build(
        Record {
            runs: vec![(0x1001, MAX_INSTRUCTIONS as u16)],
            lengths: vec![1; MAX_INSTRUCTIONS],
            ..Default::default()
        },
        &image,
    )
    .unwrap();
    let bytes = defs.encode().unwrap();
    assert!(bytes.len() > crate::replay_frames::MAX_LINE);
    let request = crate::model::WorkerRequest {
        id: 4,
        request: defs.sync_request(&image.sha256).unwrap(),
    };
    let wire = crate::replay_frames::encode(&request).unwrap();
    let end = wire.iter().position(|&b| b == b'\n').unwrap() + 1;
    let mut remaining = &wire[end..];
    let message = crate::replay_frames::receive(&wire[..end], &mut remaining, 3)
        .unwrap()
        .unwrap();
    let Request::SyncListing {
        listing, context, ..
    } = message.request
    else {
        panic!("wrong replay")
    };
    let received = Definitions::build(listing, &image).unwrap();
    assert_eq!(received.digest(), context);
    assert!(remaining.is_empty());
    let changed = change(
        &received,
        &image,
        &ProjectTypes::default(),
        Change::Clear(span(0x1002, 0x1004)),
        &[],
    )
    .unwrap();
    let undo = changed.undo.unwrap();
    assert!(undo.bytes() <= HISTORY_BYTES);
    let redo = undo.inverse(&changed.definitions, &image);
    let restored = undo.undo(image.clone(), changed.types).unwrap();
    assert_eq!(restored.definitions.encode().unwrap(), bytes);
    let applied = redo.restore(image, restored.types, true).unwrap();
    assert!(applied.definitions.unit_at(0x1002).is_none());
    assert_eq!(applied.definitions.digest(), changed.definitions.digest());
}

#[test]
fn indirect_call_invalidation_covers_the_exact_pointer_span_and_target() {
    let mut image = info();
    image.functions.push(FunctionInfo {
        address: 0x1060,
        name: "target".into(),
    });
    let mut caller = view(
        0x1000,
        vec![Instruction {
            address: 0x1000,
            bytes: vec![0xff, 0x10],
            mnemonic: "CALL".into(),
            operands: "[RAX]".into(),
        }],
    );
    caller.calls.push(crate::model::CallSite {
        address: 0x1000,
        target: None,
        no_return: None,
        inferred: Some(crate::model::IndirectTarget {
            target: 0x1060,
            pointer_slot: Some(0x2008),
        }),
    });
    let changed = |image: &BinaryInfo, pc| {
        let scope = Scope::changed(
            &Definitions::default(),
            &Change::Clear(span(pc, pc + 1)),
            &[],
        )
        .unwrap();
        scope
            .impact(
                image,
                &image.functions,
                std::iter::once(&caller),
                std::iter::empty(),
                None,
            )
            .graphs
            .contains(&0x1000)
    };
    assert!(!changed(&image, 0x2007));
    assert!(changed(&image, 0x2008));
    assert!(changed(&image, 0x200f));
    assert!(!changed(&image, 0x2010));
    assert!(changed(&image, 0x1060));
    assert!(!changed(&image, 0x1061));
    image.architecture = "x86".into();
    assert!(changed(&image, 0x200b));
    assert!(!changed(&image, 0x200c));
}

#[test]
fn restoring_an_entry_rechecks_unknown_calls_without_seeding_discovery() {
    let mut image = info();
    image.functions.push(FunctionInfo {
        address: 0x1060,
        name: "restored".into(),
    });
    let scope = Scope::changed(&Definitions::default(), &Change::Remove(0x1060), &[]).unwrap();
    let mut caller = view(0x1000, vec![]);
    caller.calls.push(crate::model::CallSite {
        address: 0x1004,
        target: None,
        inferred: None,
        no_return: None,
    });
    let impact = scope.impact(
        &image,
        &image.functions,
        std::iter::once(&caller),
        std::iter::empty(),
        None,
    );
    assert!(impact.invalidates_graph(0x1000));
    assert!(!impact.affects(0x1000));
    assert_eq!(
        impact.seeds(&image.functions, &Definitions::default()),
        [0x1060]
    );
}

#[test]
fn edit_before_an_omitted_call_retires_its_partial_graph_and_evidence_only() {
    use crate::model::{CallReference, CallSite};
    let mut image = info();
    image.functions.push(FunctionInfo {
        address: 0x1060,
        name: "independent".into(),
    });
    let scope = Scope::changed(
        &Definitions::default(),
        &Change::Clear(span(0x1010, 0x1011)),
        &[],
    )
    .unwrap();
    let mut clipped = view(
        0x1000,
        vec![Instruction {
            address: 0x1000,
            bytes: vec![0x90],
            mnemonic: "NOP".into(),
            operands: String::new(),
        }],
    );
    clipped.warnings.push("Some instructions omitted".into());
    let independent = view(
        0x1060,
        vec![
            Instruction {
                address: 0x1060,
                bytes: vec![0xe8, 0x1b, 0, 0, 0],
                mnemonic: "CALL".into(),
                operands: "0x1080".into(),
            },
            one(0x1065),
        ],
    );
    let report = CallAnalysis {
        references: vec![
            CallReference {
                caller: 0x1000,
                address: 0x1020,
                target: 0x1080,
            },
            CallReference {
                caller: 0x1060,
                address: 0x1060,
                target: 0x1080,
            },
        ],
        ..Default::default()
    };
    let impact = |graph: &FunctionView, prior: Option<&CallAnalysis>| {
        scope.impact(
            &image,
            &image.functions,
            [graph, &independent].into_iter(),
            std::iter::empty(),
            prior,
        )
    };
    // Saved evidence may be the only record of the omitted source.
    assert_eq!(
        impact(&clipped, Some(&report)).graphs,
        BTreeSet::from([0x1000])
    );
    // Calls for navigation can also survive outside the graph's blocks,
    // even when this project has never had a discovery pass.
    clipped.calls.push(CallSite {
        inferred: None,
        address: 0x1020,
        target: Some(0x1080),
        no_return: None,
    });
    let affected = impact(&clipped, None);
    assert_eq!(affected.graphs, BTreeSet::from([0x1000]));
    assert!(!affected.affects(0x1060));
    assert_eq!(
        affected.seeds(&image.functions, &Definitions::default()),
        [0x1000]
    );
}

#[test]
fn targeted_refresh_queues_consumers_across_requests_without_unrelated_seeds() {
    use crate::model::{AddressAnalysis, AddressReference, MAX_ANALYSIS_FUNCTIONS};
    let mut image = info();
    image.functions = (0..MAX_ANALYSIS_FUNCTIONS + 2)
        .map(|i| FunctionInfo {
            address: 0x1000 + i as u64,
            name: format!("f{i}"),
        })
        .collect();
    let scope = Scope::changed(
        &Definitions::default(),
        &Change::Clear(span(0x2000, 0x2004)),
        &[],
    )
    .unwrap();
    let report = CallAnalysis {
        addresses: Some(Box::new(AddressAnalysis {
            references: image
                .functions
                .iter()
                .enumerate()
                .map(|(i, f)| AddressReference {
                    function: f.address,
                    address: f.address,
                    target: if i <= MAX_ANALYSIS_FUNCTIONS {
                        0x2003
                    } else {
                        0x2004
                    },
                    provenance: Default::default(),
                })
                .collect(),
            ..Default::default()
        })),
        ..Default::default()
    };
    let impact = scope.impact(
        &image,
        &image.functions,
        std::iter::empty(),
        std::iter::empty(),
        Some(&report),
    );
    let seeds = impact.seeds(&image.functions, &Definitions::default());
    assert_eq!(seeds.len(), MAX_ANALYSIS_FUNCTIONS + 1);
    assert!(impact.graphs.is_empty());
    let last = image.functions[MAX_ANALYSIS_FUNCTIONS].address;
    assert!(seeds.contains(&last) && impact.affects(last));
    assert!(!seeds.contains(&(last + 1)));
    assert!(!impact.affects(last + 1));
}

#[test]
fn riscv_manual_code_uses_exact_compressed_and_standard_prefix_lengths() {
    check_manual_riscv_code(crate::architecture::RV32);
    check_manual_riscv_code(crate::architecture::RV64);
}

fn check_manual_riscv_code(architecture: &str) {
    let mut image = info();
    image.architecture = architecture.into();
    let mut instruction = one(0x1002);
    let check = |unit: &Instruction| {
        Selection::One {
            address: unit.address,
        }
        .check(&image, std::slice::from_ref(unit))
    };
    for bytes in [vec![0x82, 0x80], vec![0x67, 0x80, 0, 0]] {
        instruction.bytes = bytes;
        check(&instruction).unwrap();
    }
    for bytes in [
        vec![0x82, 0x80, 0, 0],
        vec![0x67, 0x80],
        vec![0x1f, 0, 0, 0, 0, 0],
    ] {
        instruction.bytes = bytes;
        assert!(check(&instruction).is_err());
    }
    let malformed = Record {
        runs: vec![(0x1002, 1)],
        lengths: vec![6],
        ..Default::default()
    };
    assert!(Definitions::build(malformed, &image).is_err());
}

#[test]
fn invalid_selections_and_mismatched_worker_streams_never_define_partial_code() {
    let mut image = info();
    assert!(Span::new(u64::MAX, 1).is_err());
    assert!(Span::new(0x1000, 0).is_err());
    for bad in [
        range(0x1000, 0x1000),
        range(0x1001, 0x1000),
        range(0x10ff, 0x1101),
        range(0x2000, 0x2001),
        select(&[]),
        select(&[span(0x1001, 0x1004), span(0x1003, 0x1005)]),
        select(&[span(0x1008, 0x1009), span(0x1000, 0x1001)]),
    ] {
        assert!(bad.validate(&image).is_err());
    }
    assert!(range(0x1000, 0x1002).check(&image, &[one(0x1000)]).is_err());
    assert!(
        range(0x1000, 0x1001)
            .check(&image, &[one(0x1000), one(0x1001)])
            .is_err()
    );
    let mut split = one(0x1000);
    split.bytes = vec![0x31, 0xc0];
    assert!(range(0x1000, 0x1001).check(&image, &[split]).is_err());
    image.architecture = "AArch64".into();
    assert!(range(0x1002, 0x1006).validate(&image).is_err());
    assert!(range(0x1000, 0x1006).validate(&image).is_err());
    assert!(
        Selection::One { address: 0x1000 }
            .check(&image, &[one(0x1000)])
            .is_err()
    );
    image.sections[0].size = 0x20000;
    image.sections[0].file_size = 0x20000;
    image.sections.pop();
    assert!(range(0x1000, 0x11004).validate(&image).is_err());
}

#[test]
fn manual_instruction_navigation_requires_an_exact_start_even_before_a_graph_arrives() {
    let mut image = info();
    let entry = 0x1010;
    let mut mov = one(entry);
    mov.bytes = vec![0xb8, 42, 0, 0, 0];
    mov.mnemonic = "mov".into();
    mov.operands = "eax, 42".into();
    let defined = change(
        &Definitions::default(),
        &image,
        &ProjectTypes::default(),
        Change::Function {
            entry,
            create: true,
            selection: range(entry, entry + 5),
        },
        &[mov],
    )
    .unwrap();
    image.functions = defined.functions;
    let rows = ProgramRows::new(&image.sections, [], []).with_definitions(&defined.definitions);
    let expansions = Expansions::default();
    let layout = rows.layout(&image.functions, &expansions);
    let instruction = Row::Defined {
        start: entry,
        end: entry + 5,
        owner: Some(entry),
    };
    assert_eq!(layout.cursor(entry, None), Some(instruction));
    assert_eq!(
        layout.cursor(entry, Some(Rank::Function)),
        Some(Row::Function { entry })
    );
    assert_eq!(rows.instruction_owner(entry), Some(entry));
    assert_eq!(rows.instruction_owner(entry + 1), None);
    assert_eq!(layout.cursor(entry + 1, None), None);
    assert_eq!(
        layout.resolve(Position::new(entry + 1, Rank::Body)),
        Some(instruction)
    );
}

#[test]
fn body_edits_are_atomic_keep_unclaimed_code_and_do_not_steal_other_instructions() {
    let mut image = info();
    let types = ProjectTypes::default();
    let create = Change::Function {
        entry: 0x1010,
        create: true,
        selection: select(&[span(0x1010, 0x1012), span(0x1020, 0x1021)]),
    };
    let stream = [one(0x1010), one(0x1011), one(0x1020)];
    let first = change(
        &Definitions::default(),
        &image,
        &types,
        create.clone(),
        &stream,
    )
    .unwrap();
    image.functions = first.functions;
    let defs = first.definitions;
    assert_eq!(defs.owner(0x1020), Some(0x1010));
    assert_eq!(defs.owner(0x1012), None);
    let mut later = view(0x1010, stream.to_vec());
    defs.validate_live_view(&later, &stream).unwrap();
    later.blocks[0].instructions[1].bytes[0] ^= 1;
    assert!(defs.validate_live_view(&later, &stream).is_err());
    assert!(!defs.allows_instruction(0x1000, 0x100f, 0x1011));
    assert!(!defs.allows_instruction(0x1010, 0x1012, 0x1013));
    assert!(
        defs.validate_view(&view(0x1000, vec![one(0x1011)]))
            .is_err()
    );
    assert!(change(&defs, &image, &types, create, &stream).is_err());
    assert!(
        change(
            &defs,
            &image,
            &types,
            Change::Clear(span(0x1010, 0x1012)),
            &[]
        )
        .is_err()
    );
    let invalid = Change::Function {
        entry: 0x1010,
        create: false,
        selection: range(0x1020, 0x1021),
    };
    assert!(change(&defs, &image, &types, invalid, &stream[2..]).is_err());
    let overlap = Change::Function {
        entry: 0x1011,
        create: true,
        selection: range(0x1011, 0x1012),
    };
    assert!(change(&defs, &image, &types, overlap, &stream[1..2]).is_err());
    let hidden = view(0x1000, vec![one(0x1021)]);
    let extend = Change::Function {
        entry: 0x1010,
        create: false,
        selection: select(&[span(0x1010, 0x1011), span(0x1021, 0x1022)]),
    };
    assert!(
        defs.prepare(
            image.clone(),
            types.clone(),
            extend,
            &[one(0x1010), one(0x1021)],
            [&hidden].into_iter(),
            None
        )
        .is_err()
    );
    let shrink = Change::Function {
        entry: 0x1010,
        create: false,
        selection: range(0x1010, 0x1011),
    };
    let short = change(&defs, &image, &types, shrink, &stream[..1]).unwrap();
    assert_eq!(short.definitions.owner(0x1011), None);
    assert!(short.definitions.unit_at(0x1011).is_some());
    let remove = change(
        &short.definitions,
        &image,
        &types,
        Change::Remove(0x1010),
        &[],
    )
    .unwrap();
    assert_eq!(remove.functions.len(), 1);
    assert!(!remove.definitions.allows_entry(0x1010));
    assert_eq!(
        remove.definitions.unit_at(0x1010),
        Some(span(0x1010, 0x1011))
    );
    image.functions = remove.functions;
    image.functions.push(FunctionInfo {
        address: 0x1050,
        name: "later_discovery".into(),
    });
    let undo = remove
        .undo
        .unwrap()
        .undo(image.clone(), types.clone())
        .unwrap();
    assert_eq!(undo.functions.len(), 3);
    assert_eq!(undo.definitions.digest(), short.definitions.digest());
    image.functions = undo.functions;
    let undo = short.undo.unwrap().undo(image, types).unwrap();
    assert_eq!(undo.definitions.digest(), defs.digest());
}

#[test]
fn data_definitions_clip_gaps_override_expansion_and_block_reanalysis_and_type_growth() {
    let image = info();
    let empty = Definitions::default();
    let types = ProjectTypes::default();
    let data = Change::Data {
        span: span(0x1010, 0x1014),
        element: BuiltinId::UInt16,
    };
    let defined = change(&empty, &image, &types, data, &[]).unwrap();
    let defs = &defined.definitions;
    assert!(!defs.allows_entry(0x1011));
    assert!(!defs.allows_instruction(0x1000, 0x100f, 0x1011));
    let mut expanded = Expansions::default();
    expanded.expand(0x1008, 0x1020, None);
    let rows = ProgramRows::new(&image.sections, [], [0x1000]).with_definitions(defs);
    let members = BTreeSet::new();
    let layout = rows
        .layout(&image.functions, &expanded)
        .with_types(defined.types.store(), &members);
    let row = |pc| layout.resolve(Position::new(pc, Rank::Body)).unwrap();
    assert_eq!(
        row(0x1013),
        Row::Typed {
            start: 0x1010,
            end: 0x1014,
            base: 0x1010
        }
    );
    assert_eq!(row(0x1014), Row::Byte { address: 0x1014 });
    assert!(layout.is_data(0x1013) && !layout.is_data(0x1014));
    let disassemble = Change::Disassemble(range(0x1010, 0x1011));
    assert!(
        change(
            defs,
            &image,
            &defined.types,
            disassemble.clone(),
            &[one(0x1010)]
        )
        .is_err()
    );
    assert!(
        change(
            defs,
            &image,
            &defined.types,
            Change::Clear(span(0x1011, 0x1014)),
            &[]
        )
        .is_err()
    );
    let mut grown = defined.types.clone();
    grown
        .commit(crate::project::type_abi(&image).unwrap(), |e| {
            e.set_memory_type(0x1010, Some(Ty::builtin(BuiltinId::UInt64)))
        })
        .unwrap();
    assert!(
        grown
            .store()
            .validate_listing_assignments(&image.architecture, &image.sections, defs)
            .is_err()
    );
    assert!(
        defined
            .undo
            .as_ref()
            .unwrap()
            .undo(image.clone(), grown)
            .is_err()
    );
    let cleared = change(
        defs,
        &image,
        &defined.types,
        Change::Clear(span(0x1010, 0x1014)),
        &[],
    )
    .unwrap();
    assert!(cleared.types.store().memory_at(0x1010).is_none());
    assert!(!cleared.definitions.allows_entry(0x1010));
    let decoded = change(
        &cleared.definitions,
        &image,
        &cleared.types,
        disassemble,
        &[one(0x1010)],
    )
    .unwrap();
    assert!(decoded.definitions.cleared(0x1010).is_none());
    assert_eq!(
        decoded.definitions.cleared(0x1011),
        Some(span(0x1011, 0x1014))
    );
    let rows =
        ProgramRows::new(&image.sections, [], [0x1000]).with_definitions(&decoded.definitions);
    let layout = rows.layout(&image.functions, &expanded);
    let manual = layout.exact(Position::new(0x1010, Rank::Body)).unwrap();
    assert_eq!(
        manual,
        Row::Defined {
            owner: None,
            start: 0x1010,
            end: 0x1011
        }
    );
    assert_eq!(
        layout.previous(&manual),
        Some(Row::Byte { address: 0x100f })
    );
    assert_eq!(layout.next(&manual), Some(Row::Byte { address: 0x1011 }));
    let restored = cleared.undo.unwrap().undo(image, cleared.types).unwrap();
    assert_eq!(restored.types.store().memory_at(0x1012).unwrap().0, 0x1010);
}

#[test]
fn a_scan_cannot_redefine_cleared_code_or_hide_its_annotation_marks() {
    let image = info();
    let clear = change(
        &Definitions::default(),
        &image,
        &ProjectTypes::default(),
        Change::Clear(span(0x1010, 0x1020)),
        &[],
    )
    .unwrap();
    let strings = [0x1010, 0x1020].map(|address| crate::model::StringEntry {
        address,
        length: Some(6),
        text: "sample".into(),
        encoding: "ASCII".into(),
    });
    let mut evidence =
        crate::listing_evidence::ListingEvidence::build(&image, None, [], &strings, None, None)
            .unwrap();
    assert!(evidence.add_mark(0x1013));
    let rows = ProgramRows::new(&image.sections, [], [0x1000]).with_definitions(&clear.definitions);
    let expansions = Expansions::default();
    let layout = rows
        .layout(&image.functions, &expansions)
        .with_evidence(&evidence);
    let row = |pc| layout.exact(Position::new(pc, Rank::Body));
    assert_eq!(
        row(0x1010),
        Some(Row::Undefined {
            start: 0x1010,
            end: 0x1013
        })
    );
    assert_eq!(
        row(0x1013),
        Some(Row::Undefined {
            start: 0x1013,
            end: 0x1020
        })
    );
    assert!(matches!(row(0x1020), Some(Row::Data { .. })));
    assert!(evidence.covering(0x1010).is_some());
}

#[test]
fn removing_or_shrinking_an_automatic_function_preserves_the_other_offcut_stream() {
    let mut image = info();
    let entry = 0x100e;
    image.functions.push(FunctionInfo {
        address: entry,
        name: "alternate".into(),
    });
    let instruction = |address, bytes: &[u8], mnemonic: &str| Instruction {
        address,
        bytes: bytes.into(),
        mnemonic: mnemonic.into(),
        operands: String::new(),
    };
    // One path executes four NOPs that are the immediate of the other
    // path's MOV. Both paths reach the same final RET.
    let other = view(
        0x1000,
        vec![
            instruction(0x1000, &[0xeb, 0x0e], "JMP"),
            instruction(0x1010, &[0xb8, 0x90, 0x90, 0x90, 0x90], "MOV"),
            one(0x1015),
        ],
    );
    let head = instruction(entry, &[0xeb, 0x01], "JMP");
    let mut instructions = vec![head.clone()];
    instructions.extend((0x1011..0x1015).map(|pc| instruction(pc, &[0x90], "NOP")));
    instructions.push(one(0x1015));
    let edited = view(entry, instructions);
    for known in [[&edited, &other], [&other, &edited]] {
        for (change, stream) in [
            (Change::Remove(entry), &[][..]),
            (
                Change::Function {
                    entry,
                    create: false,
                    selection: range(entry, 0x1010),
                },
                std::slice::from_ref(&head),
            ),
        ] {
            let result = Definitions::default()
                .prepare(
                    image.clone(),
                    Default::default(),
                    change,
                    stream,
                    known.into_iter(),
                    None,
                )
                .unwrap();
            let defs = &result.definitions;
            defs.validate_view(&other).unwrap();
            assert!(defs.unit_at(entry).is_some());
            assert!((0x1011..0x1015).all(|pc| defs.unit_at(pc).is_none()));
            assert!(defs.unit_at(0x1015).is_some());
        }
    }
}

#[test]
fn partial_offcuts_are_rejected_even_when_another_view_hid_the_instruction() {
    let image = info();
    let mut instruction = one(0x1010);
    instruction.bytes = vec![0x48, 0x89, 0xd8];
    let hidden = view(0x1000, vec![instruction]);
    let defs = Definitions::default();
    let known = || std::iter::once(&hidden);
    let prepare = |change, stream: &[Instruction]| {
        defs.prepare(
            image.clone(),
            Default::default(),
            change,
            stream,
            known(),
            None,
        )
    };
    assert!(prepare(Change::Clear(span(0x1010, 0x1012)), &[]).is_err());
    assert!(prepare(Change::Disassemble(range(0x1011, 0x1012)), &[one(0x1011)]).is_err());
    assert!(
        prepare(
            Change::Data {
                span: span(0x1010, 0x1013),
                element: BuiltinId::UInt8
            },
            &[]
        )
        .is_err()
    );
    let clear = prepare(Change::Clear(span(0x1010, 0x1013)), &[]).unwrap();
    assert!(clear.definitions.validate_view(&hidden).is_err());
    assert!(prepare(Change::Clear(span(0x1000, 0x1001)), &[]).is_err());
}

#[test]
fn replay_rejects_wrong_image_digest_and_boundary_even_when_counts_match() {
    let image = info();
    let defs = change(
        &Default::default(),
        &image,
        &Default::default(),
        Change::Disassemble(range(0x1010, 0x1011)),
        &[one(0x1010)],
    )
    .unwrap()
    .definitions;
    let bytes = defs.encode().unwrap();
    let loaded = Definitions::decode(&bytes, &image).unwrap();
    assert_eq!(loaded.digest(), defs.digest());
    let reply = |sha: &str, hash: &str, pc| Response::ListingSynced {
        data: Default::default(),
        binary_sha256: sha.into(),
        context: hash.into(),
        instructions: vec![one(pc)],
    };
    for bad in [
        reply("different", defs.digest(), 0x1010),
        reply(&image.sha256, "old", 0x1010),
        reply(&image.sha256, defs.digest(), 0x1011),
    ] {
        assert!(defs.accept(&image, bad).is_err());
    }
    assert!(
        defs.accept(&image, reply(&image.sha256, defs.digest(), 0x1010))
            .is_ok()
    );
    for malformed in [
        Record {
            runs: vec![(0x1010, 1)],
            lengths: vec![0],
            ..Default::default()
        },
        Record {
            runs: vec![(0x1010, 1)],
            lengths: vec![1, 1],
            ..Default::default()
        },
        Record {
            runs: vec![(0x1010, 1)],
            lengths: vec![2],
            cleared: vec![span(0x1011, 0x1013)],
            ..Default::default()
        },
        Record {
            bodies: vec![Part {
                entry: 0x1010,
                span: span(0x1010, 0x1018),
            }],
            ..Default::default()
        },
        Record {
            removed: vec![0x1010, 0x1010],
            ..Default::default()
        },
        Record {
            removed: vec![0x2001],
            ..Default::default()
        },
    ] {
        assert!(Definitions::decode(&serde_json::to_vec(&malformed).unwrap(), &image).is_err());
    }
}
