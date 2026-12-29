use super::{LoadedProgram, raw_aarch64, raw_x86};
use crate::listing_edits::{Change, Definitions, Selection, Span};
use crate::model::{
    FunctionInfo, Instruction, MAX_GRAPH_INSTRUCTIONS, Request, Response, function_at,
};

fn range(start: u64, end: u64) -> Selection {
    Selection::Ranges {
        ranges: vec![Span { start, end }],
    }
}

fn decode(program: &mut LoadedProgram, selection: Selection) -> Result<Vec<Instruction>, String> {
    let Response::Disassembled {
        binary_sha256,
        context,
        instructions,
    } = program.handle(Request::Disassemble {
        selection: selection.clone(),
    })?
    else {
        panic!("expected disassembly")
    };
    assert_eq!(binary_sha256, program.info.sha256);
    assert_eq!(context, program.definitions.digest());
    selection.check(&program.info, &instructions).unwrap();
    Ok(instructions)
}

fn install(program: &mut LoadedProgram, defs: &Definitions) -> Result<Vec<Instruction>, String> {
    let request = defs.sync_request(&program.info.sha256).unwrap();
    let reply = program.handle(request)?;
    Ok(defs.accept(&program.info, reply)?.instructions)
}

#[test]
fn selected_disassembly_checks_exact_instruction_ends_file_backing_and_alignment() {
    let mut program = raw_x86(vec![0x48, 0x89, 0xd8, 0xc3]);
    let original = program.info.functions.clone();
    let one = decode(&mut program, Selection::One { address: 0x1000 }).unwrap();
    assert_eq!(one[0].bytes, [0x48, 0x89, 0xd8]);
    assert!(
        decode(&mut program, range(0x1000, 0x1002))
            .unwrap_err()
            .contains("cuts")
    );
    assert_eq!(
        decode(&mut program, range(0x1000, 0x1004)).unwrap().len(),
        2
    );
    assert_eq!(program.info.functions, original);
    program.info.sections[0].file_size = 2;
    assert!(decode(&mut program, Selection::One { address: 0x1000 }).is_err());
    program.info.sections[0].file_size = 4;
    program.info.sections[0].executable = false;
    assert!(decode(&mut program, range(0x1000, 0x1004)).is_err());

    let mut arm = raw_aarch64(vec![0x1f, 0x20, 3, 0xd5, 0xc0, 3, 0x5f, 0xd6]);
    assert_eq!(decode(&mut arm, range(0x1000, 0x1008)).unwrap().len(), 2);
    assert!(
        decode(&mut arm, range(0x1001, 0x1005))
            .unwrap_err()
            .contains("align")
    );
    assert!(decode(&mut arm, range(0x1000, 0x1007)).is_err());
    let mut many = raw_x86(vec![0x90; MAX_GRAPH_INSTRUCTIONS + 1]);
    assert!(
        decode(
            &mut many,
            range(0x1000, 0x1001 + MAX_GRAPH_INSTRUCTIONS as u64)
        )
        .unwrap_err()
        .contains("instructions")
    );
}

#[test]
fn a_saved_instruction_must_redecode_to_the_same_boundaries_on_a_fresh_worker() {
    let mut source = raw_x86(vec![0xc3; 4]);
    let selection = range(0x1000, 0x1001);
    let code = decode(&mut source, selection.clone()).unwrap();
    let edit = Definitions::default()
        .prepare(
            source.info.clone(),
            Default::default(),
            Change::Disassemble(selection),
            &code,
            std::iter::empty(),
            None,
        )
        .unwrap();
    assert!(install(&mut source, &edit.definitions).is_err());
    let mut wrong = raw_x86(vec![0x31, 0xc0, 0xc3, 0x90]);
    assert!(install(&mut wrong, &edit.definitions).is_err());
    assert!(wrong.definitions.is_empty());
    let mut fresh = raw_x86(vec![0xc3; 4]);
    let units = install(&mut fresh, &edit.definitions).unwrap();
    assert_eq!(units[0].bytes, [0xc3]);
    assert!(install(&mut fresh, &edit.definitions).is_err());
    assert!(fresh.handle(Request::Graph { address: 0x1000 }).is_err());
}

#[test]
fn listing_formats_require_their_own_type_replay_before_analysis_or_signatures() {
    use crate::listing_edits::data::{Encoding, Format, Formatted};
    use crate::type_replay::Replay;
    use crate::type_store::BuiltinId;

    let fresh = || raw_x86(vec![0xc3, 0x90, 0x90, 0x90, b'A', 0]);
    let mut worker = fresh();
    let info = worker.info.clone();
    let span = Span {
        start: 0x1004,
        end: 0x1006,
    };
    let prepare = |change| {
        Definitions::default()
            .prepare(
                info.clone(),
                Default::default(),
                change,
                &[],
                std::iter::empty(),
                None,
            )
            .unwrap()
    };
    let text = prepare(Change::Formatted(Formatted {
        span,
        format: Format::String {
            encoding: Encoding::Utf8,
            terminated: true,
        },
    }));
    let signatures = || Request::SyncSignatures {
        binary_sha256: info.sha256.clone(),
        context: crate::signatures::state_digest(&[]),
        signatures: Vec::new(),
    };
    install(&mut worker, &text.definitions).unwrap();
    let graph = || Request::Graph { address: 0x1000 };
    for request in [graph(), signatures()] {
        assert!(
            worker
                .handle(request)
                .unwrap_err()
                .contains("storage types")
        );
    }
    let mut replay = Replay::new(&text.types, &info.sha256, &[]).unwrap();
    let reply = worker.handle(replay.request()).unwrap();
    assert!(replay.accept(reply).unwrap().is_some());
    worker.handle(signatures()).unwrap();
    assert!(matches!(worker.handle(graph()), Ok(Response::Graph { .. })));

    let mut mismatch = fresh();
    install(&mut mismatch, &text.definitions).unwrap();
    let integer = prepare(Change::Data {
        span,
        element: BuiltinId::UInt16,
    });
    let wrong = Replay::new(&integer.types, &info.sha256, &[]).unwrap();
    assert!(
        mismatch
            .handle(wrong.request())
            .unwrap_err()
            .contains("exact storage type")
    );
    assert!(
        mismatch
            .handle(graph())
            .unwrap_err()
            .contains("pending project type transfer")
    );

    let mut late = fresh();
    late.handle(signatures()).unwrap();
    assert!(install(&mut late, &text.definitions).is_err());
    assert!(late.definitions.is_empty());
}

#[test]
fn explicit_body_clips_flow_in_graph_discovery_and_pseudocode_without_fabricating_edges() {
    // mov eax,1 / add eax,2 / ret / ret / mov eax,7 / ret
    let bytes = vec![
        0xb8, 1, 0, 0, 0, 0x83, 0xc0, 2, 0xc3, 0xc3, 0xb8, 7, 0, 0, 0, 0xc3,
    ];
    let mut program = raw_x86(bytes.clone());
    let selection = Selection::Ranges {
        ranges: vec![
            Span {
                start: 0x1000,
                end: 0x1005,
            },
            Span {
                start: 0x1009,
                end: 0x100a,
            },
        ],
    };
    let instructions = decode(&mut program, selection.clone()).unwrap();
    let prepared = Definitions::default()
        .prepare(
            program.info.clone(),
            Default::default(),
            Change::Function {
                entry: 0x1000,
                create: true,
                selection,
            },
            &instructions,
            std::iter::empty(),
            None,
        )
        .unwrap();
    let mut worker = raw_x86(bytes);
    install(&mut worker, &prepared.definitions).unwrap();
    let view = worker.graph(0x1000).unwrap();
    let pcs: Vec<_> = view
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .map(|i| i.address)
        .collect();
    assert_eq!(pcs, [0x1000, 0x1009]);
    assert!(view.edges.iter().all(|edge| edge.target != Some(0x1009)));
    assert!(worker.graph(0x1009).is_err());
    // An explicit automatic preview can expand a shortened body, but it
    // cannot mutate a later graph, discovery or decompilation on its own.
    let preview = decode(&mut worker, Selection::Flow { entry: 0x1000 }).unwrap();
    assert_eq!(
        preview.iter().map(|i| i.address).collect::<Vec<_>>(),
        [0x1000, 0x1005, 0x1008]
    );
    assert_eq!(worker.definitions.digest(), prepared.definitions.digest());
    for request in [
        Request::Decompile { address: 0x1000 },
        Request::RefreshDecompile {
            address: 0x1000,
            renames: vec![],
        },
    ] {
        let Response::Decompiled {
            mappings,
            semantics,
            ..
        } = worker.handle(request).unwrap()
        else {
            panic!()
        };
        assert!(
            mappings
                .iter()
                .flat_map(|m| &m.addresses)
                .all(|&pc| pc == 0x1000)
        );
        assert!(
            semantics
                .warnings
                .iter()
                .any(|w| w.contains("edited listing"))
        );
    }
    // The scoped translator must be restored before the next render.
    let Response::Decompiled { text, .. } = worker
        .handle(Request::Decompile { address: 0x100a })
        .unwrap()
    else {
        panic!()
    };
    assert!(text.contains('7'), "{text}");
    let Response::Functions {
        functions,
        analysis,
        ..
    } = worker.handle(Request::Discover).unwrap()
    else {
        panic!()
    };
    assert!(function_at(&functions, 0x1000).is_some());
    assert!(function_at(&functions, 0x1009).is_none());
    prepared.definitions.validate_evidence(&analysis).unwrap();
}

#[test]
fn removing_a_called_function_retains_the_call_site_without_recreating_its_entry() {
    let new = || {
        let mut p = raw_x86(vec![0xe8, 3, 0, 0, 0, 0xc3, 0x90, 0x90, 0xc3]);
        for (address, name) in [(0x1000, "caller"), (0x1008, "target")] {
            p.program.set_function_name(address, name).unwrap();
            p.info.functions.push(FunctionInfo {
                address,
                name: name.into(),
            });
        }
        p
    };
    let mut old = new();
    let target = old.graph(0x1008).unwrap();
    let edit = Definitions::default()
        .prepare(
            old.info,
            Default::default(),
            Change::Remove(0x1008),
            &[],
            std::iter::once(&target),
            None,
        )
        .unwrap();
    let mut worker = new();
    install(&mut worker, &edit.definitions).unwrap();
    assert!(
        worker
            .handle(Request::Decompile { address: 0x1008 })
            .is_err()
    );
    assert!(
        worker
            .handle(Request::Rename {
                address: 0x1008,
                name: "target".into()
            })
            .is_err()
    );
    let Response::Functions {
        functions,
        analysis,
        ..
    } = worker.handle(Request::Discover).unwrap()
    else {
        panic!()
    };
    assert_eq!(functions.len(), 1);
    assert!(function_at(&functions, 0x1008).is_none());
    assert!(
        analysis
            .references
            .iter()
            .any(|r| r.caller == 0x1000 && r.address == 0x1000 && r.target == 0x1008)
    );
    let code = decode(&mut worker, Selection::Flow { entry: 0x1008 }).unwrap();
    assert_eq!(code.len(), 1);
    assert_eq!(code[0].address, 0x1008);
}
