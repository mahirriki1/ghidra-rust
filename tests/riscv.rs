//! Original RV32 ILP32D and RV64 LP64D inputs exercised through the actual worker.
//! The tests never execute these inputs.
#![cfg(any(target_os = "linux", windows))]
#[allow(dead_code)]
mod common;

use ghidra_rust::client::{WorkerClient, WorkerEvent};
use ghidra_rust::listing_edits::{Selection, Span};
use ghidra_rust::model::{BinaryInfo, FunctionView, ListingBinding, Request, Response};
use ghidra_rust::project::ProjectData;
use ghidra_rust::session::{Annotation, Session};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn request(worker: &mut WorkerClient, request: Request) -> Response {
    let id = worker.send(request).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match worker.poll() {
            Some(WorkerEvent::Reply(reply)) => {
                assert_eq!(reply.id, id);
                if let Response::Progress { progress } = &reply.response {
                    progress.validate_after(None).unwrap();
                } else {
                    return reply.response;
                }
            }
            Some(WorkerEvent::Failed(e)) => panic!("Worker failed: {e}"),
            None => std::thread::sleep(Duration::from_millis(10)),
        }
        assert!(Instant::now() < deadline, "Worker timed out");
    }
}

fn start(path: &Path) -> WorkerClient {
    WorkerClient::start_using_executable(
        eframe::egui::Context::default(),
        path,
        Path::new(env!("CARGO_BIN_EXE_ghidra-rust")),
    )
    .unwrap()
}

#[derive(Clone, Copy)]
enum Target {
    Rv32,
    Rv64,
}

impl Target {
    fn elf(self, symbols: bool) -> (Vec<u8>, u64) {
        match self {
            Self::Rv32 => common::rv32_elf(symbols),
            Self::Rv64 => common::rv64_elf(symbols),
        }
    }

    fn flags(self) -> usize {
        match self {
            Self::Rv32 => 36,
            Self::Rv64 => 48,
        }
    }
}

fn open(worker: &mut WorkerClient, path: &Path, target: Target) -> BinaryInfo {
    let reply = request(
        worker,
        Request::Open {
            loader: Default::default(),
            path: path.to_str().unwrap().into(),
            debug: Default::default(),
        },
    );
    let Response::Opened { info, .. } = reply else {
        panic!("Open failed: {reply:?}")
    };
    let (name, abi) = match target {
        Target::Rv32 => ("RISC-V 32", "ILP32D"),
        Target::Rv64 => ("RISC-V 64", "LP64D"),
    };
    assert_eq!(info.architecture, name);
    assert_eq!(info.format, "ELF");
    assert!(ghidra_rust::signatures::current_abi(&info).is_err());
    assert!(info.warnings.iter().any(|w| w.contains(abi)));
    info
}

fn graph(worker: &mut WorkerClient, address: u64) -> FunctionView {
    match request(worker, Request::Graph { address }) {
        Response::Graph { view } => view,
        other => panic!("CFG at {address:#x}: {other:?}"),
    }
}

#[test]
fn mixed_width_call_discovery_and_listing_have_exact_addresses() {
    check_discovery(Target::Rv64);
}

#[test]
fn rv32_compressed_call_recovers_the_correct_two_byte_return_site() {
    check_discovery(Target::Rv32);
}

fn check_discovery(target: Target) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("no symbols.elf");
    let (bytes, base) = target.elf(false);
    std::fs::write(&path, &bytes).unwrap();
    let mut worker = start(&path);
    let info = open(&mut worker, &path, target);
    assert_eq!(info.entry, base);
    assert!(info.functions.iter().all(|f| f.address != base + 22));
    for address in [base + 1, base + 23, base + 40] {
        assert!(matches!(
            request(&mut worker, Request::Graph { address }),
            Response::Error { .. }
        ));
        assert!(matches!(
            request(&mut worker, Request::Decompile { address }),
            Response::Error { .. }
        ));
    }
    // A two-byte range ending mid-call is complete on RV32, but invalid
    // on RV64 even though both endpoints satisfy two-byte alignment.
    let short = request(
        &mut worker,
        Request::Disassemble {
            selection: Selection::Ranges {
                ranges: vec![Span::new(base + 6, 2).unwrap()],
            },
        },
    );
    match (target, short) {
        (
            Target::Rv32,
            Response::Disassembled {
                binary_sha256,
                instructions,
                ..
            },
        ) => {
            assert_eq!(binary_sha256, info.sha256);
            assert_eq!(instructions.len(), 1);
            assert_eq!(instructions[0].address, base + 6);
            assert_eq!(instructions[0].bytes, [1, 0x28]);
        }
        (Target::Rv64, Response::Error { message }) => {
            assert!(message.contains("cuts"), "{message}")
        }
        (_, reply) => panic!("Wrong decoding of halfword at call site: {reply:?}"),
    }
    let entry = graph(&mut worker, base);
    assert_eq!(entry.calls.len(), 1);
    assert_eq!(entry.calls[0].address, base + 6);
    assert_eq!(entry.calls[0].target, Some(base + 22));
    let starts: Vec<_> = entry
        .blocks
        .iter()
        .flat_map(|b| &b.instructions)
        .map(|i| (i.address - base, i.bytes.len()))
        .collect();
    match target {
        Target::Rv32 => assert_eq!(
            starts,
            [(0, 2), (2, 4), (6, 2), (8, 2), (10, 4), (14, 4), (18, 2)]
        ),
        Target::Rv64 => assert_eq!(starts, [(0, 2), (2, 4), (6, 4), (10, 4), (14, 4), (18, 2)]),
    }
    let reply = request(&mut worker, Request::Discover);
    let Response::Functions {
        functions,
        analysis,
        ..
    } = reply
    else {
        panic!("{reply:?}")
    };
    analysis.validate(&info, &functions).unwrap();
    assert!(functions.iter().any(|f| f.address == base + 22));
    let binding = ListingBinding {
        generation: 1,
        token: 7,
    };
    let reply = request(
        &mut worker,
        Request::Listing {
            binding,
            entries: vec![base + 22],
        },
    );
    let Response::Listing {
        binding: returned,
        outcomes,
    } = reply
    else {
        panic!("{reply:?}")
    };
    assert_eq!(binding, returned);
    assert_eq!(outcomes.len(), 1);
    let view = outcomes[0].view.as_ref().unwrap();
    assert!(view.blocks.iter().any(|b| b.address == base + 32));
    assert!(view.blocks.iter().any(|b| b.address == base + 26));
    for i in view.blocks.iter().flat_map(|b| &b.instructions) {
        let offset = 0x100 + (i.address - base) as usize;
        assert_eq!(i.bytes, bytes[offset..offset + i.bytes.len()]);
    }
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
}

#[test]
fn mapped_decompilation_persists_through_portable_and_external_projects() {
    check_projects(Target::Rv64);
}

#[test]
fn rv32_mapped_decompilation_and_project_roundtrip() {
    check_projects(Target::Rv32);
}

fn check_projects(target: Target) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fixture.elf");
    let (bytes, base) = target.elf(true);
    let address = base + 22;
    std::fs::write(&path, &bytes).unwrap();
    let mut worker = start(&path);
    let info = open(&mut worker, &path, target);
    assert!(
        info.functions
            .iter()
            .any(|f| f.address == address && f.name.ends_with("rv_increment"))
    );
    let guard = worker.protection().bind_snapshot(&info).unwrap();
    let view = graph(&mut worker, address);
    let reply = request(&mut worker, Request::Decompile { address });
    let Response::Decompiled {
        text,
        mappings,
        address: returned,
        ..
    } = reply
    else {
        panic!("{reply:?}")
    };
    assert_eq!(returned, address);
    assert!(text.contains("return"), "{text}");
    assert!(!mappings.is_empty(), "{text}");
    ghidra_rust::selection::validate_mappings(&text, &mappings, &info.sections).unwrap();
    let pcs: Vec<_> = view
        .blocks
        .iter()
        .flat_map(|b| &b.instructions)
        .map(|i| i.address)
        .collect();
    assert!(
        mappings
            .iter()
            .flat_map(|m| &m.addresses)
            .all(|pc| pcs.contains(pc))
    );
    let mut session = Session::new(info.sha256.clone());
    session.annotations.insert(
        address,
        Annotation {
            comment: "Compressed boundary".into(),
            ..Default::default()
        },
    );
    let mut data = ProjectData {
        definitions: Default::default(),
        types: Default::default(),
        debug_source: None,
        debug_state: String::new(),
        use_debug_info: false,
        debug_skip: Vec::new(),
        function_results: Vec::new(),
        semantics: Default::default(),
        info,
        session,
        view: Some(view),
        decompiled: Some(text),
        mappings,
        strings: Vec::new(),
        strings_truncated: false,
        crypto: Vec::new(),
        crypto_truncated: false,
        selected_address: Some(address),
        discovery: None,
    };
    let project = dir.path().join("fixture.grproj");
    for embed in [false, true] {
        data.save(&project, &guard, embed).unwrap();
        let loaded = ProjectData::load(&project).unwrap();
        assert!(loaded.cache_compatible);
        assert_eq!(loaded.binary.is_some(), embed);
        assert_eq!(loaded.data.decompiled, data.decompiled);
        assert_eq!(
            loaded.data.session.annotations[&address].comment,
            "Compressed boundary"
        );
        let actual = loaded.binary.as_ref().map_or(path.as_path(), |b| b.path());
        let mut reopened = start(actual);
        if let Some(binary) = &loaded.binary {
            reopened.retain_source(Arc::new(binary.clone()));
        }
        let fresh = open(&mut reopened, actual, target);
        loaded.data.validate_against(&fresh).unwrap();
        assert_eq!(graph(&mut reopened, address).address, address);
        let mut resaved = loaded.data;
        let protection = reopened.protection().bind_snapshot(&fresh).unwrap();
        resaved.info.source_identity = fresh.source_identity;
        let second = dir.path().join("second.grproj");
        resaved.save(&second, &protection, embed).unwrap();
        assert!(ProjectData::load(&second).unwrap().cache_compatible);
    }
    let original = std::fs::read(&project).unwrap();
    if matches!(target, Target::Rv32) {
        // A 64-bit project field cannot extend a 32-bit entry or section.
        let entry = data.info.entry;
        data.info.entry = (1 << 32) + entry;
        assert!(
            data.save(&project, &guard, true)
                .unwrap_err()
                .contains("RV32 entry")
        );
        data.info.entry = entry;
        let size = data.info.sections[0].size;
        data.info.sections[0].size = 1 << 32;
        assert!(
            data.save(&project, &guard, true)
                .unwrap_err()
                .contains("RV32 section")
        );
        data.info.sections[0].size = size;
        assert_eq!(std::fs::read(&project).unwrap(), original);
    }
    // First two bytes still announce a 32-bit instruction. The whole file
    // range is backed, but the shortened cached instruction is invalid.
    data.view.as_mut().unwrap().blocks[0].instructions[0]
        .bytes
        .truncate(2);
    assert!(data.save(&project, &guard, true).is_err());
    assert_eq!(std::fs::read(&project).unwrap(), original);
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
}

#[test]
#[ignore = "set GHIDRA_RUST_TEST_RV64_ELF to the linked riscv_calls.c fixture"]
fn compiler_generated_rv64_functions_match_file_bytes_and_engine_pcs() {
    check_compiler(Target::Rv64, "GHIDRA_RUST_TEST_RV64_ELF");
}

#[test]
#[ignore = "set GHIDRA_RUST_TEST_RV32_ELF to the linked riscv_calls.c fixture"]
fn compiler_generated_rv32_functions_match_file_bytes_and_engine_pcs() {
    check_compiler(Target::Rv32, "GHIDRA_RUST_TEST_RV32_ELF");
}

fn check_compiler(target: Target, variable: &str) {
    let path = std::env::var_os(variable).expect("Build riscv_calls.c first");
    let path = Path::new(&path);
    assert!(std::fs::metadata(path).unwrap().len() < 1024 * 1024);
    let original = std::fs::read(path).unwrap();
    let mut worker = start(path);
    let info = open(&mut worker, path, target);
    let entry = |name: &str| {
        info.functions
            .iter()
            .find(|f| f.name == name)
            .unwrap_or_else(|| panic!("Missing fixture symbol {name}"))
            .address
    };
    let caller = entry("reading_total");
    let callee = entry("adjust_reading");
    assert_eq!(info.entry, caller);
    assert_ne!(caller, callee);
    let mut widths = std::collections::BTreeSet::new();
    for address in [caller, callee] {
        let view = graph(&mut worker, address);
        let mut starts = std::collections::BTreeSet::new();
        for i in view.blocks.iter().flat_map(|b| &b.instructions) {
            assert!(i.address.is_multiple_of(2));
            assert!(starts.insert(i.address));
            widths.insert(i.bytes.len());
            let section = info
                .sections
                .iter()
                .find(|s| s.executable && s.backs(i.address, i.bytes.len() as u64))
                .unwrap();
            let offset = section.file_offset_at(i.address).unwrap() as usize;
            assert_eq!(i.bytes, original[offset..offset + i.bytes.len()]);
        }
        assert!(starts.contains(&address));
        if address == caller {
            assert_eq!(view.calls.len(), 1, "{view:#x?}");
            let call = &view.calls[0];
            assert!(starts.contains(&call.address));
            // A linker may leave a two-instruction indirect call unrelaxed.
            if let Some(target) = call.target {
                assert_eq!(target, callee);
            }
        }
        let reply = request(&mut worker, Request::Decompile { address });
        let Response::Decompiled {
            address: returned,
            text,
            mappings,
            ..
        } = reply
        else {
            panic!("No compiler fixture decompilation: {reply:?}");
        };
        assert_eq!(returned, address);
        assert!(text.contains("return"), "{text}");
        assert!(!mappings.is_empty());
        ghidra_rust::selection::validate_mappings(&text, &mappings, &info.sections).unwrap();
        assert!(
            mappings
                .iter()
                .flat_map(|m| &m.addresses)
                .all(|pc| starts.contains(pc))
        );
    }
    assert_eq!(widths, [2, 4].into());
    assert_eq!(std::fs::read(path).unwrap(), original);
}

#[test]
fn worker_rejects_other_abis_before_loading_engine_context() {
    for target in [Target::Rv32, Target::Rv64] {
        reject_other_flags(target);
    }
}

fn reject_other_flags(target: Target) {
    let dir = tempfile::tempdir().unwrap();
    for flags in [0u32, 1, 3, 4, 7, 13, 37] {
        let path = dir.path().join(format!("other-{flags}.elf"));
        let (mut bytes, _) = target.elf(true);
        bytes[target.flags()..target.flags() + 4].copy_from_slice(&flags.to_le_bytes());
        std::fs::write(&path, bytes).unwrap();
        let mut worker = start(&path);
        let reply = request(
            &mut worker,
            Request::Open {
                loader: Default::default(),
                path: path.to_str().unwrap().into(),
                debug: Default::default(),
            },
        );
        assert!(matches!(&reply, Response::Error { .. }), "{reply:?}");
    }
}

#[test]
fn rv32_rejects_a_section_that_crosses_the_top_of_memory() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wrap.elf");
    let (mut bytes, _) = common::rv32_elf(false);
    // e_entry, PT_LOAD vaddr/paddr and .text sh_addr all agree on the
    // start. The last 8 bytes of this section would wrap through zero.
    for offset in [24, 60, 64, 0x400 + 40 + 12] {
        bytes[offset..offset + 4].copy_from_slice(&0xffff_ffe0u32.to_le_bytes());
    }
    std::fs::write(&path, &bytes).unwrap();
    let mut worker = start(&path);
    let response = request(
        &mut worker,
        Request::Open {
            loader: Default::default(),
            path: path.to_str().unwrap().into(),
            debug: Default::default(),
        },
    );
    let Response::Error { message } = response else {
        panic!("Expected section validation failure: {response:?}")
    };
    assert!(message.contains("RV32 section"), "{message}");
    assert_eq!(std::fs::read(path).unwrap(), bytes);
}
