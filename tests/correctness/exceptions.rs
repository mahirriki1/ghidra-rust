//! Local exception paths and recognized no-return calls, with and without PLT stubs.
use super::{
    Batch, Facts, check_mappings, check_reply, discover_batches, open, request, stripped_copy,
};
use ghidra_rust::model::{Request, Response};
use object::{Object, ObjectSection, ObjectSymbol};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

#[test]
fn exception_frames_and_straight_line_wrappers() {
    check_exceptions(false);
}

#[test]
fn exceptions_and_wrappers_using_indirect_import_slots() {
    check_exceptions(true);
}

fn import_slot(file: &object::File<'_>, name: &str) -> u64 {
    use object::{ObjectSymbolTable, RelocationTarget};
    let symbols = file.dynamic_symbol_table().unwrap();
    file.dynamic_relocations()
        .unwrap()
        .find_map(|(slot, relocation)| {
            let RelocationTarget::Symbol(i) = relocation.target() else {
                return None;
            };
            (symbols.symbol_by_index(i).ok()?.name().ok()? == name).then_some(slot)
        })
        .unwrap_or_else(|| panic!("missing relocation for {name}"))
}

fn check_exceptions(indirect: bool) {
    use ghidra_rust::model::{EdgeEvidence, NoReturnEvidence};
    let directory = tempfile::tempdir().unwrap();
    let mut batch = Batch::default();
    for (opt, code, link) in [
        ("-O0", "-fPIE", "-pie"),
        ("-O2", "-fPIE", "-pie"),
        ("-O0", "-fno-pie", "-no-pie"),
        ("-O2", "-fno-pie", "-no-pie"),
    ] {
        let original = directory.path().join(format!("exceptions{opt}{link}"));
        let output = Command::new("g++")
            .args([
                opt,
                code,
                link,
                if indirect { "-fno-plt" } else { "-fplt" },
                "-Wl,-z,relro",
                "-fno-inline",
                "-fno-reorder-blocks-and-partition",
                "-fno-optimize-sibling-calls",
                "tests/fixtures/correctness/exception.cpp",
                "-o",
            ])
            .arg(&original)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stripped = stripped_copy(&original);
        let bytes = std::fs::read(&original).unwrap();
        let file = object::File::parse(bytes.as_slice()).unwrap();
        let symbols: BTreeMap<_, _> = file
            .symbols()
            .map(|s| (s.name().unwrap(), s.address()))
            .collect();
        let caller = symbols["caller"];
        let stop = symbols["stop_now"];
        // An allocated but unsupported LSDA must retain the warning without
        // turning the catch-only function into an ordinary successor.
        let unsupported = original.with_extension("unsupported");
        let mut copy = std::fs::read(&stripped).unwrap();
        let (offset, length) = object::File::parse(copy.as_slice())
            .unwrap()
            .section_by_name(".gcc_except_table")
            .unwrap()
            .file_range()
            .unwrap();
        copy[offset as usize..(offset + length) as usize].fill(0);
        std::fs::write(&unsupported, copy).unwrap();
        let (mut worker, _) = open(&unsupported);
        let Response::Graph { view } = request(
            &mut worker,
            Request::Graph {
                address: symbols["catches"],
            },
        ) else {
            panic!("missing graph for unsupported exception table");
        };
        assert!(view.warnings.iter().any(|w| w.contains("exception")));
        assert!(
            !view
                .edges
                .iter()
                .any(|e| matches!(e.evidence, Some(EdgeEvidence::ExceptionLandingPad { .. })))
        );
        assert!(
            !view
                .calls
                .iter()
                .any(|c| c.target == Some(symbols["from_handler"]))
        );
        drop(worker);
        for address in [symbols["catches"], caller] {
            // Emulate going directly to a virtual address before discovery.
            // Use a separate worker so the requested function cannot seed
            // the discovery assertions below.
            let (mut raw, info) = open(&stripped);
            assert!(info.functions.iter().all(|f| f.address != address));
            let code = request(&mut raw, Request::Decompile { address });
            let Response::Graph { view } = request(&mut raw, Request::Graph { address }) else {
                panic!("missing pre-discovery graph in {stripped:?}");
            };
            check_reply(&stripped, &view, code);
        }
        if indirect && opt == "-O2" && link == "-pie" {
            let (mut renamed, _) = open(&stripped);
            let address = symbols["catches"];
            assert!(matches!(
                request(
                    &mut renamed,
                    Request::Rename {
                        address,
                        name: "analyst_catches".into(),
                    }
                ),
                Response::Renamed { .. }
            ));
            let Response::Decompiled { text, .. } =
                request(&mut renamed, Request::Decompile { address })
            else {
                panic!("missing renamed function");
            };
            assert!(text.contains("analyst_catches"), "{text}");
        }
        for (path, kind) in [(original, "symbols"), (stripped, "stripped")] {
            let (mut worker, info) = open(&path);
            let (functions, state) = discover_batches(&mut worker, &info, true);
            let snapshot = state.snapshot();
            let calls = if indirect { "got" } else { "plt" };
            let catches = symbols["catches"];
            batch.check(
                format!("exceptions{opt}{link}-{calls}-{kind}"),
                &path,
                &info.sha256,
                &functions,
                &snapshot,
                Facts {
                    entries: [
                        symbols["main"],
                        caller,
                        catches,
                        symbols["sometimes_stops"],
                        stop,
                        symbols["from_handler"],
                        symbols["maybe_throws"],
                    ]
                    .into(),
                    calls: [
                        (symbols["main"], caller),
                        (caller, stop),
                        (caller, catches),
                        (caller, symbols["sometimes_stops"]),
                        (catches, symbols["from_handler"]),
                        (catches, symbols["maybe_throws"]),
                    ]
                    .into(),
                    ..Facts::default()
                },
            );
            // Decompiling first must not depend on a previous Graph request
            // to resolve a terminal indirect call or annotate exception flow.
            let first = request(
                &mut worker,
                Request::Decompile {
                    address: symbols["catches"],
                },
            );
            let mut graph = |address| match request(&mut worker, Request::Graph { address }) {
                Response::Graph { view } => view,
                other => panic!("{path:?}: {other:?}"),
            };
            let view = graph(caller);
            assert_eq!(view.calls.len(), 3, "{path:?}: {view:?}");
            let stopped = graph(stop);
            let terminal = stopped.calls.first().expect("terminal import");
            let expected = if indirect {
                let slot = import_slot(&file, "exit");
                assert!(functions.iter().all(|f| f.address != slot));
                assert_eq!(terminal.target, None);
                assert_eq!(
                    terminal.no_return,
                    Some(NoReturnEvidence::ImportSlot { slot }),
                    "{path:?}: {stopped:?}"
                );
                NoReturnEvidence::ImportSlot { slot }
            } else {
                assert_eq!(terminal.no_return, Some(NoReturnEvidence::NamedTarget));
                NoReturnEvidence::InferredWrapper {
                    callee: terminal.target.unwrap(),
                }
            };
            let nested = graph(symbols["via_relay"]);
            assert_eq!(nested.calls[0].target, Some(symbols["relay"]));
            assert_eq!(
                nested.calls[0].no_return,
                Some(expected),
                "{path:?}: {nested:?}"
            );
            let beyond = graph(symbols["depth_limit"]);
            assert_eq!(beyond.calls[0].target, Some(symbols["via_relay"]));
            assert_eq!(beyond.calls[0].no_return, None);
            let call = view.calls.iter().find(|c| c.target == Some(stop)).unwrap();
            assert_eq!(call.no_return, Some(expected), "{path:?}: {view:?}");
            assert!(
                view.calls
                    .iter()
                    .filter(|c| c.target != Some(stop))
                    .all(|c| c.no_return.is_none())
            );
            let block = view
                .blocks
                .iter()
                .find(|b| b.instructions.last().unwrap().address == call.address)
                .unwrap();
            assert!(!view.edges.iter().any(|e| e.source == block.address));
            let handler = graph(symbols["catches"]);
            let conditional = graph(symbols["sometimes_stops"]);
            assert!(
                handler.warnings.iter().any(|w| w.contains("exception")),
                "{path:?}: {handler:?}"
            );
            let mut thrown = false;
            let mut returning = false;
            for edge in &handler.edges {
                let Some(EdgeEvidence::ExceptionLandingPad { call }) = edge.evidence else {
                    continue;
                };
                assert!(
                    handler
                        .blocks
                        .iter()
                        .any(|b| Some(b.address) == edge.target)
                );
                let site = handler.calls.iter().find(|c| c.address == call).unwrap();
                let source = handler
                    .blocks
                    .iter()
                    .find(|b| b.address == edge.source)
                    .unwrap();
                let last = source.instructions.last().unwrap();
                assert_eq!(last.address, call);
                let normal: Vec<_> = handler
                    .edges
                    .iter()
                    .filter(|e| e.source == edge.source && e.evidence.is_none())
                    .map(|e| e.target)
                    .collect();
                if site.no_return
                    == Some(if indirect {
                        NoReturnEvidence::ImportSlot {
                            slot: import_slot(&file, "__cxa_throw"),
                        }
                    } else {
                        NoReturnEvidence::NamedTarget
                    })
                {
                    thrown = true;
                    assert!(normal.is_empty());
                } else if site.target == Some(symbols["maybe_throws"]) {
                    returning = true;
                    assert_eq!(normal, [Some(call + last.bytes.len() as u64)]);
                }
            }
            assert!(thrown && returning, "{path:?}: {:?}", handler.edges);
            let helper = handler
                .calls
                .iter()
                .find(|c| c.target == Some(symbols["from_handler"]))
                .expect("catch-only helper");
            assert!(snapshot.references.iter().any(|r| {
                r.caller == symbols["catches"]
                    && r.address == helper.address
                    && r.target == symbols["from_handler"]
            }));
            assert!(
                snapshot
                    .references
                    .iter()
                    .any(|r| r.caller == caller && r.address == call.address && r.target == stop)
            );
            check_reply(&path, &handler, first);
            for function in [&view, &stopped, &conditional, &handler] {
                check_mappings(&mut worker, &path, function);
            }
        }
    }
    batch.compare();
}

#[test]
fn ambiguous_or_writable_import_is_not_a_terminal_slot() {
    let directory = tempfile::tempdir().unwrap();
    for setting in ["relro", "norelro"] {
        let path = directory.path().join(setting);
        let output = Command::new("g++")
            .args([
                "-O2",
                "-fPIE",
                "-pie",
                "-fno-plt",
                "-fno-inline",
                "-fno-optimize-sibling-calls",
                "-fno-reorder-blocks-and-partition",
            ])
            .arg(format!("-Wl,-z,{setting}"))
            .arg("tests/fixtures/correctness/exception.cpp")
            .arg("-o")
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let bytes = std::fs::read(&path).unwrap();
        let file = object::File::parse(bytes.as_slice()).unwrap();
        let symbol = |name| {
            file.symbols()
                .find(|s| s.name().ok() == Some(name))
                .unwrap()
                .address()
        };
        let stop = symbol("stop_now");
        let caller = symbol("caller");
        let check = |path: &Path| {
            let (mut worker, _) = open(path);
            for address in [stop, caller] {
                let Response::Graph { view } = request(&mut worker, Request::Graph { address })
                else {
                    panic!("missing graph for {path:?}");
                };
                let site = view
                    .calls
                    .iter()
                    .find(|c| c.target == if address == stop { None } else { Some(stop) })
                    .expect("fixture call");
                assert!(site.no_return.is_none(), "{path:?}: {site:?}");
            }
        };
        if setting == "norelro" {
            check(&path);
            continue;
        }
        let malformed = |name, copy| {
            let variant = directory.path().join(name);
            std::fs::write(&variant, copy).unwrap();
            check(&variant);
        };
        let exit = import_slot(&file, "exit");
        let other = import_slot(&file, "abort");
        let (offset, length) = file
            .section_by_name(".rela.dyn")
            .unwrap()
            .file_range()
            .unwrap();
        for (name, slot, value, field) in [
            ("duplicate", other, exit, 0),
            ("overlapping", other, exit - 1, 0),
            ("nonzero-addend", exit, 1, 16),
        ] {
            let mut copy = bytes.clone();
            let row = copy[offset as usize..(offset + length) as usize]
                .as_chunks_mut::<24>()
                .0
                .iter_mut()
                .find(|row| row[..8] == slot.to_le_bytes())
                .expect("relocation row");
            row[field..field + 8].copy_from_slice(&value.to_le_bytes());
            malformed(name, copy);
        }
        // Alter one source of loader evidence at a time. The import name
        // and call instruction are identical in all of these variants.
        use object::elf;
        let mut weak = bytes.clone();
        let (offset, _) = file
            .section_by_name(".dynsym")
            .unwrap()
            .file_range()
            .unwrap();
        let symbol = file
            .dynamic_symbols()
            .find(|s| s.name().ok() == Some("exit"))
            .unwrap();
        let info = &mut weak[offset as usize + symbol.index().0 * 24 + 4];
        *info = (elf::STB_WEAK << 4) | elf::STT_FUNC;
        malformed("weak", weak);

        let mut partial = bytes.clone();
        let (offset, size) = file
            .section_by_name(".dynamic")
            .unwrap()
            .file_range()
            .unwrap();
        let row = partial[offset as usize..(offset + size) as usize]
            .as_chunks_mut::<16>()
            .0
            .iter_mut()
            .find(|row| row[..8] == u64::from(elf::DT_RELASZ).to_le_bytes())
            .unwrap();
        row[8..].copy_from_slice(&(length - 1).to_le_bytes());
        malformed("short-rela", partial);

        let phoff = u64::from_le_bytes(bytes[32..40].try_into().unwrap()) as usize;
        let phnum = u16::from_le_bytes(bytes[56..58].try_into().unwrap()) as usize;
        let mut mismatched = bytes.clone();
        let relro = mismatched[phoff..phoff + phnum * 56]
            .as_chunks_mut::<56>()
            .0
            .iter_mut()
            .find(|row| row[..4] == elf::PT_GNU_RELRO.to_le_bytes())
            .unwrap();
        relro[8] ^= 8; // p_offset no longer matches the loaded bytes
        malformed("mismatched-relro", mismatched);
    }
}
