//! Differential checks against source invariants and the unstripped ELF.
//! Only the selected binary is opened by the production worker.
mod comparison;
mod exceptions;

use super::{discover_batches, open, request};
use comparison::{Batch, Facts};
use ghidra_rust::client::WorkerClient;
use ghidra_rust::model::{DataAccess, DataProvenance, FunctionView, Request, Response};
use object::{Object, ObjectSection, ObjectSymbol};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

// The decompiler may elide instructions. Every PC it does emit for these
// functions should be a real instruction in the independently walked graph.
fn check_mappings(worker: &mut WorkerClient, path: &Path, view: &FunctionView) {
    let reply = request(
        worker,
        Request::Decompile {
            address: view.address,
        },
    );
    check_reply(path, view, reply);
}

fn check_reply(path: &Path, view: &FunctionView, reply: Response) {
    let address = view.address;
    let pcs: BTreeSet<_> = view
        .blocks
        .iter()
        .flat_map(|b| b.instructions.iter().map(|i| i.address))
        .collect();
    let Response::Decompiled {
        text,
        mappings,
        semantics,
        ..
    } = reply
    else {
        panic!("missing decompilation at {address:#x} in {path:?}");
    };
    let mut mapped = mappings.iter().flat_map(|m| &m.addresses).peekable();
    assert_eq!(
        semantics
            .warnings
            .iter()
            .any(|w| w.contains("exception handlers")),
        view.warnings
            .iter()
            .any(|w| w.contains("exception metadata")),
        "exception coverage at {address:#x} in {path:?}"
    );
    assert!(
        !text.is_empty() && mapped.peek().is_some(),
        "{path:?}: {text}"
    );
    for pc in mapped {
        assert!(
            pcs.contains(pc),
            "mapped PC {pc:#x} absent from graph at {address:#x} in {path:?}"
        );
    }
}

fn stripped_copy(original: &Path) -> std::path::PathBuf {
    let stripped = original.with_extension("stripped");
    let output = Command::new("strip")
        .arg("-o")
        .arg(&stripped)
        .arg(original)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    stripped
}

fn check(path: &Path, arch: &str, symbols: &BTreeMap<&str, u64>, batch: &mut Batch, label: String) {
    let (mut worker, info) = open(path);
    assert_eq!(info.architecture, arch);
    let (functions, state) = discover_batches(&mut worker, &info, true);
    let entry = symbols["flow_entry"];
    let agree = symbols["flow_agree"];
    let conflict = symbols["flow_conflict"];
    let update = symbols["flow_update"];
    let slots = symbols["flow_slots"];
    let callees = BTreeSet::from([agree, conflict, update]);
    assert_eq!(info.entry, entry);
    assert_eq!(
        functions.iter().map(|f| f.address).collect::<BTreeSet<_>>(),
        BTreeSet::from([entry, agree, conflict, update]),
        "inventory {path:?}"
    );
    let analysis = state.snapshot();
    batch.check(
        label,
        path,
        &info.sha256,
        &functions,
        &analysis,
        Facts {
            entries: [entry, agree, conflict, update].into(),
            calls: [(entry, agree), (entry, conflict), (entry, update)].into(),
            accesses: [
                (agree, slots, false),
                (update, slots, false),
                (update, slots + 4, true),
            ]
            .into(),
        },
    );
    let calls: BTreeSet<_> = analysis
        .references
        .iter()
        .map(|r| {
            assert_eq!(r.caller, entry);
            (r.address, r.target)
        })
        .collect();
    assert_eq!(calls.len(), 3);
    assert_eq!(
        calls
            .iter()
            .map(|&(_, target)| target)
            .collect::<BTreeSet<_>>(),
        callees
    );
    let data = &analysis.data.as_ref().unwrap().references;
    let sites: Vec<_> = data
        .iter()
        .filter(|r| [agree, conflict, update].contains(&r.function))
        .map(|r| {
            (
                r.function,
                r.address,
                r.target,
                r.size,
                r.access,
                r.provenance,
            )
        })
        .collect();
    let agree_site = symbols["flow_agree_load"];
    assert!(
        sites.contains(&(
            agree,
            agree_site,
            slots,
            4,
            DataAccess::Read,
            DataProvenance::Propagated
        )),
        "missing agreed read in {path:?}: {sites:x?}"
    );
    assert!(
        data.iter()
            .all(|r| r.address != symbols["flow_conflict_load"]),
        "ambiguous read in {path:?}"
    );
    assert_eq!(
        sites.len(),
        3,
        "unexpected accesses in {path:?}: {sites:x?}"
    );
    for (target, access) in [(slots, DataAccess::Read), (slots + 4, DataAccess::Write)] {
        assert!(
            data.iter().any(|r| r.function == update
                && r.target == target
                && r.access == access
                && r.size == 4),
            "{path:?}: {sites:x?}"
        );
    }
    for address in [entry, agree, conflict, update] {
        let Response::Graph { view } = request(&mut worker, Request::Graph { address }) else {
            panic!("missing graph at {address:#x} in {path:?}");
        };
        assert!(view.warnings.is_empty(), "{path:?}: {:?}", view.warnings);
        if address == entry {
            assert_eq!(
                view.calls
                    .iter()
                    .map(|c| (c.address, c.target.unwrap()))
                    .collect::<BTreeSet<_>>(),
                calls
            );
        }
        check_mappings(&mut worker, path, &view);
    }
}

fn compare(batch: &mut Batch, compiler: &str, arch: &str, flags: &[&str]) {
    let directory = tempfile::tempdir().unwrap();
    for opt in ["-O0", "-O2"] {
        let build = |stripped| {
            let kind = if stripped { "stripped" } else { "symbols" };
            let path = directory.path().join(format!("{arch}{opt}-{kind}"));
            let mut command = Command::new(compiler);
            command.args(flags).args([
                opt,
                "-ffreestanding",
                "-fno-stack-protector",
                "-fno-pie",
                "-no-pie",
                "-nostdlib",
                "-static",
                "-Wl,-e,flow_entry",
                "tests/fixtures/correctness/flow.c",
                "tests/fixtures/correctness/joins.S",
            ]);
            if stripped {
                command.arg("-Wl,-s");
            }
            let output = command.arg("-o").arg(&path).output().unwrap();
            assert!(
                output.status.success(),
                "{command:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            path
        };
        let original = build(false);
        let stripped = build(true);
        let bytes = std::fs::read(&original).unwrap();
        let file = object::File::parse(bytes.as_slice()).unwrap();
        let twin = std::fs::read(&stripped).unwrap();
        let other = object::File::parse(twin.as_slice()).unwrap();
        assert!(other.symbols().next().is_none());
        assert_eq!(file.entry(), other.entry());
        for name in [".text", ".data"] {
            let a = file.section_by_name(name).unwrap();
            let b = other.section_by_name(name).unwrap();
            assert_eq!(a.address(), b.address());
            assert_eq!(a.data().unwrap(), b.data().unwrap());
        }
        let symbols = file
            .symbols()
            .map(|s| (s.name().unwrap(), s.address()))
            .collect();
        for path in [original, stripped] {
            let label = format!("{compiler}-{}", path.file_name().unwrap().to_string_lossy());
            check(&path, arch, &symbols, batch, label.clone());
            eprintln!("passed {label}");
        }
    }
}

#[test]
fn gcc_reference_corpus() {
    let mut batch = Batch::default();
    compare(&mut batch, "gcc", "x86-64", &["-m64"]);
    compare(&mut batch, "gcc", "x86", &["-m32"]);
    batch.compare();
}

#[test]
#[ignore = "Requires Clang and LLD with x86 and AArch64 targets"]
fn clang_reference_corpus() {
    let mut batch = Batch::default();
    for (arch, target) in [
        ("x86-64", "x86_64-linux-gnu"),
        ("x86", "i386-linux-gnu"),
        ("AArch64", "aarch64-linux-gnu"),
    ] {
        compare(
            &mut batch,
            "clang",
            arch,
            &["-target", target, "-fuse-ld=lld"],
        );
    }
    batch.compare();
}

#[test]
fn nested_switch_preserves_inner_case_only_call() {
    use ghidra_rust::model::EdgeEvidence;
    let mut batch = Batch::default();
    let directory = tempfile::tempdir().unwrap();
    for flags in [["-fPIE", "-pie"], ["-fno-pie", "-no-pie"]] {
        let path = super::compile(
            directory.path(),
            "nested",
            Path::new("tests/fixtures/correctness/nested.c"),
            &[
                "-O2",
                "-fno-tree-switch-conversion",
                "-fno-reorder-blocks-and-partition",
                flags[0],
                flags[1],
            ],
            false,
        );
        let bytes = std::fs::read(&path).unwrap();
        let file = object::File::parse(bytes.as_slice()).unwrap();
        let symbols: BTreeMap<_, _> = file
            .symbols()
            .map(|s| (s.name().unwrap(), s.address()))
            .collect();
        let entry = symbols["nested"];
        let target = symbols["inner_helper"];
        let stripped = stripped_copy(&path);
        for (path, stripped) in [(path, false), (stripped, true)] {
            let (mut worker, info) = open(&path);
            let (functions, state) = discover_batches(&mut worker, &info, true);
            let kind = if stripped { "stripped" } else { "symbols" };
            let snapshot = state.snapshot();
            batch.check(
                format!("nested-O2{}-{kind}", flags[1]),
                &path,
                &info.sha256,
                &functions,
                &snapshot,
                Facts {
                    entries: [symbols["main"], entry, target].into(),
                    calls: [(entry, target)].into(),
                    ..Facts::default()
                },
            );
            if stripped {
                assert_eq!(
                    state.admission(entry).expect("tail destination").reason,
                    ghidra_rust::model::AdmissionReason::CorroboratedTail
                );
            }
            let Response::Graph { view } = request(&mut worker, Request::Graph { address: entry })
            else {
                panic!("no switch graph");
            };
            let switches: BTreeSet<_> = view
                .edges
                .iter()
                .filter(|edge| edge.evidence == Some(EdgeEvidence::EngineJumpTable))
                .map(|edge| edge.source)
                .collect();
            assert_eq!(
                switches.len(),
                2,
                "{path:?} {flags:?}: {:?} {:?}",
                view.edges,
                view.warnings
            );
            let site = view
                .calls
                .iter()
                .find(|c| c.target == Some(target))
                .expect("inner call")
                .address;
            assert!(
                snapshot
                    .references
                    .iter()
                    .any(|r| r.caller == entry && r.address == site && r.target == target)
            );
            check_mappings(&mut worker, &path, &view);
        }
    }
    batch.compare();
}
