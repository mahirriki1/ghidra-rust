//! Original compiler output, read as data by the real contained worker.
//! See tests/fixtures/architectures for the independent object dump checks.
#![cfg(any(target_os = "linux", windows))]

use ghidra_rust::headless::{Analyzer, Command, FunctionAnalysis, Input, Options, Origin, Output};
use ghidra_rust::model::{ArmMode, BinaryInfo};
use std::path::{Path, PathBuf};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os("GHIDRA_RUST_TEST_ARCHITECTURES").expect("Set GHIDRA_RUST_TEST_ARCHITECTURES"))
        .join(name)
}

fn open(input: Input, options: Options) -> Analyzer {
    Analyzer::open(input, Path::new(env!("CARGO_BIN_EXE_ghidra-rust")), options).unwrap()
}

fn info(api: &mut Analyzer) -> Box<BinaryInfo> {
    let Output::Info { info, .. } = api.execute(Command::Info {}).unwrap() else { unreachable!() };
    info
}

fn function(api: &mut Analyzer, address: u64) -> Box<FunctionAnalysis> {
    let Output::Function { analysis } = api.execute(Command::Function { address, refresh: false }).unwrap() else { unreachable!() };
    analysis
}

fn exact_mapping(analysis: &FunctionAnalysis) {
    let pcs: Vec<_> = analysis.view.blocks.iter().flat_map(|b| &b.instructions).map(|i| i.address).collect();
    assert!(!analysis.text.is_empty());
    assert!(!analysis.mappings.is_empty(), "{}", analysis.text);
    for m in &analysis.mappings {
        assert!(analysis.text.get(m.start..m.end).is_some());
        assert!(m.addresses.iter().all(|pc| pcs.contains(pc)), "{m:?} outside {pcs:x?}");
    }
}

fn round_trip(mut api: Analyzer, project: PathBuf, entry: u64, embedded: bool) {
    let before = info(&mut api);
    let cached = function(&mut api, entry);
    api.execute(Command::SaveProject { embed_binary: embedded }).unwrap();
    drop(api);
    let mut reopened = open(Input::Project { path: project, external_binary: (!embedded).then(|| PathBuf::from(&before.path)) }, Options::default());
    assert!(ghidra_rust::project::same_image(&before, &info(&mut reopened)));
    let saved = function(&mut reopened, entry);
    assert_eq!(saved.graph_origin, Origin::Saved);
    assert_eq!(saved.decompiled_origin, Origin::Saved);
    assert_eq!(saved.text, cached.text);
    let Output::Function { analysis } = reopened.execute(Command::Function { address: entry, refresh: true }).unwrap() else { unreachable!() };
    assert_eq!(analysis.graph_origin, Origin::Computed);
    assert_eq!(analysis.text, cached.text);
}

#[test]
#[ignore = "requires Clang 20 and LLD ARM fixture outputs"]
fn arm_thumb_and_interworking() {
    for (name, entry, call, leaf, caller) in [
        ("arm.elf", 0x1000c, 0x1001c, ArmMode::Arm, ArmMode::Arm),
        ("thumb.elf", 0x10008, 0x10012, ArmMode::Thumb, ArmMode::Thumb),
        ("mixed.elf", 0x10008, 0x10018, ArmMode::Thumb, ArmMode::Arm),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("arm.grproj");
        let mut api = open(Input::Binary(fixture(name)), Options { output_project: Some(project.clone()), ..Default::default() });
        let meta = info(&mut api);
        assert_eq!(meta.architecture, "ARM32 hard-float");
        assert_eq!(meta.entry, entry);
        for (pc, mode) in [(0x10000, leaf), (entry, caller)] {
            assert_eq!(meta.sections.iter().find(|s| s.backs(pc,1)).unwrap().arm_mode, Some(mode));
            assert!(meta.functions.iter().any(|f| f.address == pc));
            assert!(!ghidra_rust::call_analysis::code_address(&meta, pc + 1));
            if mode == ArmMode::Arm {
                assert!(!ghidra_rust::call_analysis::code_address(&meta, pc + 2));
            }
        }
        let callee = function(&mut api, 0x10000);
        exact_mapping(&callee);
        let pcs: Vec<_> = callee.view.blocks.iter().flat_map(|b| &b.instructions).map(|i| i.address).collect();
        let last = if leaf == ArmMode::Thumb { 0x10006 } else { 0x10008 };
        assert_eq!(pcs, [0x10000,0x10004,last]);
        let code = function(&mut api, entry);
        assert!(code.view.calls.iter().any(|c| c.address == call && c.target == Some(0x10000)), "{name}: {code:#?}");
        api.execute(Command::Discover {}).unwrap();
        round_trip(api, project, 0x10000, name != "mixed.elf");
    }
}
