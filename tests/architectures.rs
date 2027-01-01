//! Original compiler output, read as data by the real contained worker.
//! See tests/fixtures/architectures for the independent object dump checks.
#![cfg(any(target_os = "linux", windows))]

use ghidra_rust::headless::{Analyzer, Command, FunctionAnalysis, Input, Options, Origin, Output};
use ghidra_rust::model::{ArmMode, BinaryInfo};
use std::path::{Path, PathBuf};

#[path = "architectures/riscv_debug.rs"]
mod riscv_debug;
#[path = "architectures/riscv_objects.rs"]
mod riscv_objects;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(
        std::env::var_os("GHIDRA_RUST_TEST_ARCHITECTURES")
            .expect("Set GHIDRA_RUST_TEST_ARCHITECTURES"),
    )
    .join(name)
}

fn open(input: Input, options: Options) -> Analyzer {
    Analyzer::open(input, Path::new(env!("CARGO_BIN_EXE_ghidra-rust")), options).unwrap()
}

fn info(api: &mut Analyzer) -> Box<BinaryInfo> {
    let Output::Info { info, .. } = api.execute(Command::Info {}).unwrap() else {
        unreachable!()
    };
    info
}

fn function(api: &mut Analyzer, address: u64) -> Box<FunctionAnalysis> {
    let Output::Function { analysis } = api
        .execute(Command::Function {
            address,
            refresh: false,
        })
        .unwrap()
    else {
        unreachable!()
    };
    analysis
}

fn exact_mapping(analysis: &FunctionAnalysis) {
    let pcs: Vec<_> = analysis
        .view
        .blocks
        .iter()
        .flat_map(|b| &b.instructions)
        .map(|i| i.address)
        .collect();
    assert!(!analysis.text.is_empty());
    assert!(!analysis.mappings.is_empty(), "{}", analysis.text);
    for m in &analysis.mappings {
        assert!(analysis.text.get(m.start..m.end).is_some());
        assert!(
            m.addresses.iter().all(|pc| pcs.contains(pc)),
            "{m:?} outside {pcs:x?}"
        );
    }
}

#[test]
fn sparse_firmware_uses_selected_bytes_and_rejects_same_hash_other_map() {
    use ghidra_rust::loader::Loader;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("flash.bin");
    let project = dir.path().join("mapped.grproj");
    // Header, original x86-64 "lea eax,[rdi+7] / ret", RAM initializer.
    let bytes = [1, 2, 3, 4, 0x8d, 0x47, 7, 0xc3, 0xa5, 0xb6];
    std::fs::write(&path, bytes).unwrap();
    let loader = Loader::raw(
        "x86-64",
        "0x1000",
        "code rom 4 0x1000 4\ndata ram 8 0x700000000000 2 0x1000",
    )
    .unwrap();
    let mut api = open(
        Input::Binary(path.clone()),
        Options {
            loader,
            output_project: Some(project.clone()),
            ..Default::default()
        },
    );
    let meta = info(&mut api);
    assert_eq!(meta.file_len, bytes.len() as u64);
    let entry = function(&mut api, 0x1000);
    exact_mapping(&entry);
    assert_eq!(entry.view.blocks[0].instructions[0].bytes, &bytes[4..7]);
    let Output::Bytes { bytes: ram, .. } = api
        .execute(Command::Bytes {
            address: 0x700000000000,
            length: 6,
        })
        .unwrap()
    else {
        unreachable!()
    };
    assert_eq!(ram, [0xa5, 0xb6, 0, 0, 0, 0]);
    assert!(
        api.execute(Command::Bytes {
            address: 0x1003,
            length: 2
        })
        .is_err()
    );
    round_trip(api, project.clone(), 0x1000, Some(path.clone()));
    let other = Loader::raw(
        "x86-64",
        "0x1000",
        "code rom 4 0x1000 4\ndata ram 8 0x600000000000 2 0x1000",
    )
    .unwrap();
    let mut alias = open(
        Input::Binary(path.clone()),
        Options {
            loader: other,
            ..Default::default()
        },
    );
    let other_meta = info(&mut alias);
    assert_eq!(meta.sha256, other_meta.sha256);
    let mut saved = ghidra_rust::project::ProjectData::load(&project).unwrap();
    assert!(saved.accept_opened(&other_meta, None).is_err());
    assert_eq!(std::fs::read(path).unwrap(), bytes);
}

#[test]
#[ignore = "requires Clang 20 and LLD Thumb fixture output"]
fn mapped_thumb_uses_a_normalized_entry_and_compiler_bytes() {
    use ghidra_rust::loader::Loader;
    use object::{Object, ObjectSection};
    let dir = tempfile::tempdir().unwrap();
    let source = std::fs::read(fixture("thumb.elf")).unwrap();
    let file = object::File::parse(source.as_slice()).unwrap();
    let text = file.section_by_name(".text").unwrap().data().unwrap();
    let path = dir.path().join("thumb.bin");
    std::fs::write(&path, text).unwrap();
    let project = dir.path().join("thumb.grproj");
    let loader = Loader::raw(
        "armhf",
        "0x8000",
        &format!("thumb rom 0 0x8000 {}", text.len()),
    )
    .unwrap();
    let mut api = open(
        Input::Binary(path),
        Options {
            loader,
            output_project: Some(project.clone()),
            ..Default::default()
        },
    );
    let leaf = function(&mut api, 0x8000);
    exact_mapping(&leaf);
    assert_eq!(leaf.view.blocks[0].instructions[0].bytes, &text[..4]);
    round_trip(api, project, 0x8000, None);
}

// Info intentionally redacts the path and live file identity. A caller
// reopening an external project must supply its own explicit selection.
fn round_trip(mut api: Analyzer, project: PathBuf, entry: u64, external_binary: Option<PathBuf>) {
    let before = info(&mut api);
    let cached = function(&mut api, entry);
    api.execute(Command::SaveProject {
        embed_binary: external_binary.is_none(),
    })
    .unwrap();
    drop(api);
    let mut reopened = open(
        Input::Project {
            path: project,
            external_binary,
        },
        Options::default(),
    );
    assert!(ghidra_rust::project::same_image(
        &before,
        &info(&mut reopened)
    ));
    let saved = function(&mut reopened, entry);
    assert_eq!(saved.graph_origin, Origin::Saved);
    assert_eq!(saved.decompiled_origin, Origin::Saved);
    assert_eq!(saved.text, cached.text);
    let Output::Function { analysis } = reopened
        .execute(Command::Function {
            address: entry,
            refresh: true,
        })
        .unwrap()
    else {
        unreachable!()
    };
    assert_eq!(analysis.graph_origin, Origin::Computed);
    assert_eq!(analysis.text, cached.text);
}

#[test]
#[ignore = "requires Clang 20 and LLD ARM fixture outputs"]
fn arm_thumb_and_interworking() {
    for (name, entry, call, leaf, caller) in [
        ("arm.elf", 0x1000c, 0x1001c, ArmMode::Arm, ArmMode::Arm),
        ("soft.elf", 0x1000c, 0x1001c, ArmMode::Arm, ArmMode::Arm),
        (
            "thumb.elf",
            0x10008,
            0x10012,
            ArmMode::Thumb,
            ArmMode::Thumb,
        ),
        ("mixed.elf", 0x10008, 0x10018, ArmMode::Thumb, ArmMode::Arm),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("arm.grproj");
        let mut api = open(
            Input::Binary(fixture(name)),
            Options {
                output_project: Some(project.clone()),
                ..Default::default()
            },
        );
        let meta = info(&mut api);
        let abi = if name == "soft.elf" {
            "ARM32"
        } else {
            "ARM32 hard-float"
        };
        assert_eq!(meta.architecture, abi);
        assert_eq!(meta.entry, entry);
        for (pc, mode) in [(0x10000, leaf), (entry, caller)] {
            assert_eq!(
                meta.sections
                    .iter()
                    .find(|s| s.backs(pc, 1))
                    .unwrap()
                    .arm_mode,
                Some(mode)
            );
            assert!(meta.functions.iter().any(|f| f.address == pc));
            assert!(!ghidra_rust::call_analysis::code_address(&meta, pc + 1));
            if mode == ArmMode::Arm {
                assert!(!ghidra_rust::call_analysis::code_address(&meta, pc + 2));
            }
        }
        let callee = function(&mut api, 0x10000);
        exact_mapping(&callee);
        let pcs: Vec<_> = callee
            .view
            .blocks
            .iter()
            .flat_map(|b| &b.instructions)
            .map(|i| i.address)
            .collect();
        let last = if leaf == ArmMode::Thumb {
            0x10006
        } else {
            0x10008
        };
        assert_eq!(pcs, [0x10000, 0x10004, last]);
        let code = function(&mut api, entry);
        if caller == ArmMode::Arm {
            // The false path of the predicated BX LR reaches the prologue.
            assert!(
                code.view.edges.iter().any(|e| e.target == Some(entry + 12)
                    && e.kind == ghidra_rust::model::EdgeKind::False),
                "{name}: {:?}",
                code.view.edges
            );
        }
        assert!(
            code.view
                .calls
                .iter()
                .any(|c| c.address == call && c.target == Some(0x10000)),
            "{name}: {code:#?}"
        );
        api.execute(Command::Discover {}).unwrap();
        round_trip(
            api,
            project,
            0x10000,
            (name == "mixed.elf").then(|| fixture(name)),
        );
    }
}

#[test]
#[ignore = "requires original Clang ARM, Thumb and interworking calls"]
fn direct_arm_calls_must_agree_with_the_explicit_target_mode() {
    use ghidra_rust::loader::Loader;
    use object::{Object, ObjectSection};
    let dir = tempfile::tempdir().unwrap();
    // The firmware interpretations differ only in the target mode. The
    // unmodified direct calls point to the same address in each pair.
    for (name, leaf_len, caller, leaf, site) in [
        ("mixed", 8, "arm", "thumb", 0x10018),
        ("arm", 12, "arm", "arm", 0x1001c),
        ("thumb", 8, "thumb", "thumb", 0x10012),
    ] {
        let elf = std::fs::read(fixture(&format!("{name}.elf"))).unwrap();
        let text = object::File::parse(elf.as_slice())
            .unwrap()
            .section_by_name(".text")
            .unwrap()
            .data()
            .unwrap();
        let path = dir.path().join(format!("{name}.bin"));
        std::fs::write(&path, text).unwrap();
        let entry = 0x10000 + leaf_len;
        for (destination, valid) in [("arm", leaf == "arm"), ("thumb", leaf == "thumb")] {
            let loader = Loader::raw(
                "armhf",
                &entry.to_string(),
                &format!("{destination} leaf 0 0x10000 {leaf_len}\n{caller} caller {leaf_len} {entry} {}", text.len() - leaf_len),
            ).unwrap();
            let mut api = open(
                Input::Binary(path.clone()),
                Options {
                    loader,
                    ..Default::default()
                },
            );
            let Output::Discovery { snapshot, .. } = api.execute(Command::Discover {}).unwrap()
            else {
                unreachable!()
            };
            let calls = &snapshot.report.references;
            assert_eq!(
                calls
                    .iter()
                    .any(|r| r.address == site && r.target == 0x10000),
                valid,
                "{name} mapped to {destination}: {calls:x?}"
            );
        }
    }
}

#[test]
#[ignore = "requires Clang and LLD RISC-V fixture outputs"]
fn riscv_manual_signatures_replay_through_the_real_worker() {
    use ghidra_rust::project::ProjectData;
    use ghidra_rust::session::BinaryProtection;
    use ghidra_rust::signatures::*;
    use ghidra_rust::type_library as library;
    use ghidra_rust::type_store::{Abi, CategoryId, sources::SourceKind};
    const ROOT: CategoryId = CategoryId::ROOT;
    for (name, expected_abi, other) in [
        ("proto32.elf", Abi::Riscv32D, Abi::Riscv64D),
        ("proto64.elf", Abi::Riscv64D, Abi::Riscv32D),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let original = fixture(name);
        let project = dir.path().join("source.grproj");
        let edited = dir.path().join("edited.grproj");
        let restored = dir.path().join("restored.grproj");
        let mut api = open(
            Input::Binary(original.clone()),
            Options {
                output_project: Some(project.clone()),
                ..Default::default()
            },
        );
        let mut meta = info(&mut api);
        let file = std::fs::File::open(&original).unwrap();
        meta.source_identity = ghidra_rust::model::FileIdentity::from_file(&file);
        meta.path = original.to_str().unwrap().to_owned();
        let entry = meta
            .functions
            .iter()
            .find(|f| f.name == "weighted")
            .unwrap()
            .address;
        assert_eq!(entry, meta.entry);
        api.execute(Command::SaveProject {
            embed_binary: false,
        })
        .unwrap();
        drop(api);
        let mut loaded = ProjectData::load(&project).unwrap();
        loaded.accept_opened(&meta, None).unwrap();
        // The project deliberately serialized no live file capability.
        // Adopt the verified input descriptor just as Analyzer::open does.
        loaded.data.info.source_identity = meta.source_identity;
        let protection = BinaryProtection::open(&original)
            .unwrap()
            .bind_snapshot(&meta)
            .unwrap();
        let abi = Abi::for_container(&meta.architecture, object::BinaryFormat::Elf).unwrap();
        assert_eq!(abi, expected_abi);
        let headers = [library::Header {
            name: "reading.h".into(),
            text: "typedef int SensorReading;".into(),
        }];
        let source = library::parse_headers(&headers, abi, &loaded.data.types, ROOT).unwrap();
        source
            .preview(&loaded.data.types, abi, &source.all(ROOT))
            .unwrap()
            .apply(&mut loaded.data)
            .unwrap();
        let id = loaded
            .data
            .types
            .store()
            .find(ROOT, "SensorReading")
            .unwrap()
            .id;
        let archive = dir.path().join("reading.grtypes");
        library::export(
            &loaded.data.types,
            abi,
            &std::collections::BTreeSet::from([id]),
            "Meter",
            "1.0.0",
        )
        .unwrap()
        .save(&archive, &protection, &original, &[])
        .unwrap();
        // Import the alias from the archive into the clean project. A scalar
        // with coincident layout must still carry the exact library ABI.
        assert!(loaded.data.undo_types().unwrap());
        assert!(loaded.data.types.store().is_empty());
        assert!(library::load(&archive, other).is_err());
        let catalog = library::load(&archive, abi).unwrap();
        catalog
            .preview(&loaded.data.types, abi, &catalog.all(ROOT))
            .unwrap()
            .apply(&mut loaded.data)
            .unwrap();
        assert!(loaded.data.undo_types().unwrap());
        assert!(loaded.data.types.store().is_empty());
        assert!(loaded.data.redo_types().unwrap());
        let reading = loaded
            .data
            .types
            .store()
            .find(ROOT, "SensorReading")
            .unwrap()
            .id;
        let ty = |base| SignatureType {
            base,
            pointer_depth: 0,
        };
        let mut manual = FunctionSignature {
            function: entry,
            engine: SIGNATURE_FINGERPRINT.into(),
            abi: current_abi(&meta).unwrap(),
            convention: CallingConvention::Riscv,
            arguments: ArgumentMode::Standard,
            type_context: String::new(),
            return_type: ty(SignatureBase::F64),
            parameters: [
                ("factor", SignatureBase::F32),
                ("reading", SignatureBase::Project(reading)),
                ("extra", SignatureBase::F64),
            ]
            .into_iter()
            .map(|(name, base)| SignatureParameter {
                name: name.into(),
                ty: ty(base),
            })
            .collect(),
        };
        manual.bind_types(&loaded.data.types).unwrap();
        loaded
            .data
            .set_signature(entry, Some(manual.clone()))
            .unwrap();
        loaded.data.save(&edited, &protection, true).unwrap();
        let mut api = open(
            Input::Project {
                path: edited,
                external_binary: None,
            },
            Options {
                output_project: Some(restored.clone()),
                ..Default::default()
            },
        );
        let result = function(&mut api, entry);
        exact_mapping(&result);
        for parameter in ["SensorReading", "factor", "reading", "extra"] {
            assert!(result.text.contains(parameter), "{name}: {}", result.text);
        }
        round_trip(api, restored.clone(), entry, None);
        let saved = ProjectData::load(&restored).unwrap();
        assert_eq!(saved.data.session.signatures, [manual]);
        let provenance = &saved.data.types.provenance(reading).unwrap().sources;
        assert_eq!(provenance.len(), 2);
        assert_eq!(provenance[0].kind, SourceKind::Header);
        assert_eq!(provenance[0].name, "reading.h");
        assert_eq!(provenance[1].kind, SourceKind::Library);
        assert_eq!(provenance[1].name, "Meter");
    }
}

#[test]
#[ignore = "requires six Clang ELF and COFF objects"]
fn local_relocations_resolve_calls_and_pointers_but_never_invent_external_calls() {
    use ghidra_rust::linkage::{ExportTarget, LinkageRecord};
    for (name, call, unresolved, width) in [
        ("rel-x86_64.o", 7, 2, 8),
        ("rel-x86_64.obj", 10, 5, 8),
        ("rel-i686.o", 0x12, 0xb, 4),
        ("rel-i686.obj", 0xd, 5, 4),
        ("rel-aarch64.o", 0x18, 8, 8),
        ("rel-aarch64.obj", 0x14, 4, 8),
    ] {
        let input = fixture(name);
        let original = std::fs::read(&input).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("obj.grproj");
        let mut api = open(
            Input::Binary(input.clone()),
            Options {
                output_project: Some(project.clone()),
                ..Default::default()
            },
        );
        let image = info(&mut api);
        let coff = name.ends_with(".obj");
        assert_eq!(
            image.format,
            if coff { "COFF object" } else { "ELF object" }
        );
        let function_entry = |name: &str| {
            image
                .functions
                .iter()
                .find(|f| f.name.ends_with(name))
                .unwrap_or_else(|| panic!("Missing {name} in {image:#?}"))
                .address
        };
        let leaf = function_entry("adjust_reading");
        let caller = function_entry("total_readings");
        let external = function_entry("external_reading");
        assert_eq!(leaf, if coff { 0x11000 } else { 0x10000 });
        assert_eq!(caller, leaf + 4096);
        assert_eq!(external, caller + 4096);
        let code = function(&mut api, caller);
        exact_mapping(&code);
        assert_eq!(code.view.calls.len(), 1, "{name}: {code:#?}");
        assert_eq!(code.view.calls[0].target, Some(leaf));
        assert_eq!(code.view.calls[0].address, caller + call);
        assert!(
            api.execute(Command::Bytes {
                address: external + unresolved,
                length: 1
            })
            .is_err()
        );
        let Output::Linkage { page, .. } = api
            .execute(Command::Linkage {
                cursor: 0,
                digest: None,
            })
            .unwrap()
        else {
            unreachable!()
        };
        assert!(page.entries.iter().any(|r| matches!(r, LinkageRecord::Import(i) if i.raw.as_deref().is_some_and(|s|s.ends_with("other_reading")) && i.slot.is_none() && i.stub.is_none())));
        let pointer = page
            .entries
            .iter()
            .find_map(|r| match r {
                LinkageRecord::Export(e)
                    if e.raw
                        .as_deref()
                        .is_some_and(|s| s.ends_with("reading_pointer")) =>
                {
                    match e.target {
                        ExportTarget::Data { address } => Some(address),
                        _ => None,
                    }
                }
                _ => None,
            })
            .expect("Exported data pointer");
        let Output::Bytes { bytes, .. } = api
            .execute(Command::Bytes {
                address: pointer,
                length: width,
            })
            .unwrap()
        else {
            unreachable!()
        };
        assert_eq!(bytes, &leaf.to_le_bytes()[..width]);
        api.execute(Command::Discover {}).unwrap();
        round_trip(api, project, caller, (!coff).then(|| input.clone()));
        assert_eq!(std::fs::read(&input).unwrap(), original);
    }
}

#[test]
#[ignore = "requires Clang AArch64 objects and independently linked ELF and PE output"]
fn aarch64_object_page_and_low_offsets_match_lld_instructions() {
    use object::{Object, ObjectSection};
    let dir = tempfile::tempdir().unwrap();
    for (suffix, executable) in [("o", "elf"), ("obj", "exe")] {
        let path = fixture(&format!("refs-aarch64.{suffix}"));
        let source = std::fs::read(&path).unwrap();
        let linked = std::fs::read(fixture(&format!("refs-aarch64.{executable}"))).unwrap();
        let file = object::File::parse(source.as_slice()).unwrap();
        let text = file.section_by_name(".text").unwrap();
        let expected = object::File::parse(linked.as_slice()).unwrap();
        let expected_text = expected.section_by_name(".text").unwrap();
        assert_eq!(
            expected.section_by_name(".data").unwrap().address() - expected_text.address(),
            4096
        );
        let length = text.size() as usize;
        assert_eq!(length, 40);
        let mut api = open(Input::Binary(path.clone()), Options::default());
        let Output::Bytes { bytes, .. } = api
            .execute(Command::Bytes {
                address: 0x10000,
                length,
            })
            .unwrap()
        else {
            unreachable!()
        };
        assert_eq!(bytes, &expected_text.data().unwrap()[..length]);
        assert_ne!(bytes, text.data().unwrap());
        for entry in [0x10000, 0x10010, 0x1001c] {
            exact_mapping(&function(&mut api, entry));
        }
        let Output::Discovery { snapshot, .. } = api.execute(Command::Discover {}).unwrap() else {
            unreachable!()
        };
        let data = &snapshot.report.data.as_ref().unwrap().references;
        for (site, target, access) in [
            (0x10004, 0x11004, ghidra_rust::model::DataAccess::Read),
            (0x10014, 0x1100c, ghidra_rust::model::DataAccess::Write),
        ] {
            assert!(
                data.iter().any(|r| r.address == site
                    && r.target == target
                    && r.access == access
                    && r.size == 4),
                "{suffix}: {data:x?}"
            );
        }
        assert!(
            snapshot
                .report
                .addresses
                .as_ref()
                .unwrap()
                .references
                .iter()
                .any(|r| r.address == 0x10020 && r.target == 0x11014)
        );
        assert_eq!(std::fs::read(path).unwrap(), source);
        let text_start = text.file_range().unwrap().0 as usize;
        for field in [0, 4, 0x20] {
            let mut bad = source.clone();
            bad[text_start + field..text_start + field + 4].fill(0);
            let path = dir.path().join(format!("wrong-op-{field}.{suffix}"));
            std::fs::write(&path, bad).unwrap();
            let error = Analyzer::open(
                Input::Binary(path),
                Path::new(env!("CARGO_BIN_EXE_ghidra-rust")),
                Options::default(),
            )
            .err()
            .expect("admitted relocation on unrelated instruction");
            assert!(
                error.to_string().contains("instruction relocation"),
                "{error}"
            );
        }
    }
}

#[test]
#[ignore = "requires Clang COFF object"]
fn malformed_object_tables_and_targets_fail_in_the_worker() {
    let bytes = std::fs::read(fixture("rel-x86_64.obj")).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bad.obj");
    // A null symbol pointer with a declared count, an overlong auxiliary
    // chain or an out-of-file string heap must not remove symbol evidence.
    let symbols = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
    let count = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
    assert!((1..255).contains(&count));
    for (offset, replacement) in [
        (8, &[0u8; 4][..]),
        (symbols + 17, &[255]),
        (symbols + count * 18, &[255; 4]),
    ] {
        let mut bad = bytes.clone();
        bad[offset..offset + replacement.len()].copy_from_slice(replacement);
        std::fs::write(&path, bad).unwrap();
        assert!(
            Analyzer::open(
                Input::Binary(path.clone()),
                Path::new(env!("CARGO_BIN_EXE_ghidra-rust")),
                Options::default(),
            )
            .is_err(),
            "accepted COFF table mutation at {offset:#x}"
        );
    }
    // Section 5 contains the local call. The table pointer is a file offset.
    let table = 20 + 4 * 40 + 24;
    let at = u32::from_le_bytes(bytes[table..table + 4].try_into().unwrap()) as usize;
    for (offset, message) in [
        (table, "COFF"),
        (at, "relocation extends"),
        (at + 4, "symbol index"),
    ] {
        let mut bad = bytes.clone();
        bad[offset..offset + 4].fill(0xff);
        std::fs::write(&path, bad).unwrap();
        let error = Analyzer::open(
            Input::Binary(path.clone()),
            Path::new(env!("CARGO_BIN_EXE_ghidra-rust")),
            Options::default(),
        )
        .err()
        .expect("malformed object admitted");
        assert!(error.to_string().contains(message), "{error}");
    }
}

#[test]
#[ignore = "requires a Clang ELF object with local and external calls"]
fn malformed_elf_table_sizes_do_not_disappear_as_empty_relocation_lists() {
    use object::{Object, ObjectSection};
    let bytes = std::fs::read(fixture("rel-x86_64.o")).unwrap();
    let file = object::File::parse(bytes.as_slice()).unwrap();
    let shoff = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
    let stride = u16::from_le_bytes(bytes[58..60].try_into().unwrap()) as usize;
    assert_eq!(stride, 64);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bad.o");
    for name in [".symtab", ".rela.text.total_readings"] {
        let header = shoff + file.section_by_name(name).unwrap().index().0 * stride;
        for offset in [32, 56] {
            // sh_size and sh_entsize
            let mut bad = bytes.clone();
            bad[header + offset] ^= 1;
            std::fs::write(&path, bad).unwrap();
            assert!(
                Analyzer::open(
                    Input::Binary(path.clone()),
                    Path::new(env!("CARGO_BIN_EXE_ghidra-rust")),
                    Options::default(),
                )
                .is_err(),
                "accepted malformed {name} header field {offset}"
            );
        }
    }
}

fn mips_delay_slots(name: &str, architecture: &str, be: bool) {
    let file = fixture(name);
    let original = std::fs::read(&file).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("slots.grproj");
    let mut api = open(
        Input::Binary(file.clone()),
        Options {
            output_project: Some(project.clone()),
            ..Default::default()
        },
    );
    let meta = info(&mut api);
    assert_eq!(meta.architecture, architecture);
    assert_eq!(meta.entry, 0x10010);
    // Clang placed the final result assignment in the return delay slot.
    let leaf = function(&mut api, 0x10000);
    exact_mapping(&leaf);
    let instructions: Vec<_> = leaf
        .view
        .blocks
        .iter()
        .flat_map(|b| &b.instructions)
        .collect();
    assert_eq!(
        instructions.iter().map(|i| i.address).collect::<Vec<_>>(),
        [0x10000, 0x10004, 0x10008, 0x1000c]
    );
    let slot = 0x24220007u32;
    assert_eq!(
        instructions[3].bytes,
        if be {
            slot.to_be_bytes()
        } else {
            slot.to_le_bytes()
        }
    );
    assert!(
        leaf.text.contains('7') && leaf.text.contains("return"),
        "{}",
        leaf.text
    );
    let caller = function(&mut api, meta.entry);
    exact_mapping(&caller);
    let calls = &caller.view.calls;
    assert_eq!(calls.len(), 1, "{caller:#?}");
    assert_eq!(
        (calls[0].address, calls[0].target),
        (0x1002c, Some(0x10000))
    );
    let block = caller
        .view
        .blocks
        .iter()
        .find(|b| b.address == 0x10010)
        .unwrap();
    assert_eq!(block.instructions.last().unwrap().address, 0x10018);
    for target in [0x1001c, 0x10024] {
        assert!(
            caller
                .view
                .edges
                .iter()
                .any(|e| e.source == 0x10010 && e.target == Some(target)),
            "{caller:#?}"
        );
    }
    api.execute(Command::Discover {}).unwrap();
    round_trip(api, project, meta.entry, (!be).then(|| file.clone()));
    assert_eq!(std::fs::read(&file).unwrap(), original);
}

#[test]
#[ignore = "requires the original MIPS32r2 O32 fixture"]
fn mipsel_slot_addresses_are_separate_from_the_transfer() {
    mips_delay_slots("mipsel.elf", "MIPS32 LE (O32)", false);
}

#[test]
fn missing_mips_slot_does_not_decode_through_a_gap_or_zero_fill() {
    use ghidra_rust::loader::Loader;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mips.bin");
    std::fs::write(&path, 0x03e00008u32.to_le_bytes()).unwrap();
    let loader = Loader::raw("mipsel", "0x1000", "code text 0 0x1000 4").unwrap();
    let mut api = open(
        Input::Binary(path),
        Options {
            loader,
            ..Default::default()
        },
    );
    assert!(
        api.execute(Command::Function {
            address: 0x1000,
            refresh: true
        })
        .is_err()
    );
}

fn powerpc(name: &str, architecture: &str, entry: u64, call: u64, after_branch: u64) {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("ppc.grproj");
    let mut api = open(
        Input::Binary(fixture(name)),
        Options {
            output_project: Some(project.clone()),
            ..Default::default()
        },
    );
    let meta = info(&mut api);
    assert_eq!(meta.architecture, architecture);
    assert_eq!(meta.entry, entry);
    let leaf = function(&mut api, 0x10000);
    exact_mapping(&leaf);
    assert!(
        leaf.text.contains('7') && leaf.text.contains("return"),
        "{}",
        leaf.text
    );
    let caller = function(&mut api, entry);
    exact_mapping(&caller);
    assert!(
        caller
            .view
            .edges
            .iter()
            .any(|e| e.target == Some(after_branch)),
        "{caller:#?}"
    );
    assert_eq!(caller.view.calls.len(), 1);
    assert_eq!(
        (caller.view.calls[0].address, caller.view.calls[0].target),
        (call, Some(0x10000))
    );
    assert!(
        caller
            .view
            .blocks
            .iter()
            .flat_map(|b| &b.instructions)
            .all(|i| i.bytes.len() == 4 && i.address % 4 == 0)
    );
    api.execute(Command::Discover {}).unwrap();
    round_trip(api, project, entry, None);
}

#[test]
#[ignore = "requires the original PowerPC64 LE ELFv2 fixture"]
fn powerpc64le_global_entry_and_direct_call() {
    powerpc(
        "ppc64le.elf",
        "PowerPC64 LE (ELFv2)",
        0x10020,
        0x10048,
        0x1003c,
    );
    let dir = tempfile::tempdir().unwrap();
    let mut bytes = std::fs::read(fixture("ppc64le.elf")).unwrap();
    bytes[48..52].copy_from_slice(&1u32.to_le_bytes());
    let path = dir.path().join("elfv1.elf");
    std::fs::write(&path, bytes).unwrap();
    let error = Analyzer::open(
        Input::Binary(path),
        Path::new(env!("CARGO_BIN_EXE_ghidra-rust")),
        Options::default(),
    )
    .err()
    .expect("PPC64 ELFv1 was interpreted as ELFv2");
    assert!(error.to_string().contains("ELFv2"), "{error}");
}

#[test]
#[ignore = "requires the original Clang/LLD Mach-O container pairs"]
fn universal_slices_share_container_identity_but_never_analysis() {
    use ghidra_rust::inspection::Details;
    let exe = Path::new(env!("CARGO_BIN_EXE_ghidra-rust"));
    for name in ["fat.macho", "fat64.macho"] {
        let dir = tempfile::tempdir().unwrap();
        let binary = dir.path().join(name);
        let bytes = std::fs::read(fixture(name)).unwrap();
        std::fs::write(&binary, &bytes).unwrap();
        assert!(Analyzer::open(Input::Binary(binary.clone()), exe, Options::default()).is_err());
        let inspection = ghidra_rust::headless::inspect(&binary, exe).unwrap();
        let Details::Universal { slices, wide } = &inspection.details else {
            unreachable!()
        };
        assert_eq!(*wide, name == "fat64.macho");
        assert_eq!(slices.len(), 2);
        assert_eq!((slices[0].offset, slices[1].offset), (4096, 16384));
        let mut prior = None;
        for (i, arch, entry, leaf, call) in [
            (0, "x86-64", 0x1000002a0, 0x100000290, 0x1000002aa),
            (1, "AArch64", 0x1000002ac, 0x1000002a0, 0x1000002c4),
        ] {
            let loader = inspection.slice(i).unwrap();
            let project = dir.path().join(format!("arch{i}.grproj"));
            let mut api = open(
                Input::Binary(binary.clone()),
                Options {
                    loader,
                    output_project: Some(project.clone()),
                    ..Default::default()
                },
            );
            let meta = info(&mut api);
            assert_eq!(meta.entry, entry);
            assert_eq!(meta.architecture, arch);
            assert_eq!(meta.sha256, inspection.sha256);
            assert_eq!(meta.file_len, bytes.len() as u64);
            let code = function(&mut api, entry);
            exact_mapping(&code);
            assert!(
                code.view
                    .calls
                    .iter()
                    .any(|c| c.address == call && c.target == Some(leaf))
            );
            for unit in code.view.blocks.iter().flat_map(|b| &b.instructions) {
                let at = meta
                    .sections
                    .iter()
                    .find_map(|s| s.file_offset_at(unit.address))
                    .unwrap() as usize;
                assert!(at >= slices[i].offset as usize);
                assert_eq!(unit.bytes, bytes[at..at + unit.bytes.len()]);
            }
            api.execute(Command::Linkage {
                cursor: 0,
                digest: None,
            })
            .unwrap();
            if let Some(old) = prior.as_mut() {
                let old: &mut ghidra_rust::project::LoadedProject = old;
                assert!(old.accept_opened(&meta, None).is_err());
            }
            round_trip(
                api,
                project.clone(),
                entry,
                (i == 0).then(|| binary.clone()),
            );
            prior = Some(ghidra_rust::project::ProjectData::load(&project).unwrap());
        }
        // A change outside the selected slice still changes input identity.
        let mut changed = bytes.clone();
        changed[4095] ^= 1;
        std::fs::write(&binary, &changed).unwrap();
        let e = Analyzer::open(
            Input::Binary(binary),
            exe,
            Options {
                loader: inspection.slice(1).unwrap(),
                ..Default::default()
            },
        )
        .err()
        .expect("stale slice inventory accepted");
        assert!(e.to_string().contains("changed after selection"), "{e}");
    }
}

#[test]
fn incomplete_firmware_options_do_not_mix_inspection_help_into_errors() {
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_ghidra-rust-headless"))
        .args(["--binary", "unused.bin", "--raw", "x86-64"])
        .output()
        .unwrap();
    assert!(!result.status.success());
    let message = String::from_utf8(result.stdout).unwrap();
    assert!(
        message.contains("Firmware requires --raw CPU --entry ADDRESS"),
        "{message}"
    );
    assert!(!message.contains("--inspect"));
}

#[test]
#[ignore = "requires unsigned Clang and LLD Apple inputs with explicit subtype tags"]
fn apple_variants_keep_authenticated_returns_and_exact_direct_calls() {
    for (name, arch, entry, branch) in [
        (
            "arm64e-tagged.macho",
            "Apple arm64e",
            0x1000002a0,
            0x1000002bc,
        ),
        (
            "arm64v8-tagged.macho",
            "Apple arm64v8",
            0x10000029c,
            0x1000002b4,
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("apple.grproj");
        let mut api = open(
            Input::Binary(fixture(name)),
            Options {
                output_project: Some(project.clone()),
                ..Default::default()
            },
        );
        let image = info(&mut api);
        assert_eq!(image.architecture, arch);
        assert_eq!(image.entry, entry);
        assert_eq!(
            ghidra_rust::signatures::current_abi(&image).unwrap(),
            "AARCH64:LE:64:AppleSilicon:default"
        );
        let leaf = function(&mut api, 0x100000290);
        exact_mapping(&leaf);
        if arch == "Apple arm64e" {
            let instructions = &leaf.view.blocks[0].instructions;
            assert_eq!(instructions[0].bytes, 0xd503237fu32.to_le_bytes());
            assert_eq!(instructions.last().unwrap().address, 0x10000029c);
            assert_eq!(
                instructions.last().unwrap().bytes,
                0xd65f0fffu32.to_le_bytes()
            );
            assert!(leaf.view.edges.is_empty());
            assert!(image.warnings.iter().any(|w| w.contains("PAC")));
        }
        let code = function(&mut api, entry);
        exact_mapping(&code);
        assert!(
            code.view
                .calls
                .iter()
                .any(|c| c.address == branch && c.target == Some(0x100000290)),
            "{code:#?}"
        );
        api.execute(Command::Discover {}).unwrap();
        round_trip(api, project, entry, None);
    }
}

#[test]
#[ignore = "requires the original big-endian MIPS32 and PowerPC32 fixtures"]
fn big_endian_elf_uses_native_slots_and_calls_and_refuses_abi_flags() {
    mips_delay_slots("mips.elf", "MIPS32 BE (O32)", true);
    powerpc("ppc.elf", "PowerPC32 BE (SysV)", 0x1000c, 0x10028, 0x10028);
    let dir = tempfile::tempdir().unwrap();
    for (name, unsupported, why) in [
        ("mips.elf", 0x52001005u32, "MIPS32"), // microMIPS
        ("ppc.elf", 0x80000000, "PowerPC32"),  // embedded ABI
    ] {
        let mut bytes = std::fs::read(fixture(name)).unwrap();
        bytes[36..40].copy_from_slice(&unsupported.to_be_bytes());
        let path = dir.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        let error = Analyzer::open(
            Input::Binary(path),
            Path::new(env!("CARGO_BIN_EXE_ghidra-rust")),
            Options::default(),
        )
        .err()
        .expect("unsupported ABI was admitted");
        assert!(error.to_string().contains(why), "{error}");
    }
}

#[test]
#[ignore = "requires the compiler-generated data reference fixtures"]
fn native_reference_sites_use_the_right_endian_bytes_and_instruction_starts() {
    use ghidra_rust::model::DataAccess;
    let mut incomplete = Vec::new();
    for cpu in [
        "arm", "soft", "thumb", "rv32", "rv64", "mips", "mipsel", "ppc", "ppc64le",
    ] {
        let path = fixture(&format!("refs-{cpu}.elf"));
        let original = std::fs::read(&path).unwrap();
        let mut api = open(Input::Binary(path.clone()), Options::default());
        let meta = info(&mut api);
        let Output::Bytes { bytes, .. } = api
            .execute(Command::Bytes {
                address: 0x24000,
                length: 4,
            })
            .unwrap()
        else {
            unreachable!()
        };
        let first = 0x11223344u32;
        assert_eq!(
            bytes,
            if matches!(cpu, "mips" | "ppc") {
                first.to_be_bytes()
            } else {
                first.to_le_bytes()
            },
            "{cpu}"
        );
        let Output::Discovery { snapshot, .. } = api.execute(Command::Discover {}).unwrap() else {
            unreachable!()
        };
        let data = &snapshot.report.data.as_ref().unwrap().references;
        let addresses = &snapshot.report.addresses.as_ref().unwrap().references;
        // Instruction sites from llvm-objdump with the matching target
        // triple. Both MIPS stores and address returns occupy delay slots.
        let [load, store, form] = match cpu {
            "arm" | "soft" => [0x10008, 0x1001c, 0x1002c],
            "thumb" => [0x10008, 0x10016, 0x10022],
            "rv32" | "rv64" => [0x10004, 0x10028, 0x10014],
            "mips" | "mipsel" => [0x10008, 0x10038, 0x10020],
            "ppc" => [0x10008, 0x10034, 0x1001c],
            "ppc64le" => [0x10004, 0x10094, 0x10054],
            _ => unreachable!(),
        };
        if cpu == "ppc64le" {
            let toc = meta
                .functions
                .iter()
                .find(|f| f.name == "load_with_toc")
                .unwrap()
                .address;
            assert!(
                !data
                    .iter()
                    .any(|r| r.function == toc && r.target == 0x24004)
            );
        }
        for (name, target, access, site) in [
            ("load_sample", 0x24004, Some(DataAccess::Read), load),
            ("store_sample", 0x2400c, Some(DataAccess::Write), store),
            ("sample_location", 0x24014, None, form),
        ] {
            let entry = meta
                .functions
                .iter()
                .find(|f| f.name == name)
                .unwrap()
                .address;
            let code = function(&mut api, entry);
            exact_mapping(&code);
            let is_start = |pc| {
                code.view
                    .blocks
                    .iter()
                    .flat_map(|b| &b.instructions)
                    .any(|i| i.address == pc)
            };
            assert!(
                is_start(site),
                "{cpu} {name} missing instruction at {site:#x}"
            );
            let found = if let Some(access) = access {
                data.iter().any(|r| {
                    r.function == entry
                        && r.target == target
                        && r.access == access
                        && r.size == 4
                        && r.address == site
                })
            } else {
                addresses
                    .iter()
                    .any(|r| r.function == entry && r.target == target && r.address == site)
            };
            if !found {
                incomplete.push((cpu, name));
            }
        }
        assert_eq!(std::fs::read(path).unwrap(), original);
    }
    assert!(
        incomplete.is_empty(),
        "Missing reference evidence {incomplete:?}"
    );
}

#[test]
#[ignore = "requires the original Clang MIPS32 fixtures"]
fn renamed_mips_abi_supplements_cannot_hide_unknown_flags() {
    use object::{Object, ObjectSection};
    let dir = tempfile::tempdir().unwrap();
    for name in ["mips.elf", "mipsel.elf"] {
        let mut bytes = std::fs::read(fixture(name)).unwrap();
        let obj = object::File::parse(bytes.as_slice()).unwrap();
        let sec = obj.section_by_name(".MIPS.abiflags").unwrap();
        let (offset, len) = sec.file_range().unwrap();
        assert_eq!(len, 24);
        let flag = if obj.is_little_endian() { 16 } else { 19 };
        let name_offset = bytes
            .windows(14)
            .position(|w| w == b".MIPS.abiflags")
            .unwrap();
        bytes[name_offset + 1] = b'X';
        bytes[offset as usize + flag] = 0x80;
        let path = dir.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        let error = Analyzer::open(
            Input::Binary(path),
            Path::new(env!("CARGO_BIN_EXE_ghidra-rust")),
            Options::default(),
        )
        .err()
        .expect("unsupported supplement was admitted");
        assert!(error.to_string().contains("MIPS32"), "{error}");
    }
}

#[test]
fn big_endian_firmware_strings_keep_unaligned_virtual_addresses() {
    use ghidra_rust::loader::Loader;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sensors.bin");
    // PowerPC blr, then a packed string at an odd address in a second mapping.
    let bytes = b"\x4e\x80\x00\x20\xff\x00H\x00a\x00l\x00l\x00\x00";
    std::fs::write(&path, bytes).unwrap();
    let loader = Loader::raw(
        "ppc",
        "0x1000",
        "code boot 0 0x1000 4\ndata table 4 0x2000 11",
    )
    .unwrap();
    let mut api = open(
        Input::Binary(path),
        Options {
            loader,
            ..Default::default()
        },
    );
    let Output::Strings { strings, truncated } =
        api.execute(Command::Strings { minimum_length: 4 }).unwrap()
    else {
        unreachable!()
    };
    assert!(!truncated);
    assert_eq!(strings.len(), 1);
    let entry = &strings[0];
    assert_eq!(
        (
            entry.address,
            entry.length,
            entry.text.as_str(),
            entry.encoding.as_str()
        ),
        (0x2001, Some(8), "Hall", "UTF-16BE")
    );
    let Output::Bytes { bytes: read, .. } = api
        .execute(Command::Bytes {
            address: entry.address,
            length: 8,
        })
        .unwrap()
    else {
        unreachable!()
    };
    assert_eq!(read, &bytes[5..13]);
}

#[test]
#[ignore = "requires javac --release 17 and .NET Framework csc fixture outputs"]
fn managed_methods_match_independent_metadata_and_disassembly() {
    use ghidra_rust::inspection::{Details, managed::Runtime};
    let worker = Path::new(env!("CARGO_BIN_EXE_ghidra-rust"));
    for (
        file,
        runtime,
        ordinal,
        signature,
        expected,
        branch,
        call,
        token,
        symbol,
        switch_targets,
    ) in [
        (
            "Readings.class",
            Runtime::Jvm,
            2,
            "(IZ)I",
            &[
                0x1b, 0x99, 0x00, 0x0a, 0x1a, 0xb8, 0x00, 0x07, 0xa7, 0x00, 0x04, 0x03, 0xac,
            ][..],
            11,
            5,
            7,
            "Readings.scale (I)I",
            &[45, 36, 39, 42][..],
        ),
        (
            "Readings.dll",
            Runtime::Dotnet,
            1,
            "i32 (i32, bool)",
            &[
                0x03, 0x2d, 0x02, 0x16, 0x2a, 0x02, 0x28, 0x01, 0x00, 0x00, 0x06, 0x2a,
            ][..],
            5,
            6,
            0x0600_0001,
            "Sensors.Readings.Scale i32 (i32)",
            &[28, 31, 34, 37][..],
        ),
    ] {
        let path = fixture(file);
        let bytes = std::fs::read(&path).unwrap();
        let inspection = ghidra_rust::headless::inspect(&path, worker).unwrap();
        assert_eq!(inspection.file_len, bytes.len() as u64);
        assert!(inspection.slice(0).is_err());
        let Details::Managed { inventory } = &inspection.details else {
            panic!("missing bytecode for {file}")
        };
        assert_eq!(inventory.runtime, runtime);
        assert_eq!(inventory.methods.len(), ordinal + 3);
        let ratio = &inventory.methods[ordinal + 2];
        assert_eq!(ratio.handlers.len(), 1);
        let clause = &ratio.handlers[0];
        assert_eq!(
            clause.kind,
            ghidra_rust::inspection::managed::HandlerKind::Catch
        );
        assert!(clause.catch.is_some());
        assert_eq!(clause.start, 0);
        assert_eq!(
            (clause.end, clause.handler, clause.handler_end),
            if runtime == Runtime::Jvm {
                (4, 5, None)
            } else {
                (7, 7, Some(12))
            }
        );
        assert!(
            ratio
                .instructions
                .iter()
                .any(|i| i.offset == clause.handler)
        );
        let method = &inventory.methods[ordinal];
        assert_eq!(method.signature, signature);
        let start = method.file_offset.unwrap() as usize;
        assert_eq!(&bytes[start..start + method.length as usize], expected);
        assert_eq!(method.instructions[1].targets, [branch]);
        let invoke = method
            .instructions
            .iter()
            .find(|op| op.offset == call)
            .unwrap();
        assert_eq!(invoke.operand, Some(token));
        assert_eq!(invoke.reference, symbol);
        let classify = &inventory.methods[ordinal + 1];
        let switch = classify
            .instructions
            .iter()
            .find(|op| op.mnemonic.ends_with("switch"))
            .unwrap();
        assert_eq!(switch.targets, switch_targets);
        if runtime == Runtime::Jvm {
            assert_eq!(inventory.version, "61.0");
            assert_eq!(switch.keys, [2, 7, 80]);
            assert_eq!(method.instructions[4].targets, [12]);
        } else {
            assert_eq!(method.id, 0x06000002);
            assert_eq!(classify.max_stack, 2);
            assert_eq!(switch.keys, [0, 1, 2, 3]);
        }
        let err = Analyzer::open(Input::Binary(path.clone()), worker, Options::default())
            .err()
            .expect("managed bytes admitted as native code");
        assert!(err.to_string().contains("--inspect"), "{err}");
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_ghidra-rust-headless"))
            .args(["--inspect", "--binary"])
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
            serde_json::to_value(&inspection).unwrap()
        );
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }
}

#[test]
#[ignore = "requires the original javac class fixture"]
fn managed_class_locals_are_bounded_for_implicit_explicit_and_wide_indices() {
    use ghidra_rust::inspection::Details;
    let worker = Path::new(env!("CARGO_BIN_EXE_ghidra-rust"));
    let path = fixture("Readings.class");
    let Details::Managed { inventory } = ghidra_rust::headless::inspect(&path, worker)
        .unwrap()
        .details
    else {
        unreachable!()
    };
    // total(int, boolean) has two locals. None of these accesses fits.
    let start = inventory.methods[2].file_offset.unwrap() as usize;
    let source = std::fs::read(path).unwrap();
    assert_eq!(&source[start - 6..start - 4], &[0, 2]);
    let temp = tempfile::tempdir().unwrap();
    for (i, instruction) in [
        &[0x1c][..],               // iload_2
        &[0x1f],                   // lload_1 requires slots one and two
        &[0x39, 1],                // dstore 1
        &[0xc4, 0x15, 1, 0],       // wide iload 256
        &[0xc4, 0x84, 0, 2, 0, 1], // wide iinc 2, 1
    ]
    .into_iter()
    .enumerate()
    {
        let mut changed = source.clone();
        changed[start..start + instruction.len()].copy_from_slice(instruction);
        let candidate = temp.path().join(format!("local-{i}.class"));
        std::fs::write(&candidate, changed).unwrap();
        let error = ghidra_rust::headless::inspect(&candidate, worker).unwrap_err();
        assert!(error.to_string().contains("max_locals"), "{i}: {error}");
    }
}

#[test]
#[ignore = "requires the original JVM class and managed library"]
fn managed_inspection_rejects_interior_branches_bad_tokens_and_truncated_tables() {
    use ghidra_rust::inspection::Details;
    let dir = tempfile::tempdir().unwrap();
    let worker = Path::new(env!("CARGO_BIN_EXE_ghidra-rust"));
    for (name, ordinal, branch, token) in [("Readings.class", 2, 3, 7), ("Readings.dll", 1, 2, 7)] {
        let file = fixture(name);
        let bytes = std::fs::read(&file).unwrap();
        let report = ghidra_rust::headless::inspect(&file, worker).unwrap();
        let Details::Managed { inventory } = report.details else {
            unreachable!()
        };
        let base = inventory.methods[ordinal].file_offset.unwrap() as usize;
        let mut bad_branch = bytes.clone();
        bad_branch[base + branch] = if ordinal == 2 { 1 } else { 4 }; // middle of ifeq or call operand
        let mut bad_token = bytes.clone();
        bad_token[base + token] = 0;
        let mut malformed = bytes.clone();
        if ordinal == 2 {
            malformed.truncate(malformed.len() - 1);
        } else {
            let table = malformed
                .windows(3)
                .position(|word| word == b"#~\0")
                .unwrap();
            malformed[table - 4..table].copy_from_slice(&u32::MAX.to_le_bytes());
        }
        for (i, data) in [bad_branch, bad_token, malformed].into_iter().enumerate() {
            let path = dir.path().join(format!("{name}.{i}"));
            std::fs::write(&path, data).unwrap();
            assert!(
                ghidra_rust::headless::inspect(&path, worker).is_err(),
                "accepted {name} mutation {i}"
            );
        }
    }
}

#[test]
#[ignore = "requires the original javac and C# field fixtures"]
fn managed_field_accesses_retain_the_distinct_declaring_type_and_operand_kind() {
    use ghidra_rust::inspection::Details;
    let worker = Path::new(env!("CARGO_BIN_EXE_ghidra-rust"));
    let dir = tempfile::tempdir().unwrap();
    for (name, method, signature, expected) in [
        (
            "Fields.class",
            "Fields.adjust",
            "(I)I",
            [
                (2, "getfield", "Fields.offset I"),
                (6, "putstatic", "Fields.last I"),
                (9, "getstatic", "Fields.last I"),
            ],
        ),
        (
            "Fields.dll",
            "Sensors.Fields.Adjust",
            "instance i32 (i32)",
            [
                (2, "ldfld", "Sensors.Fields.Offset i32"),
                (8, "stsfld", "Sensors.Fields.Last i32"),
                (13, "ldsfld", "Sensors.Fields.Last i32"),
            ],
        ),
    ] {
        let input = fixture(name);
        let bytes = std::fs::read(&input).unwrap();
        let report = ghidra_rust::headless::inspect(&input, worker).unwrap();
        let Details::Managed { inventory } = report.details else {
            unreachable!()
        };
        use ghidra_rust::inspection::managed::HandlerKind;
        let sample = inventory
            .methods
            .iter()
            .find(|m| m.name.to_ascii_lowercase().ends_with(".sample"))
            .unwrap();
        assert_eq!(sample.handlers.len(), 1);
        let handler = &sample.handlers[0];
        assert_eq!(
            handler.kind,
            if name.ends_with("dll") {
                HandlerKind::Finally
            } else {
                HandlerKind::CatchAll
            }
        );
        assert!(handler.catch.is_none() && handler.filter.is_none());
        assert_eq!(
            (
                handler.start,
                handler.end,
                handler.handler,
                handler.handler_end
            ),
            if name.ends_with("dll") {
                (0, 10, 10, Some(17))
            } else {
                (0, 6, 12, None)
            }
        );
        let adjust = inventory.methods.iter().find(|m| m.name == method).unwrap();
        assert_eq!(adjust.signature, signature);
        let actual: Vec<_> = adjust
            .instructions
            .iter()
            .filter(|op| !op.reference.is_empty())
            .map(|op| (op.offset, op.mnemonic.as_str(), op.reference.as_str()))
            .collect();
        assert_eq!(actual, expected);
        let at = adjust.file_offset.unwrap() as usize;
        let mut changed = bytes.clone();
        // A method token cannot stand in for a field, even when its row
        // exists. Conversely the JVM descriptor must describe a field.
        if name.ends_with("dll") {
            changed[at + 3..at + 7].copy_from_slice(&0x06000001u32.to_le_bytes());
        } else {
            let descriptor = changed
                .windows(4)
                .position(|s| s == [1, 0, 1, b'I'])
                .unwrap();
            changed[descriptor + 3] = b'V';
        }
        let invalid = dir.path().join(name);
        std::fs::write(&invalid, changed).unwrap();
        assert!(ghidra_rust::headless::inspect(&invalid, worker).is_err());
        assert_eq!(std::fs::read(&input).unwrap(), bytes);
    }
}

#[test]
#[ignore = "requires the original C# field and exception fixtures"]
fn managed_cli_argument_and_local_indices_must_fit_the_signature() {
    use ghidra_rust::inspection::Details;
    let worker = Path::new(env!("CARGO_BIN_EXE_ghidra-rust"));
    let dir = tempfile::tempdir().unwrap();
    for (name, method) in [
        ("Fields.dll", "Sensors.Fields.Adjust"),
        ("Readings.dll", "Sensors.Readings.Ratio"),
    ] {
        let input = fixture(name);
        let bytes = std::fs::read(&input).unwrap();
        let report = ghidra_rust::headless::inspect(&input, worker).unwrap();
        let Details::Managed { inventory } = report.details else {
            unreachable!()
        };
        let body = inventory.methods.iter().find(|m| m.name == method).unwrap();
        let at = body.file_offset.unwrap() as usize;
        let invalid = dir.path().join("invalid.dll");
        let check = |offset: usize, replacement: &[u8]| {
            let mut changed = bytes.clone();
            changed[offset..offset + replacement.len()].copy_from_slice(replacement);
            std::fs::write(&invalid, changed).unwrap();
            let error = ghidra_rust::headless::inspect(&invalid, worker).unwrap_err();
            assert!(
                error.message.contains("CLI argument or local"),
                "{name} {replacement:x?} {error}"
            );
        };
        if name == "Fields.dll" {
            // Instance receiver and one int, no locals. Cover implicit,
            // short and two-byte-index operations.
            for op in [
                &[0x04][..],
                &[0x06],
                &[0x0e, 2],
                &[0x11, 0],
                &[0xfe, 9, 2, 0],
                &[0xfe, 0x0e, 0xff, 0xff],
            ] {
                check(at, op);
            }
        } else {
            // Remove the local signature from the fat header, then try a
            // one-past-the-end local with the original signature present.
            check(at - 4, &[0; 4]);
            let store = body
                .instructions
                .iter()
                .find(|op| op.mnemonic == "stloc.0")
                .unwrap();
            check(at + store.offset as usize, &[0x0b]);
        }
    }
}
