use super::*;
use crate::model::{
    AddressAnalysis, AddressReference, BasicBlock, CallAnalysis, CallReference, CodeMapping,
    DataAccess, DataAnalysis, DataProvenance, DataReference, DiscoveryOutcome, DiscoveryStatus,
    FileIdentity, FunctionView, MAX_CALL_REFERENCES, MAX_SEARCH_PAGE_RESULTS, MAX_SEARCH_RESULTS,
    SectionInfo,
};
use crate::save_guards::Guards;
use std::fs::{self, File};

struct Fixture {
    _dir: tempfile::TempDir,
    project: PathBuf,
    info: BinaryInfo,
    protection: BinaryProtection,
    guards: Guards,
}

const LOW: u64 = 0x1000;
const HIGH: u64 = 0xffff_ffff_fffe_0000;

impl Fixture {
    fn new(owners: &[u64]) -> Self {
        Self::in_dir(owners, tempfile::tempdir().unwrap())
    }

    fn in_dir(owners: &[u64], dir: tempfile::TempDir) -> Self {
        let path = dir.path().join("fixture.bin");
        fs::write(&path, vec![0x90; 131072]).unwrap();
        let protection = BinaryProtection::open(&path).unwrap();
        let info = BinaryInfo {
            loader: Default::default(),
            path: protection.path().to_string_lossy().into_owned(),
            architecture: "x86-64".into(),
            format: "ELF".into(),
            entry: LOW,
            file_len: 131072,
            sha256: crate::session::fingerprint(&path).unwrap(),
            source_identity: FileIdentity::from_file(&File::open(&path).unwrap()),
            sections: [LOW, HIGH]
                .into_iter()
                .enumerate()
                .map(|(i, address)| SectionInfo {
                    arm_mode: None,
                    name: format!(".code{i}"),
                    address,
                    size: 65536,
                    file_size: 65536,
                    file_offset: i as u64 * 65536,
                    executable: true,
                })
                .collect(),
            functions: owners
                .iter()
                .map(|&address| FunctionInfo {
                    address,
                    name: format!("function_{address:x}"),
                })
                .collect(),
            functions_truncated: false,
            warnings: Vec::new(),
        };
        let project = dir.path().join("test.grproj");
        let protection = protection.bind_snapshot(&info).unwrap();
        Self {
            _dir: dir,
            project,
            info,
            protection,
            guards: Default::default(),
        }
    }

    fn destination(&self) -> Destination<'_> {
        Destination {
            protection: &self.protection,
            guards: &self.guards,
        }
    }

    fn open(&self, id: u8, resume: bool) -> Result<ProjectIndex, String> {
        let program = Projection::capture(
            Key([id; 32]),
            Mode::ListingAndCode,
            &self.info,
            &Default::default(),
            &[],
            false,
        )?
        .prepare()?;
        ProjectIndex::open(
            &self.project,
            #[cfg(all(windows, target_arch = "x86_64"))]
            &crate::app::test_worker().unwrap(),
            program,
            resume,
            &Default::default(),
            |_| {},
        )
    }

    fn write(&self, index: &mut ProjectIndex, owners: &[u64]) {
        let result = index
            .append(
                &self.destination(),
                &outcomes(owners),
                &evidence(owners),
                &Default::default(),
                |pc| Ok(rendered(function(pc))),
            )
            .unwrap();
        assert_eq!(result, Publication::Committed);
    }
}

#[test]
fn identical_bytes_and_owners_have_distinct_keys_for_different_section_mappings() {
    let fixture = Fixture::new(&[LOW, HIGH]);
    let info = &fixture.info;
    let mut results = FunctionResults::new(8 * 1024 * 1024);
    results.open(&info.sha256, &[]);
    results.update_inputs(info.functions.clone(), Vec::new());
    let start = std::time::Instant::now();
    while results.preparing() {
        results.poll_inputs();
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        std::thread::yield_now();
    }
    let key = |input: &BinaryInfo| {
        Key::capture(
            &results,
            &ProjectTypes::default(),
            true,
            &[],
            Mode::Listing,
            layout_digest(input).unwrap(),
            input.functions_truncated,
        )
        .unwrap()
    };
    let mut changed = info.clone();
    changed.path = "extracted/private-copy".into();
    changed.source_identity = None;
    assert_eq!(key(info), key(&changed));
    let offset = changed.sections[0].file_offset;
    changed.sections[0].file_offset = changed.sections[1].file_offset;
    changed.sections[1].file_offset = offset;
    assert_ne!(key(info), key(&changed));
    changed.sections.clone_from(&info.sections);
    changed.sections[1].executable = false;
    assert_ne!(key(info), key(&changed));

    let mut slice = info.clone();
    slice.format = "Mach-O".into();
    let slice_key = |index| {
        let mut selected = slice.clone();
        selected.loader = crate::loader::Loader::MachSlice {
            index,
            sha256: info.sha256.clone(),
        };
        key(&selected)
    };
    assert_ne!(slice_key(0), slice_key(1));

    let mut arm = info.clone();
    arm.architecture = crate::architecture::ARM.into();
    arm.sections[0].arm_mode = Some(crate::model::ArmMode::Arm);
    let arm_key = key(&arm);
    arm.sections[0].arm_mode = Some(crate::model::ArmMode::Thumb);
    assert_ne!(arm_key, key(&arm));
}

fn rendered(saved: SavedFunction) -> Rendered {
    Rendered {
        saved: Some(saved),
        worker_stopped: false,
    }
}

fn outcomes(owners: &[u64]) -> Vec<DiscoveryOutcome> {
    owners
        .iter()
        .map(|&address| DiscoveryOutcome {
            address,
            status: DiscoveryStatus::Done,
        })
        .collect()
}

fn evidence(owners: &[u64]) -> CallAnalysis {
    CallAnalysis {
        functions_examined: owners.len(),
        decode_attempts: owners.len() * 4,
        references: owners
            .iter()
            .map(|&caller| CallReference {
                caller,
                address: caller + 1,
                target: HIGH,
            })
            .collect(),
        data: Some(DataAnalysis {
            accesses_examined: owners.len(),
            operations_charged: owners.len(),
            references: owners
                .iter()
                .map(|&function| DataReference {
                    function,
                    address: function + 2,
                    target: HIGH,
                    size: 4,
                    access: DataAccess::Write,
                    provenance: DataProvenance::Propagated,
                })
                .collect(),
            ..Default::default()
        }),
        addresses: Some(Box::new(AddressAnalysis {
            candidates_examined: owners.len(),
            references: owners
                .iter()
                .map(|&function| AddressReference {
                    function,
                    address: function + 3,
                    target: HIGH,
                    provenance: DataProvenance::InstructionLocal,
                })
                .collect(),
            ..Default::default()
        })),
        ..Default::default()
    }
}

fn function(address: u64) -> SavedFunction {
    let text = format!("label_{address:x}:\n  return alpha + βeta;\n  return unknown;\n");
    let start = text.find("alpha").unwrap();
    SavedFunction {
        view: FunctionView {
            address,
            blocks: vec![BasicBlock {
                address,
                instructions: vec![Instruction {
                    address,
                    bytes: vec![0x90],
                    mnemonic: "MOV".into(),
                    operands: format!("EAX, 0x{address:x}"),
                }],
            }],
            edges: vec![],
            calls: vec![],
            warnings: vec![],
        },
        decompiled: Some(text),
        mappings: vec![CodeMapping {
            start,
            end: start + 5,
            addresses: vec![address],
        }],
        semantics: Default::default(),
    }
}

#[test]
fn an_inferred_call_in_a_lazy_record_still_requires_an_exact_inventory_entry() {
    use crate::model::{CallSite, IndirectTarget};
    let fixture = Fixture::new(&[LOW, HIGH]);
    let mut index = fixture.open(1, true).unwrap();
    let mut saved = function(LOW);
    saved.view.calls.push(CallSite {
        address: LOW,
        target: None,
        no_return: None,
        inferred: Some(IndirectTarget {
            target: HIGH + 1,
            pointer_slot: None,
        }),
    });
    let write = |index: &mut ProjectIndex, saved: SavedFunction| {
        index.append(
            &fixture.destination(),
            &outcomes(&[LOW]),
            &evidence(&[LOW]),
            &Default::default(),
            |_| Ok(rendered(saved.clone())),
        )
    };
    assert!(write(&mut index, saved.clone()).is_err());
    assert_eq!(index.progress().committed, 0);
    saved.view.calls[0].inferred.as_mut().unwrap().target = HIGH;
    assert_eq!(write(&mut index, saved).unwrap(), Publication::Committed);
    let attached = fixture.open(1, false).unwrap();
    assert!(!attached.contains(HIGH));
    assert!(attached.load(HIGH).unwrap().is_none());
    let recovered = attached.load(LOW).unwrap().unwrap();
    assert_eq!(recovered.view.calls[0].navigation_target(), Some(HIGH));
    assert!(recovered.view.calls[0].target.is_none());
}

#[test]
fn lazy_loading_compares_manual_instruction_bytes_with_the_current_replay() {
    use crate::listing_edits::{Change, Selection, Span};
    let f = Fixture::new(&[LOW]);
    let mut manual: Vec<_> = (LOW..LOW + 4)
        .map(|address| Instruction {
            address,
            mnemonic: "NOP".into(),
            operands: String::new(),
            bytes: vec![0x90],
        })
        .collect();
    let change = Change::Function {
        entry: LOW,
        create: false,
        selection: Selection::Ranges {
            ranges: vec![Span {
                start: LOW,
                end: LOW + 4,
            }],
        },
    };
    let defs = Definitions::default()
        .prepare(
            f.info.clone(),
            ProjectTypes::default(),
            change,
            &manual,
            std::iter::empty(),
            None,
        )
        .unwrap()
        .definitions;
    let open = |manual: &[Instruction], resume| {
        let program = Projection::capture(
            Key([7; 32]),
            Mode::ListingAndCode,
            &f.info,
            &defs,
            manual,
            false,
        )?
        .prepare()?;
        ProjectIndex::open(
            &f.project,
            #[cfg(all(windows, target_arch = "x86_64"))]
            &crate::app::test_worker().unwrap(),
            program,
            resume,
            &Default::default(),
            |_| {},
        )
    };
    let mut writer = open(&manual, true).unwrap();
    f.write(&mut writer, &[LOW]);
    assert!(open(&manual, false).unwrap().load(LOW).unwrap().is_some());
    manual[0].bytes[0] ^= 1;
    let mismatched = open(&manual, false).unwrap();
    assert!(mismatched.load(LOW).unwrap_err().contains("differ"));
    manual.swap(0, 1);
    assert!(open(&manual, false).is_err());
}

#[test]
fn process_death_during_a_page_releases_the_lease_and_resumes_only_complete_owners() {
    const CHILD: &str = "GHIDRA_RUST_TEST_INDEX_CRASH_PARENT";
    const STOP: i32 = 73;
    if let Some(root) = std::env::var_os(CHILD) {
        let f = Fixture::in_dir(&[LOW, HIGH], tempfile::tempdir_in(root).unwrap());
        let _lease = f.destination().lock(&f.project, &f.info).unwrap();
        let mut index = f.open(1, true).unwrap();
        f.write(&mut index, &[LOW]);
        index
            .append(
                &f.destination(),
                &outcomes(&[HIGH]),
                &evidence(&[HIGH]),
                &Default::default(),
                // Exit after the second page's evidence was staged but before
                // publication. Neither Rust nor SQLite destructors run here.
                |_| std::process::exit(STOP),
            )
            .unwrap();
        panic!("test did not reach the interruption");
    }
    let root = tempfile::tempdir().unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "project::index::tests::process_death_during_a_page_releases_the_lease_and_resumes_only_complete_owners",
            "--test-threads=1",
        ])
        .env(CHILD, root.path())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(STOP));
    let mut f = Fixture::new(&[LOW, HIGH]);
    let child = fs::read_dir(root.path())
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    f.project = child.join("test.grproj");
    let _lease = f.destination().lock(&f.project, &f.info).unwrap();
    let mut recovered = f.open(1, true).unwrap();
    assert_eq!(recovered.progress().restored, 1);
    assert!(recovered.load(LOW).unwrap().is_some());
    assert!(recovered.load(HIGH).unwrap().is_none());
    f.write(&mut recovered, &[HIGH]);
    assert_eq!(f.open(1, false).unwrap().progress().committed, 2);
}

#[test]
fn two_writers_cannot_reserve_the_same_space_but_readers_can_attach() {
    let fixture = Fixture::new(&[LOW, HIGH]);
    let destination = fixture.destination();
    let reserve = || destination.lock(&fixture.project, &fixture.info);
    let lease = reserve().unwrap();
    let mut writer = fixture.open(1, true).unwrap();
    fixture.write(&mut writer, &[LOW]);
    assert!(reserve().is_err());
    assert!(fixture.open(1, false).unwrap().load(LOW).unwrap().is_some());
    drop(lease);
    reserve().unwrap();
}

#[test]
fn oversized_page_retries_a_smaller_batch_without_slicing_reference_counts() {
    let reference = Fixture::new(&[LOW, HIGH]);
    let mut one = reference.open(1, true).unwrap();
    reference.write(&mut one, &[LOW]);
    let fixture = Fixture::new(&[LOW, HIGH]);
    let mut writer = fixture.open(1, true).unwrap();
    writer.budget = one.progress().bytes;
    let owners = [LOW, HIGH];
    let result = writer
        .append(
            &fixture.destination(),
            &outcomes(&owners),
            &evidence(&owners),
            &Default::default(),
            |address| Ok(rendered(function(address))),
        )
        .unwrap();
    assert_eq!(result, Publication::Retry(1));
    assert_eq!(writer.progress().committed, 0);
    assert_eq!(fs::read_dir(writer.directory()).unwrap().count(), 0);
    fixture.write(&mut writer, &[LOW]);
    let restored = fixture.open(1, true).unwrap();
    assert_eq!(restored.progress().committed, 1);
    assert_eq!(restored.progress().references, one.progress().references);
    assert!(
        restored
            .references(Direction::Outgoing, HIGH, None)
            .unwrap()
            .rows
            .is_empty()
    );
}

#[test]
fn an_existing_page_alias_to_the_input_is_never_written_or_removed() {
    let fixture = Fixture::new(&[LOW]);
    let mut writer = fixture.open(1, true).unwrap();
    let path = writer
        .directory
        .join(format!("{}-000000.gri", writer.prefix));
    fs::hard_link(fixture.protection.path(), &path).unwrap();
    let result = writer.append(
        &fixture.destination(),
        &outcomes(&[LOW]),
        &evidence(&[LOW]),
        &Default::default(),
        |pc| Ok(rendered(function(pc))),
    );
    assert!(result.is_err());
    assert!(path.is_file());
    assert_eq!(writer.progress().committed, 0);
    fixture.protection.verify_current_snapshot().unwrap();
}

#[test]
fn oversized_individual_records_report_missing_coverage_without_losing_later_owners() {
    let owners = [LOW, LOW + 0x1000, HIGH];
    let f = Fixture::new(&owners);
    let mut index = f.open(1, true).unwrap();
    let result = index.append(
        &f.destination(),
        &outcomes(&owners),
        &evidence(&owners),
        &Default::default(),
        |pc| {
            let mut saved = function(pc);
            if pc != HIGH {
                // A single control byte expands to six bytes in JSON. The
                // first owner fits as a graph, the second cannot fit at all.
                let count = if pc == LOW { 256 } else { 700 };
                saved.view.blocks[0].instructions = (0..count)
                    .map(|i| Instruction {
                        address: pc + i,
                        bytes: vec![0x90],
                        mnemonic: "nop".into(),
                        operands: "\u{1}".repeat(4096),
                    })
                    .collect();
                saved.decompiled =
                    (pc == LOW).then(|| "\u{1}".repeat(crate::model::MAX_DECOMPILED_BYTES));
                saved.mappings.clear();
            }
            Ok(rendered(saved))
        },
    );
    assert_eq!(result.unwrap(), Publication::Committed);
    drop(index);
    let index = f.open(1, true).unwrap();
    let p = index.progress();
    assert_eq!((p.restored, p.graphs, p.decompiled, p.failed), (3, 2, 1, 1));
    let graph = index.load(LOW).unwrap().unwrap();
    assert!(graph.decompiled.is_none() && graph.mappings.is_empty());
    assert_eq!(graph.view.blocks[0].instructions.len(), 256);
    assert!(index.load(owners[1]).unwrap().is_none());
    assert!(index.load(HIGH).unwrap().unwrap().decompiled.is_some());
    assert_eq!(
        index
            .references(Direction::Incoming, HIGH, None)
            .unwrap()
            .rows
            .len(),
        9
    );
}

#[test]
fn interrupted_render_retries_a_shorter_batch_before_committing_references() {
    let owners = [LOW, LOW + 16, HIGH];
    for keep_graph in [false, true] {
        let f = Fixture::new(&owners);
        let mut index = f.open(1, true).unwrap();
        let render = |pc| {
            if pc == LOW {
                return Ok(rendered(function(pc)));
            }
            assert_eq!(pc, owners[1], "cannot continue with a stopped worker");
            let saved = keep_graph.then(|| SavedFunction {
                decompiled: None,
                mappings: Vec::new(),
                semantics: Default::default(),
                ..function(pc)
            });
            Ok(Rendered {
                saved,
                worker_stopped: true,
            })
        };
        let attempted = |index: &mut ProjectIndex, count: usize| {
            index.append(
                &f.destination(),
                &outcomes(&owners[..count]),
                &evidence(&owners[..count]),
                &Default::default(),
                render,
            )
        };
        assert_eq!(attempted(&mut index, 3).unwrap(), Publication::Retry(2));
        assert_eq!(index.progress().committed, 0);
        assert_eq!(index.progress().references, 0);
        assert_eq!(fs::read_dir(index.directory()).unwrap().count(), 0);
        assert_eq!(attempted(&mut index, 2).unwrap(), Publication::Committed);
        drop(index);

        let mut resumed = f.open(1, true).unwrap();
        assert_eq!(resumed.progress().restored, 2);
        assert_eq!(resumed.progress().decompiled, 1);
        assert_eq!(resumed.progress().failed, usize::from(!keep_graph));
        assert_eq!(resumed.load(owners[1]).unwrap().is_some(), keep_graph);
        assert!(!resumed.contains(HIGH));
        assert!(
            resumed
                .references(Direction::Outgoing, HIGH, None)
                .unwrap()
                .rows
                .is_empty()
        );
        f.write(&mut resumed, &[HIGH]);
        let calls = resumed.references(Direction::Incoming, HIGH, None).unwrap();
        assert_eq!(calls.rows.len(), 9);
    }
}

#[test]
fn cancelled_page_leaves_a_reopenable_prefix_and_no_uncommitted_references() {
    let f = Fixture::new(&[LOW, HIGH]);
    let mut index = f.open(1, true).unwrap();
    f.write(&mut index, &[LOW]);
    let first = index.progress();
    let token = CancellationToken::default();
    let result = index.append(
        &f.destination(),
        &outcomes(&[HIGH]),
        &evidence(&[HIGH]),
        &token,
        |pc| {
            token.cancel();
            Ok(rendered(function(pc)))
        },
    );
    assert!(result.is_err());
    assert_eq!(index.progress(), first);
    assert!(
        index
            .references(Direction::Outgoing, HIGH, None)
            .unwrap()
            .rows
            .is_empty()
    );
    // A crash can leave an unpublished temporary or unrelated file behind.
    fs::write(index.directory().join(".partial-crashed"), b"incomplete").unwrap();
    drop(index);
    let mut resumed = f.open(1, true).unwrap();
    assert_eq!(resumed.progress().restored, 1);
    assert!(resumed.contains(LOW) && !resumed.contains(HIGH));
    f.write(&mut resumed, &[HIGH]);
    drop(resumed);
    let index = f.open(1, false).unwrap();
    assert_eq!(index.progress().restored, 2);
    assert!(index.load(HIGH).unwrap().unwrap().view.address == HIGH);
    assert!(index.load(HIGH + 1).unwrap().is_none());
    let refs = index.references(Direction::Incoming, HIGH, None).unwrap();
    assert_eq!(refs.rows.len(), 6);
    assert_eq!(refs.rows[0].owner, LOW);
    assert_eq!(refs.rows[3].owner, HIGH);
    assert_eq!(refs.rows[1].kind, ReferenceKind::Write);
    assert_eq!(refs.rows[1].width, 4);
    assert_eq!(refs.rows[1].provenance, DataProvenance::Propagated);
    assert_eq!(refs.rows[2].kind, ReferenceKind::Address);
    assert_eq!(f.open(2, false).unwrap().progress().committed, 0);
}

#[test]
fn corrupted_unrelated_function_is_lazy_but_never_skipped_on_resume() {
    let f = Fixture::new(&[LOW, HIGH]);
    let mut index = f.open(1, true).unwrap();
    f.write(&mut index, &[LOW, HIGH]);
    let path = fs::read_dir(index.directory())
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    drop(index);
    let mut bytes = fs::read(&path).unwrap();
    let len = bytes.len();
    let table_bytes = u32::from_le_bytes(bytes[len - 12..len - 8].try_into().unwrap());
    bytes[len - 44 - table_bytes as usize - 1] ^= 1;
    fs::write(&path, &bytes).unwrap();
    let lazy = f.open(1, false).unwrap();
    assert_eq!(lazy.load(LOW).unwrap().unwrap().view.address, LOW);
    assert!(lazy.load(HIGH).is_err());
    let query = Search {
        query: "label_1000".into(),
        ..Default::default()
    };
    let hits = lazy.search(&query, &Default::default(), |_| {}).unwrap();
    assert_eq!((hits.checked, hits.decoded, hits.hits.len()), (2, 1, 1));
    assert!(f.open(1, true).is_err());
    bytes.truncate(len - 20);
    fs::write(&path, &bytes).unwrap();
    assert!(lazy.load(LOW).is_err());
    assert!(f.open(1, false).is_err());
}

#[test]
fn a_recomputed_checksum_does_not_authorize_a_forged_inventory_or_length() {
    let f = Fixture::new(&[LOW, HIGH]);
    let mut index = f.open(1, true).unwrap();
    f.write(&mut index, &[LOW, HIGH]);
    let path = fs::read_dir(index.directory())
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let original = fs::read(&path).unwrap();
    let footer = original.len() - 44;
    let length =
        u32::from_le_bytes(original[footer + 32..footer + 36].try_into().unwrap()) as usize;
    let start = footer - length;
    let table: serde_json::Value = serde_json::from_slice(&original[start..footer]).unwrap();
    for (pointer, value) in [
        ("/start", 1),
        ("/key/0", 2),
        ("/rows/1/address", LOW),
        ("/rows/1/result/encoded", u64::from(u32::MAX)),
        ("/rows/0/result/raw", 0),
        ("/evidence/raw", u64::from(u32::MAX)),
    ] {
        let mut forged = table.clone();
        *forged.pointer_mut(pointer).unwrap() = value.into();
        let bytes = serde_json::to_vec(&forged).unwrap();
        let mut file = original[..start].to_vec();
        file.extend_from_slice(&bytes);
        file.extend_from_slice(&Sha256::digest(&bytes));
        file.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        file.extend_from_slice(&original[footer + 36..]);
        fs::write(&path, file).unwrap();
        assert!(f.open(1, false).is_err(), "trusted {pointer}");
        assert!(index.load(LOW).is_err(), "missed substitution {pointer}");
    }
}

#[test]
fn search_matches_complete_lines_with_only_exact_engine_pc_evidence() {
    let f = Fixture::new(&[LOW, HIGH]);
    let mut index = f.open(1, true).unwrap();
    f.write(&mut index, &[LOW, HIGH]);
    let query = |s: &str, source, case_sensitive| {
        index.search(
            &Search {
                query: s.into(),
                source,
                case_sensitive,
            },
            &Default::default(),
            |_| {},
        )
    };
    let asm = query("mov eax", Source::Both, false).unwrap();
    assert_eq!(asm.hits[1].pc, Some(HIGH));
    assert_eq!(asm.hits[0].source, Source::Disassembly);
    assert!(query("mov", Source::Both, true).unwrap().hits.is_empty());
    assert!(
        query("MOV", Source::Pseudocode, false)
            .unwrap()
            .hits
            .is_empty()
    );
    let mapped = query("aLpHA", Source::Pseudocode, false).unwrap();
    assert_eq!(mapped.hits.len(), 2);
    assert_eq!((mapped.hits[0].pc, mapped.hits[0].line), (Some(LOW), 2));
    let unicode = query("β", Source::Pseudocode, true).unwrap();
    assert_eq!(unicode.hits.len(), 2);
    assert_eq!(unicode.hits[0].pc, None);
    assert!(unicode.hits[0].snippet.contains("βeta"));
    assert_eq!(
        query("alpha + βeta", Source::Pseudocode, true)
            .unwrap()
            .hits[0]
            .pc,
        None
    );
    assert_eq!(query("return", Source::Both, false).unwrap().hits.len(), 4);
    assert!(query("\n", Source::Both, true).is_err());
    assert!(query(&"x".repeat(257), Source::Both, true).is_err());
    let token = CancellationToken::default();
    token.cancel();
    assert!(
        index
            .search(
                &Search {
                    query: "x".into(),
                    ..Default::default()
                },
                &token,
                |_| {}
            )
            .is_err()
    );
}

#[test]
fn maximum_utf8_query_crosses_a_chunk_boundary_but_never_a_line_break() {
    let f = Fixture::new(&[LOW]);
    let mut index = f.open(1, true).unwrap();
    let mut saved = function(LOW);
    let prefix = " ".repeat(crate::model::MAX_BYTE_READ - 1);
    let suffix = "q".repeat(crate::model::MAX_SEARCH_PATTERN_BYTES - "β".len());
    saved.decompiled = Some(format!("{prefix}β{suffix}\nβ\n{suffix}"));
    saved.mappings.clear();
    index
        .append(
            &f.destination(),
            &outcomes(&[LOW]),
            &evidence(&[LOW]),
            &Default::default(),
            |_| Ok(rendered(saved.clone())),
        )
        .unwrap();
    let result = index
        .search(
            &Search {
                query: format!("β{}", suffix.to_ascii_uppercase()),
                source: Source::Pseudocode,
                case_sensitive: false,
            },
            &Default::default(),
            |_| {},
        )
        .unwrap();
    assert_eq!(result.hits.len(), 1);
    assert_eq!(result.hits[0].line, 1);
    assert!(result.hits[0].snippet.contains('β'));
    assert_eq!(result.hits[0].pc, None);
}

#[test]
fn result_limit_reports_truncation_without_retaining_all_matches() {
    let f = Fixture::new(&[LOW]);
    let mut index = f.open(1, true).unwrap();
    let mut saved = function(LOW);
    saved.decompiled = Some("needle\n".repeat(MAX_SEARCH_RESULTS + 1));
    saved.mappings.clear();
    index
        .append(
            &f.destination(),
            &outcomes(&[LOW]),
            &evidence(&[LOW]),
            &Default::default(),
            |_| Ok(rendered(saved.clone())),
        )
        .unwrap();
    let result = index
        .search(
            &Search {
                query: "needle".into(),
                ..Default::default()
            },
            &Default::default(),
            |_| {},
        )
        .unwrap();
    assert!(result.truncated);
    assert_eq!(result.hits.len(), MAX_SEARCH_RESULTS);
}

#[test]
fn rejected_or_conflicting_page_does_not_advance_the_database_or_touch_inputs() {
    let f = Fixture::new(&[LOW, HIGH]);
    let mut index = f.open(1, true).unwrap();
    let append = |index: &mut ProjectIndex, saved: SavedFunction| {
        index.append(
            &f.destination(),
            &outcomes(&[LOW]),
            &evidence(&[LOW]),
            &Default::default(),
            |_| Ok(rendered(saved.clone())),
        )
    };
    let mut bad = function(LOW);
    bad.mappings[0].start = usize::MAX;
    assert!(append(&mut index, bad).is_err());
    assert!(append(&mut index, function(HIGH)).is_err());
    let limit = index.budget;
    index.budget = 128;
    assert!(append(&mut index, function(LOW)).is_err());
    index.budget = limit;
    let mut failed = outcomes(&[LOW]);
    failed[0].status = DiscoveryStatus::Failed;
    let mut report = evidence(&[LOW]);
    report.failed_functions = 1;
    assert!(
        index
            .append(
                &f.destination(),
                &failed,
                &report,
                &Default::default(),
                |_| unreachable!("failed discovery owners have no render")
            )
            .is_err()
    );
    assert_eq!(index.progress().committed, 0);
    let mut concurrent = f.open(1, true).unwrap();
    let error = index.append(
        &f.destination(),
        &outcomes(&[LOW]),
        &evidence(&[LOW]),
        &Default::default(),
        |pc| {
            f.write(&mut concurrent, &[LOW]);
            Ok(rendered(function(pc)))
        },
    );
    assert!(error.is_err());
    assert_eq!(index.progress().committed, 0);
    assert!(
        index
            .references(Direction::Incoming, HIGH, None)
            .unwrap()
            .rows
            .is_empty()
    );
    assert_eq!(f.open(1, true).unwrap().progress().committed, 1);
    f.protection.verify_current_snapshot().unwrap();
}

#[test]
fn two_way_pagination_preserves_unsigned_order_past_the_live_report_cap() {
    // Each owner fits one walk. Each page fits one worker reply, while the
    // two pages together would overflow a single live CallAnalysis.
    let owners: Vec<_> = [LOW, HIGH]
        .into_iter()
        .flat_map(|base| (0..6).map(move |i| base + i * 8192))
        .collect();
    let f = Fixture::new(&owners);
    let mut index = f.open(1, true).unwrap();
    let per_owner = MAX_CALL_REFERENCES / owners.len() + 1;
    assert!(per_owner <= crate::model::MAX_GRAPH_INSTRUCTIONS);
    for group in owners.chunks(6) {
        let report = CallAnalysis {
            functions_examined: group.len(),
            decode_attempts: group.len() * per_owner,
            references: group
                .iter()
                .flat_map(|&caller| {
                    (0..per_owner).map(move |offset| CallReference {
                        caller,
                        address: caller + 5 * offset as u64,
                        target: HIGH,
                    })
                })
                .collect(),
            ..Default::default()
        };
        index
            .append(
                &f.destination(),
                &outcomes(group),
                &report,
                &Default::default(),
                |pc| Ok(rendered(function(pc))),
            )
            .unwrap();
    }
    drop(index);
    let index = f.open(1, false).unwrap();
    assert_eq!(
        index.progress().references,
        (owners.len() * per_owner) as u64
    );
    for direction in [Direction::Outgoing, Direction::Incoming] {
        let mut seen = 0;
        let mut after = None;
        loop {
            let page = index.references(direction, HIGH, after).unwrap();
            assert!(page.rows.len() <= MAX_SEARCH_PAGE_RESULTS);
            for r in &page.rows {
                let owner = if direction == Direction::Outgoing {
                    HIGH
                } else {
                    owners[seen / per_owner]
                };
                assert_eq!(
                    (r.owner, r.site, r.target),
                    (owner, owner + 5 * (seen % per_owner) as u64, HIGH)
                );
                seen += 1;
            }
            if !page.more {
                break;
            }
            after = page.rows.last().copied();
        }
        assert_eq!(
            seen,
            if direction == Direction::Incoming {
                owners.len() * per_owner
            } else {
                per_owner
            }
        );
        assert!(index.references(direction, LOW, after).is_err());
    }
}
