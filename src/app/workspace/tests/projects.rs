//! Same trusted bytes, unrelated work. Each project has independent manual
//! data, an imported type, and a prototype referring to that local type ID.
use super::*;
use crate::{
    headless::{Analyzer, Command, Input, Options},
    listing_edits::{
        Change, Span,
        data::{ByteOrder, Format, Formatted},
    },
    session::BinaryProtection,
    signatures::{
        CallingConvention, FunctionSignature, SIGNATURE_FINGERPRINT, SignatureBase,
        SignatureParameter, SignatureType, current_abi,
    },
    type_library::{Header, parse_headers},
    type_store::{BuiltinId, CategoryId, Kind, Ty, TypeRecord},
};
use std::{
    fs,
    time::{Duration, Instant},
};

struct Choice {
    path: PathBuf,
    count: &'static str,
    address: u64,
    embedded: bool,
}

impl Choice {
    fn marker(&self) -> Formatted {
        Formatted {
            span: Span::new(self.address, 4).unwrap(),
            format: Format::Pointer {
                width: 4,
                order: ByteOrder::Little,
            },
        }
    }

    fn prepare(&self, seed: &Path, guard: &BinaryProtection) {
        self.prepare_records(seed, guard, ALL);
    }

    fn prepare_records(&self, seed: &Path, guard: &BinaryProtection, mask: u8) {
        let mut data = ProjectData::load(seed).unwrap().data;
        data.info.source_identity = Some(guard.file_identity());
        guard.verify_sha256(&data.info.sha256).unwrap();
        let guard = guard.clone().bind_snapshot(&data.info).unwrap();
        let root = CategoryId::ROOT;
        if mask & TYPE_SOURCES != 0 {
            let abi = crate::project::type_abi(&data.info).unwrap();
            let proposal = parse_headers(
                &[Header {
                    name: "count.h".into(),
                    text: format!("typedef unsigned int {};", self.count),
                }],
                abi,
                &data.types,
                root,
            )
            .unwrap();
            proposal
                .preview(&data.types, abi, &proposal.all(root))
                .unwrap()
                .apply(&mut data)
                .unwrap();
        }
        let entry = data.info.entry + 48;
        if mask & PROTOTYPES != 0 {
            let count = SignatureType {
                base: data
                    .types
                    .store()
                    .find(root, self.count)
                    .map_or(SignatureBase::U32, |t| SignatureBase::Project(t.id)),
                pointer_depth: 0,
            };
            let mut signature = FunctionSignature {
                function: entry,
                engine: SIGNATURE_FINGERPRINT.into(),
                abi: current_abi(&data.info).unwrap(),
                convention: CallingConvention::Aapcs64,
                arguments: Default::default(),
                type_context: String::new(),
                return_type: count,
                parameters: vec![SignatureParameter {
                    name: "limit".into(),
                    ty: count,
                }],
            };
            signature.bind_types(&data.types).unwrap();
            data.set_signature(entry, Some(signature)).unwrap();
        }
        if mask & LISTING != 0 {
            // The two unreachable padding words immediately before fixture_sum.
            let edit = data
                .definitions
                .prepare(
                    data.info.clone(),
                    data.types.clone(),
                    Change::Formatted(self.marker()),
                    &[],
                    data.view.iter(),
                    None,
                )
                .unwrap();
            data.definitions = edit.definitions;
            data.types = edit.types;
            data.info.functions = edit.functions;
        }
        data.selected_address = Some(entry);
        data.save(&self.path, &guard, self.embedded).unwrap();
    }

    fn check(&self, other: Option<&Self>) {
        let loaded = ProjectData::load(&self.path).unwrap();
        assert_eq!(loaded.binary.is_some(), self.embedded);
        let data = loaded.data;
        let entry = data.info.entry + 48;
        let root = CategoryId::ROOT;
        let ty = data.types.store().find(root, self.count).unwrap();
        if let Some(other) = other {
            assert!(data.types.store().find(root, other.count).is_none());
            assert!(data.types.store().memory_at(other.address).is_none());
        }
        let provenance = data.types.provenance(ty.id).unwrap();
        assert_eq!(provenance.sources.len(), 1);
        assert_eq!(provenance.sources[0].name, "count.h");
        let prototype = &data.session.signatures[0];
        assert_eq!(prototype.function, entry);
        assert_eq!(prototype.return_type.base, SignatureBase::Project(ty.id));
        assert_eq!(prototype.convention, CallingConvention::Aapcs64);
        prototype.check_types(&data.types).unwrap();
        assert_eq!(
            data.types.store().memory_at(self.address + 3).unwrap().0,
            self.address
        );
        assert_eq!(data.definitions.formats(), &[self.marker()]);
        assert_eq!(data.session.annotations[&entry].comment, self.count);
    }
}

// The Windows viewport opens this alongside two PE projects and a raw
// RV64 tab. Reuse the worker-seeded fixture and the same project checks.
#[cfg(windows)]
fn mixed_choice(root: &Path, base: u64) -> Choice {
    Choice {
        path: root.join("typed.grproj"),
        count: "TypedCount",
        address: base + 40,
        embedded: true,
    }
}

#[cfg(windows)]
impl DesktopApp {
    pub(in crate::app) fn prepare_native_mixed_project(root: &Path) {
        let binary = root.join("typed.elf");
        let seed = root.join("typed-seed.grproj");
        let (bytes, base) = crate::architecture::fixtures::elf(true);
        fs::write(&binary, bytes).unwrap();
        let guard = BinaryProtection::open(&binary).unwrap();
        prepare_seed(&binary, &seed);
        mixed_choice(root, base).prepare(&seed, &guard);
    }

    pub(in crate::app) fn check_native_mixed_project(root: &Path) {
        let (bytes, base) = crate::architecture::fixtures::elf(true);
        assert_eq!(fs::read(root.join("typed.elf")).unwrap(), bytes);
        mixed_choice(root, base).check(None);
    }
}

fn settle(app: &mut DesktopApp, ctx: &egui::Context) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        app.analyze_prompt = None;
        frame(app, ctx, vec![]);
        if app.program_switchable().is_ok()
            && app.pending.is_none()
            && app.queue.is_empty()
            && app.preparing_baseline.is_none()
            && !app.results.preparing()
            && !app.graph_preparation.awaits(|_| true)
            && !app.discovery_running
        {
            return;
        }
        assert!(Instant::now() < deadline, "{}", app.status);
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn undo_function_rename_survives_immediate_save_and_program_switch() {
    let dir = tempfile::tempdir().unwrap();
    let binary = dir.path().join("answer.elf");
    let project = dir.path().join("answer.grproj");
    let (bytes, entry) = crate::architecture::fixtures::linked_elf(
        &[0xb8, 42, 0, 0, 0, 0xc3],
        object::elf::EM_X86_64,
        0,
        &[("answer", 0)],
        true,
    );
    fs::write(&binary, &bytes).unwrap();
    Analyzer::open(
        Input::Binary(binary.clone()),
        &test_worker().unwrap(),
        Options {
            output_project: Some(project.clone()),
            ..Default::default()
        },
    )
    .unwrap()
    .execute(Command::SaveProject { embed_binary: true })
    .unwrap();
    let ctx = egui::Context::default();
    theme::install(&ctx);
    let mut app = DesktopApp::empty(None);
    app.open_program(binary.clone(), false, &ctx);
    settle(&mut app, &ctx);
    app.open_program(project.clone(), true, &ctx);
    settle(&mut app, &ctx);
    assert_eq!(app.project_path.as_ref(), Some(&project));
    app.rename_at(entry, "renamed_temporarily", &ctx).unwrap();
    settle(&mut app, &ctx);
    for switch in [false, true] {
        assert!(app.decompiled().contains("renamed_temporarily"));
        // A skipped save after Undo must not pass by reading the initial file.
        app.save_project(false, &ctx);
        settle(&mut app, &ctx);
        let previous = ProjectData::load(&project).unwrap().data;
        assert_eq!(
            function_at(&previous.info.functions, entry).unwrap().name,
            "renamed_temporarily"
        );
        frame(&mut app, &ctx, key(Key::Z));
        // Do not poll between Undo and saving or retiring the worker.
        if switch {
            app.cycle_program(false, &ctx);
            assert!(app.project_path.is_none());
            app.cycle_program(true, &ctx);
            settle(&mut app, &ctx);
            assert_eq!(app.project_path.as_ref(), Some(&project));
        }
        app.save_project(false, &ctx);
        settle(&mut app, &ctx);
        assert_eq!(app.saved_revision, app.revision);
        let saved = ProjectData::load(&project).unwrap().data;
        assert!(!saved.session.annotations.contains_key(&entry));
        assert_eq!(
            function_at(&saved.info.functions, entry).unwrap().name,
            "answer"
        );
        assert!(
            !saved
                .decompiled
                .as_deref()
                .unwrap_or_default()
                .contains("renamed_temporarily")
        );
        assert_eq!(app.function_names(entry).unwrap().0, "answer");
        assert!(app.decompiled().contains("answer"), "{}", app.status);
        frame(&mut app, &ctx, key(Key::Y));
        settle(&mut app, &ctx);
    }
    assert!(app.decompiled().contains("renamed_temporarily"));
    // Undo and Redo before another poll leave the final input digest
    // unchanged. Returning to this tab still needs the interrupted view.
    app.undo(&ctx);
    app.redo(&ctx);
    app.cycle_program(false, &ctx);
    app.cycle_program(true, &ctx);
    settle(&mut app, &ctx);
    assert!(
        app.decompiled().contains("renamed_temporarily"),
        "{}",
        app.status
    );
    assert_eq!(fs::read(binary).unwrap(), bytes);
    app.finish_program_workers();
}

#[test]
fn idle_frame_publishes_a_real_reply_and_continues_a_single_discovery() {
    use crate::app::discovery_frame::Pass;
    use crate::model::DiscoveryCursor;

    let dir = tempfile::tempdir().unwrap();
    // A linked x64 ELF has a metadata batch before the walk. The caller
    // and its constant-returning callee are both in the initial inventory.
    let (bytes, entry) = crate::architecture::fixtures::linked_elf(
        &[0xe8, 1, 0, 0, 0, 0xc3, 0xb8, 42, 0, 0, 0, 0xc3],
        object::elf::EM_X86_64,
        0,
        &[("caller", 0), ("answer", 6)],
        true,
    );
    let path = dir.path().join("two-functions.elf");
    fs::write(&path, &bytes).unwrap();
    let ctx = egui::Context::default();
    theme::install(&ctx);
    let mut app = DesktopApp::empty(None);
    app.auto_decompile = false;
    app.open_program(path.clone(), false, &ctx);
    settle(&mut app, &ctx);
    assert_eq!(app.view().unwrap().address, entry);
    assert_eq!(app.info.as_ref().unwrap().functions.len(), 2);

    let deadline = Instant::now() + Duration::from_secs(30);
    app.start_discovery(&ctx);
    let next = |app: &mut DesktopApp| loop {
        frame(app, &ctx, vec![]);
        if let Some(Request::DiscoverBatch {
            binding,
            patterns,
            seeds,
            ..
        }) = app.pending.as_ref().map(|p| &p.request)
        {
            break (*binding, *patterns, seeds.len());
        }
        assert!(Instant::now() < deadline, "{}", app.status);
        std::thread::sleep(Duration::from_millis(2));
    };
    let publish = |app: &mut DesktopApp| {
        let mut begin = None;
        crate::app::tests::test_ui(&ctx, Default::default(), |ui| {
            if begin.is_none() {
                begin = Pass::begin(app, ui.ctx());
            }
        });
        let pass = begin.expect("a pending ordinary batch");
        while app.discovery_job.is_none() {
            app.poll_worker(&ctx);
            assert!(Instant::now() < deadline, "{}", app.status);
            std::thread::sleep(Duration::from_millis(2));
        }
        // Keep the genuine worker reply and adoption, but arrange for the
        // receive to be ready. Exercise scheduling independently of wall-clock timing.
        let job = app.discovery_job.take().unwrap();
        let update = job.recv_timeout(Duration::from_secs(10)).unwrap();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        tx.send(update).unwrap();
        app.discovery_job = Some(rx);
        let before = app.result_revision;
        pass.finish_with_budget(app, &ctx, Duration::MAX);
        assert!(app.result_revision != before && app.call_index.is_some());
    };

    // The first complete inventory changes the result context. Its listing
    // must get current rows before another batch can take the worker.
    let (metadata, cursor, count) = next(&mut app);
    assert!(matches!(cursor, Some(DiscoveryCursor::Pointers(_))));
    assert_eq!(count, 0);
    publish(&mut app);
    assert!(app.pending.is_none() && app.results.preparing());
    assert!(app.listing_turn_outstanding());

    // Walking our known seeds preserves the inventory. A ready publication
    // may now hand the idle worker to the next scan in this same pass.
    let (walk, cursor, count) = next(&mut app);
    assert_eq!(walk.batch, metadata.batch + 1);
    assert!(cursor.is_none());
    assert_eq!(count, 2);
    publish(&mut app);
    let Some(Request::DiscoverBatch {
        binding,
        patterns,
        seeds,
        ..
    }) = app.pending.as_ref().map(|p| &p.request)
    else {
        panic!(
            "Expected a bounded batch after a ready reply. {} (listing turn {}, idle {}, preparing {})",
            app.status,
            app.listing_turn_outstanding(),
            app.worker_idle(),
            app.results.preparing()
        );
    };
    assert_eq!(binding.batch, walk.batch + 1);
    assert_eq!(binding.epoch, metadata.epoch);
    assert_eq!(binding.generation, metadata.generation);
    assert_eq!(binding.revision, metadata.revision);
    assert!(seeds.is_empty() && patterns.is_some());
    settle(&mut app, &ctx);
    let discovery = app.discovery.as_ref().unwrap();
    assert_eq!(discovery.remaining(), 0);
    assert_eq!(discovery.report.functions_examined, 2);
    assert_eq!(app.view().unwrap().address, entry);
    assert_eq!(fs::read(&path).unwrap(), bytes);
    app.finish_program_workers();
}

#[test]
fn discovery_survives_worker_replacement_only_for_the_same_live_input() {
    #[derive(Debug, Clone, Copy)]
    enum Restart {
        Navigation,
        Recover,
        Cancel,
        ReplacedFile,
    }
    use Restart::*;

    let dir = tempfile::tempdir().unwrap();
    let (bytes, entry) = crate::architecture::fixtures::elf(true);
    for restart in [Navigation, Recover, Cancel, ReplacedFile] {
        let path = dir.path().join(format!("{restart:?}.elf"));
        fs::write(&path, &bytes).unwrap();
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let mut app = DesktopApp::empty(None);
        app.auto_decompile = false;
        app.open_program(path.clone(), false, &ctx);
        settle(&mut app, &ctx);
        assert_eq!(app.view().unwrap().address, entry);
        app.edit_annotation(
            entry,
            Annotation {
                comment: "keep".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let epoch = app.worker_epoch;
        app.start_discovery(&ctx);
        // Adopt the initial seed list without dispatching its first batch.
        let deadline = Instant::now() + Duration::from_secs(10);
        while app.discovery_job.is_some() {
            app.poll_discovery(&ctx);
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(app.discovery_running && app.discovery.as_ref().unwrap().remaining() > 0);
        if matches!(restart, Navigation) {
            // Navigation supersedes a foreground scan before its reply is polled.
            app.request(app.string_request(), &ctx);
            assert!(matches!(
                app.pending.as_ref().map(|p| &p.request),
                Some(Request::StringsWithOptions { .. })
            ));
            app.navigate(entry + 48, true, &ctx);
        } else {
            if matches!(restart, ReplacedFile) {
                fs::rename(&path, dir.path().join("original.elf")).unwrap();
                fs::write(&path, &bytes).unwrap(); // same hash, different file identity
            }
            app.stop_after_failure(true, &ctx);
            assert_eq!(app.discovery_resumes, 1);
        }
        assert_ne!(app.worker_epoch, epoch, "{restart:?}: {}", app.status);
        assert!(app.opening.is_some() && app.client.is_none());
        app.pump_discovery(&ctx);
        assert!(app.pending.is_none(), "no dispatch before Open");
        if matches!(restart, Cancel) {
            app.cancel_analysis();
        }
        settle(&mut app, &ctx);
        let discovery = app.discovery.as_ref().unwrap();
        if matches!(restart, Cancel | ReplacedFile) {
            assert!(app.client.is_none() && discovery.remaining() > 0);
            assert_eq!(discovery.report.functions_examined, 0);
            assert!(app.call_index.is_none());
            if matches!(restart, ReplacedFile) {
                assert!(app.status.contains("identity changed"), "{}", app.status);
            }
        } else {
            assert_eq!(discovery.remaining(), 0, "{restart:?}: {}", app.status);
            assert!(discovery.report.functions_examined > 0 && app.call_index.is_some());
            assert_eq!(app.discovery_resumes, u8::from(matches!(restart, Recover)));
            if matches!(restart, Navigation) {
                assert_eq!(app.view().unwrap().address, entry + 48);
            }
        }
        assert_eq!(
            app.session.as_ref().unwrap().annotations[&entry].comment,
            "keep"
        );
        assert_eq!(fs::read(path).unwrap(), bytes);
        app.finish_program_workers();
    }
}

#[test]
fn riscv_tabs_with_the_same_call_address_restore_their_own_instruction_starts() {
    use crate::architecture::{RV32, RV64, fixtures};
    let dir = tempfile::tempdir().unwrap();
    let ctx = egui::Context::default();
    theme::install(&ctx);
    let mut app = DesktopApp::empty(None);
    let (left, base) = fixtures::rv32_elf(true);
    let (right, other) = fixtures::rv64_elf(true);
    assert_eq!(base, other);
    let images = [(RV32, left, base + 8), (RV64, right, base + 10)];
    for (name, bytes, return_site) in &images {
        let path = dir.path().join(format!("{name}.elf"));
        fs::write(&path, bytes).unwrap();
        app.open_program(path, false, &ctx);
        settle(&mut app, &ctx);
        assert_eq!(app.view().unwrap().address, base, "{}", app.status);
        app.select_instruction(*return_site);
        assert_eq!(app.selected, Some(*return_site));
        app.edit_annotation(
            base + 6,
            Annotation {
                comment: name.to_string(),
                ..Default::default()
            },
        )
        .unwrap();
    }
    for (name, bytes, return_site) in images {
        frame(&mut app, &ctx, key(Key::PageDown));
        settle(&mut app, &ctx);
        assert_eq!(app.info.as_ref().unwrap().architecture, name);
        assert_eq!(app.selected, Some(return_site));
        assert!(app.listing().contains(return_site));
        assert_eq!(app.listing().contains(base + 8), name == RV32);
        let call = app
            .view()
            .unwrap()
            .blocks
            .iter()
            .flat_map(|b| &b.instructions)
            .find(|i| i.address == base + 6)
            .unwrap();
        assert_eq!(
            call.bytes,
            bytes[0x106..0x100 + (return_site - base) as usize]
        );
        assert_eq!(
            app.session.as_ref().unwrap().annotations[&(base + 6)].comment,
            name
        );
        assert_eq!(fs::read(app.binary_path.as_ref().unwrap()).unwrap(), bytes);
        assert!(app.workspace.parked[0].program.client.is_none());
    }
    app.finish_program_workers();
}

fn prepare_seed(binary: &Path, seed: &Path) {
    Analyzer::open(
        Input::Binary(binary.to_owned()),
        &test_worker().unwrap(),
        Options {
            output_project: Some(seed.to_owned()),
            ..Default::default()
        },
    )
    .unwrap()
    .execute(Command::SaveProject {
        embed_binary: false,
    })
    .unwrap();
}

const LISTING: u8 = 1;
const PROTOTYPES: u8 = 2;
const TYPE_SOURCES: u8 = 4;
const ALL: u8 = LISTING | PROTOTYPES | TYPE_SOURCES;

fn check_record_set(path: &Path, mask: u8) {
    let db = rusqlite::Connection::open(path).unwrap();
    assert_eq!(project_version(&db), 9);
    for (key, bit) in [
        ("listing", LISTING),
        ("prototypes", PROTOTYPES),
        ("type_sources", TYPE_SOURCES),
    ] {
        let count: i64 = db
            .query_row(
                "SELECT count(*) FROM project_data WHERE key=?1",
                [key],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            count,
            i64::from(mask & bit != 0),
            "{} {key}",
            path.display()
        );
    }
}

#[test]
fn each_v9_subset_survives_worker_replay_keyboard_edits_close_and_reopen_in_both_modes() {
    let dir = tempfile::tempdir().unwrap();
    let binary = dir.path().join("source.elf");
    let seed = dir.path().join("seed.grproj");
    let (bytes, base) = crate::architecture::fixtures::elf(true);
    fs::write(&binary, &bytes).unwrap();
    let guard = BinaryProtection::open(&binary).unwrap();
    prepare_seed(&binary, &seed);
    let ctx = egui::Context::default();
    theme::install(&ctx);
    // Use the same desktop across all 28 opens. Closing the final program
    // must retire every record and every undo entry before the next open.
    let mut app = DesktopApp::empty(None);
    app.auto_decompile = false;
    let entry = base + 48;
    for mask in 1..=ALL {
        for embedded in [false, true] {
            let choice = Choice {
                path: dir.path().join(format!("subset-{mask}-{embedded}.grproj")),
                count: "Count",
                address: base + 40,
                embedded,
            };
            choice.prepare_records(&seed, &guard, mask);
            check_record_set(&choice.path, mask);
            for (previous, note) in [(None, "first"), (Some("first"), "second")] {
                app.open_program(choice.path.clone(), true, &ctx);
                if !embedded {
                    app.file_dialogs
                        .select_project_binary_for_test(binary.clone());
                }
                settle(&mut app, &ctx);
                assert_eq!(
                    app.project_path.as_ref(),
                    Some(&choice.path),
                    "{}",
                    app.status
                );
                assert_eq!(app.project_binary.is_some(), embedded);
                assert!(!app.can_undo_edit());
                let session = app.session.as_ref().unwrap();
                assert_eq!(
                    session.annotations.get(&entry).map(|a| a.comment.as_str()),
                    previous
                );
                let id = app
                    .types
                    .store()
                    .find(CategoryId::ROOT, choice.count)
                    .map(|t| t.id);
                assert_eq!(id.is_some(), mask & TYPE_SOURCES != 0);
                if let Some(id) = id {
                    assert_eq!(app.types.provenance(id).unwrap().sources[0].name, "count.h");
                }
                assert_eq!(
                    session.signatures.len(),
                    usize::from(mask & PROTOTYPES != 0)
                );
                if let Some(signature) = session.signatures.first() {
                    assert_eq!(signature.function, entry);
                    assert_eq!(signature.convention, CallingConvention::Aapcs64);
                    assert_eq!(
                        signature.return_type.base,
                        id.map_or(SignatureBase::U32, SignatureBase::Project)
                    );
                    signature.check_types(&app.types).unwrap();
                }
                assert_eq!(
                    app.types.store().memory_at(choice.address).is_some(),
                    mask & LISTING != 0
                );
                if mask & LISTING != 0 {
                    assert_eq!(app.definitions.formats(), &[choice.marker()]);
                } else {
                    assert!(app.definitions.formats().is_empty());
                }
                app.edit_annotation(
                    entry,
                    Annotation {
                        comment: note.into(),
                        ..Default::default()
                    },
                )
                .unwrap();
                frame(&mut app, &ctx, key(Key::Z));
                assert_eq!(
                    app.session
                        .as_ref()
                        .unwrap()
                        .annotations
                        .get(&entry)
                        .map(|a| a.comment.as_str()),
                    previous
                );
                frame(&mut app, &ctx, key(Key::Y));
                frame(&mut app, &ctx, key(Key::S));
                settle(&mut app, &ctx);
                assert!(
                    !app.dirty(),
                    "mask {mask}, embedded {embedded}: {}",
                    app.status
                );
                check_record_set(&choice.path, mask);
                let saved = ProjectData::load(&choice.path).unwrap();
                assert_eq!(saved.binary.is_some(), embedded);
                assert_eq!(saved.data.session.annotations[&entry].comment, note);
                frame(&mut app, &ctx, key(Key::W));
                assert!(app.info.is_none(), "{}", app.status);
            }
        }
    }
    app.finish_program_workers();
    assert_eq!(fs::read(&binary).unwrap(), bytes);
}

#[test]
fn embedded_and_external_v9_tabs_keep_their_own_types_prototypes_listing_and_history() {
    let dir = tempfile::tempdir().unwrap();
    let binary = dir.path().join("shared.elf");
    let seed = dir.path().join("seed.grproj");
    let (bytes, base) = crate::architecture::fixtures::elf(true);
    fs::write(&binary, &bytes).unwrap();
    let guard = BinaryProtection::open(&binary).unwrap();
    prepare_seed(&binary, &seed);
    let left = Choice {
        path: dir.path().join("left.grproj"),
        count: "LeftCount",
        address: base + 40,
        embedded: true,
    };
    let right = Choice {
        path: dir.path().join("right.grproj"),
        count: "RightCount",
        address: base + 44,
        embedded: false,
    };
    let ctx = egui::Context::default();
    theme::install(&ctx);
    let mut app = DesktopApp::empty(None);
    let mut previous_id = None;
    for choice in [&left, &right] {
        choice.prepare(&seed, &guard);
        app.open_program(choice.path.clone(), true, &ctx);
        if !choice.embedded {
            app.file_dialogs
                .select_project_binary_for_test(binary.clone());
        }
        settle(&mut app, &ctx);
        assert_eq!(
            app.project_path.as_ref(),
            Some(&choice.path),
            "{}",
            app.status
        );
        assert_eq!(app.embed_binary, choice.embedded);
        assert_eq!(
            app.types.store().memory_at(choice.address + 1).unwrap().0,
            choice.address
        );
        let id = app
            .types
            .store()
            .find(CategoryId::ROOT, choice.count)
            .unwrap()
            .id;
        if let Some(previous) = previous_id.replace(id) {
            assert_eq!(
                id, previous,
                "Both tabs deliberately reuse one local type ID"
            );
        }
        assert!(!app.can_undo_edit());
        app.edit_annotation(
            base + 48,
            Annotation {
                comment: choice.count.into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(app.dirty());
    }
    let original_right = fs::read(&right.path).unwrap();
    frame(&mut app, &ctx, key(Key::PageUp));
    assert_eq!(app.project_path.as_ref(), Some(&left.path));
    frame(&mut app, &ctx, key(Key::Z));
    assert!(app.session.as_ref().unwrap().annotations.is_empty());
    frame(&mut app, &ctx, key(Key::Y));
    frame(&mut app, &ctx, key(Key::S));
    settle(&mut app, &ctx);
    assert!(!app.dirty(), "{}", app.status);
    left.check(Some(&right));
    assert_eq!(fs::read(&right.path).unwrap(), original_right);

    let saved_left = fs::read(&left.path).unwrap();
    frame(&mut app, &ctx, key(Key::PageDown));
    assert_eq!(app.project_path.as_ref(), Some(&right.path));
    assert!(app.dirty() && app.can_undo_edit() && !app.can_redo_edit());
    frame(&mut app, &ctx, key(Key::S));
    settle(&mut app, &ctx);
    assert!(!app.dirty(), "{}", app.status);
    right.check(Some(&left));
    assert_eq!(fs::read(&left.path).unwrap(), saved_left);
    app.check_comparison_shutdown(&ctx);
    assert_eq!(fs::read(&binary).unwrap(), bytes);
}

// Version 8 allows assignments in ordinary data. Defining a typed word
// inside executable padding requires a version 9 listing record instead.
fn legacy_word(info: &BinaryInfo) -> u64 {
    let section = info.sections.iter().find(|s| s.name == ".rdata").unwrap();
    let address = section
        .address
        .checked_add(section.file_size)
        .unwrap()
        .checked_sub(4)
        .unwrap();
    assert!(!section.executable && section.backs(address, 4));
    address
}

// Produce cache-free legacy inputs from a real worker snapshot using only
// fields and record names supported by each version. These are generated
// fixtures, not a collection of project files obtained from older releases.
fn legacy_fixture(
    seed: &Path,
    path: &Path,
    guard: &BinaryProtection,
    version: i64,
    embedded: bool,
) {
    let mut data = ProjectData::load(seed).unwrap().data;
    data.info.source_identity = Some(guard.file_identity());
    guard.verify_sha256(&data.info.sha256).unwrap();
    let guard = guard.clone().bind_snapshot(&data.info).unwrap();
    let address = legacy_word(&data.info);
    data.session.version = 1;
    data.session.annotations.insert(
        data.info.entry,
        Annotation {
            comment: format!("From v{version}"),
            ..Default::default()
        },
    );
    if version >= 7 {
        data.edit_types(|edit| {
            let id = edit.insert(TypeRecord::new(
                "OldCount",
                Kind::typedef(Ty::builtin(BuiltinId::UInt32)),
            ))?;
            if version == 8 {
                edit.set_memory_type(address, Some(Ty::user(id)))?;
            }
            Ok(())
        })
        .unwrap();
    }
    data.save(path, &guard, embedded).unwrap();
    let db = rusqlite::Connection::open(path).unwrap();
    if version < 6 {
        db.pragma_update(None, "user_version", version).unwrap();
        if version < 5 {
            db.execute("DELETE FROM project_data WHERE key='functions'", [])
                .unwrap();
        }
        if version == 1 {
            db.execute("DELETE FROM project_data WHERE key='discovery'", [])
                .unwrap();
        }
        for key in ["body", "annotations"] {
            let bytes: Vec<u8> = db
                .query_row(
                    "SELECT value FROM project_data WHERE key=?1",
                    [key],
                    |row| row.get(0),
                )
                .unwrap();
            let mut document: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let fields = document.as_object_mut().unwrap();
            if key == "body" {
                for name in [
                    "debug_source",
                    "debug_state",
                    "use_debug_info",
                    "debug_skip",
                ] {
                    fields.remove(name);
                }
                if version < 4 {
                    fields.remove("signature_fingerprint");
                    fields.remove("signature_context");
                }
                if version < 3 {
                    fields.remove("semantics");
                }
            } else {
                if version < 4 {
                    fields.remove("signatures");
                }
                if version < 3 {
                    fields.remove("local_renames");
                }
            }
            db.execute(
                "UPDATE project_data SET value=?1 WHERE key=?2",
                rusqlite::params![serde_json::to_vec(&document).unwrap(), key],
            )
            .unwrap();
        }
    }
    assert_eq!(project_version(&db), version);
}

fn project_version(db: &rusqlite::Connection) -> i64 {
    db.pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap()
}

#[test]
fn legacy_desktop_checkpoints_keep_notes_types_and_storage_mode_after_a_keyboard_save() {
    let dir = tempfile::tempdir().unwrap();
    let binary = dir.path().join("legacy.exe");
    let seed = dir.path().join("seed.grproj");
    let (bytes, base) = crate::architecture::fixtures::pe();
    fs::write(&binary, &bytes).unwrap();
    let guard = BinaryProtection::open(&binary).unwrap();
    prepare_seed(&binary, &seed);
    for version in 1..=8 {
        for embedded in [false, true] {
            let path = dir.path().join(format!("v{version}-{embedded}.grproj"));
            legacy_fixture(&seed, &path, &guard, version, embedded);
            let ctx = egui::Context::default();
            theme::install(&ctx);
            let mut app = DesktopApp::empty(None);
            app.auto_decompile = false;
            app.open_program(path.clone(), true, &ctx);
            if !embedded {
                app.file_dialogs
                    .select_project_binary_for_test(binary.clone());
            }
            settle(&mut app, &ctx);
            assert_eq!(
                app.project_path.as_ref(),
                Some(&path),
                "v{version} embedded={embedded} {}",
                app.status
            );
            assert_eq!(
                app.session.as_ref().unwrap().annotations[&base].comment,
                format!("From v{version}")
            );
            app.edit_annotation(
                base + 48,
                Annotation {
                    comment: "After migration".into(),
                    ..Default::default()
                },
            )
            .unwrap();
            frame(&mut app, &ctx, key(Key::S));
            settle(&mut app, &ctx);
            assert!(
                !app.dirty(),
                "v{version} embedded={embedded} {}",
                app.status
            );
            let saved = ProjectData::load(&path).unwrap();
            assert_eq!(saved.binary.is_some(), embedded);
            assert_eq!(
                saved.data.session.annotations[&base].comment,
                format!("From v{version}")
            );
            assert_eq!(
                saved.data.session.annotations[&(base + 48)].comment,
                "After migration"
            );
            let store = saved.data.types.store();
            assert_eq!(
                store.find(CategoryId::ROOT, "OldCount").is_some(),
                version >= 7
            );
            let word = legacy_word(&saved.data.info);
            if version == 8 {
                let (start, ty, len) = store.memory_at(word + 3).unwrap();
                assert_eq!((start, len), (word, 4));
                assert_eq!(
                    ty,
                    &Ty::user(store.find(CategoryId::ROOT, "OldCount").unwrap().id)
                );
            } else {
                assert!(store.memory_at(word).is_none());
            }
            assert_eq!(
                project_version(&rusqlite::Connection::open(&path).unwrap()),
                version.max(6)
            );
            assert_eq!(fs::read(&binary).unwrap(), bytes);
        }
    }
}
