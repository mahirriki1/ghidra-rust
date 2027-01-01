//! Exercises the production worker. Fixtures are generated here, never run.
#![cfg(any(windows, target_os = "linux"))]

#[path = "support/index_image.rs"]
mod image;
#[cfg(windows)]
#[path = "support/index_memory.rs"]
mod memory;

use ghidra_rust::headless::{Analyzer, CancellationToken, Command, Input, Options, Output};
use ghidra_rust::project::ProjectData;
use ghidra_rust::project::index::{Direction, Mode, ProjectIndex, ReferenceKind, Search, Source};
use image::{ENTRY, STRIDE};
use std::path::{Path, PathBuf};

fn worker() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_ghidra-rust"))
}

fn options() -> Options {
    Options {
        use_debug_info: Some(false),
        ..Default::default()
    }
}

fn open(image: &Path, project: &Path) -> Analyzer {
    Analyzer::open(
        Input::Binary(image.into()),
        worker(),
        Options {
            output_project: Some(project.into()),
            ..options()
        },
    )
    .unwrap()
}

fn save(analyzer: &mut Analyzer, embed_binary: bool) {
    analyzer
        .execute(Command::SaveProject { embed_binary })
        .unwrap();
}

fn reopen(project: &Path, external_binary: Option<PathBuf>) -> Analyzer {
    Analyzer::open(
        Input::Project {
            path: project.into(),
            external_binary,
        },
        worker(),
        options(),
    )
    .unwrap()
}

fn incoming_calls(index: &ProjectIndex) -> usize {
    let mut incoming = 0;
    let mut after = None;
    loop {
        let page = index.references(Direction::Incoming, ENTRY, after).unwrap();
        incoming += page
            .rows
            .iter()
            .filter(|r| r.kind == ReferenceKind::Call)
            .count();
        if !page.more {
            break;
        }
        after = page.rows.last().copied();
    }
    incoming
}

fn verify(index: &ProjectIndex, count: usize, mode: Mode) {
    let status = index.progress();
    assert_eq!(
        (status.total, status.committed, status.graphs),
        (count, count, count),
        "{status:?}"
    );
    assert_eq!(
        status.decompiled,
        if mode == Mode::Listing { 0 } else { count }
    );
    let last = ENTRY + STRIDE * (count - 1) as u64;
    let record = index.load(last).unwrap().expect("last result on disk");
    assert_eq!(record.view.address, last);
    assert_eq!(record.decompiled.is_some(), mode == Mode::ListingAndCode);
    assert!(index.load(last + 1).unwrap().is_none());
    let references = index.references(Direction::Outgoing, last, None).unwrap();
    assert!(
        references
            .rows
            .iter()
            .any(|r| r.target == ENTRY && r.site == last + 9 && r.kind == ReferenceKind::Call)
    );
    assert_eq!(incoming_calls(index), count - 1);
    let results = index
        .search(
            &Search {
                query: "call".into(),
                source: Source::Disassembly,
                case_sensitive: false,
            },
            &Default::default(),
            |_| {},
        )
        .unwrap();
    assert_eq!(results.hits.len(), count - 1);
    assert_eq!(results.hits.last().unwrap().pc, Some(last + 9));
    let code = index
        .search(
            &Search {
                query: "return".into(),
                source: Source::Pseudocode,
                case_sensitive: true,
            },
            &Default::default(),
            |_| {},
        )
        .unwrap();
    assert_eq!(!code.hits.is_empty(), mode == Mode::ListingAndCode);
}

#[test]
fn constrained_image_admission_precedes_worker_start_and_accepts_the_boundary() {
    // Budgets intentionally resolve once per process. Use a child test so no
    // other test sees a changed environment or races a process-wide mutation.
    if std::env::var_os("GHIDRA_RUST_INDEX_LIMIT_TEST").is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "constrained_image_admission_precedes_worker_start_and_accepts_the_boundary",
                "--test-threads=1",
            ])
            .env("GHIDRA_RUST_INDEX_LIMIT_TEST", "1")
            .env("GHIDRA_RUST_IMAGE_MIB", "1")
            .env("GHIDRA_RUST_RESULTS_MIB", "8")
            .env("GHIDRA_RUST_INDEX_MIB", "16")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let oversized = dir.path().join("too-large.exe");
    let binary = dir.path().join("boundary.exe");
    let project = dir.path().join("small.grproj");
    image::write(&oversized, 2, 3);
    let missing = dir.path().join("not-a-worker.exe");
    let error = Analyzer::open(Input::Binary(oversized), &missing, options())
        .err()
        .expect("oversized input should fail");
    assert!(error.to_string().contains("1 MiB image budget"), "{error}");
    image::write(&binary, 1, 3);
    let mut session = open(&binary, &project);
    save(&mut session, true);
    drop(session);
    let mode = Mode::ListingAndCode;
    let index = Analyzer::index_project(&project, None, worker(), options(), mode, |_| {}).unwrap();
    verify(&index, 3, mode);

    // A separate mode shares the directory budget, including unrelated
    // content. A full directory must not evict pages or unlink unknown data.
    let other = index.directory().join("unrelated");
    let remaining = 16 * 1024 * 1024 - index.progress().bytes;
    std::fs::File::create_new(&other)
        .unwrap()
        .set_len(remaining)
        .unwrap();
    let listing =
        || Analyzer::index_project(&project, None, worker(), options(), Mode::Listing, |_| {});
    let error = listing()
        .err()
        .expect("an exact directory ceiling must stop publication");
    assert!(error.contains("index is full"), "{error}");
    assert_eq!(other.metadata().unwrap().len(), remaining);
    let restored = reopen(&project, None)
        .read_index(&project, mode, |_| {})
        .unwrap();
    verify(&restored, 3, mode);
    std::fs::remove_file(other).unwrap();
    verify(&listing().unwrap(), 3, Mode::Listing);
    verify(&index, 3, mode);
}

#[test]
fn saved_index_reopens_the_selected_firmware_map_and_keeps_other_maps_separate() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("flash.bin");
    let project = dir.path().join("flash.grproj");
    // Two different functions at the same virtual address in different maps.
    let bytes = [0x8d, 0x47, 7, 0xc3, 0x8d, 0x47, 9, 0xc3];
    std::fs::write(&image, bytes).unwrap();
    for (offset, restored) in [(0, 0), (4, 0), (0, 1)] {
        let loader = ghidra_rust::loader::Loader::raw(
            "x86-64",
            "0x1000",
            &format!("code rom {offset} 0x1000 4"),
        )
        .unwrap();
        let mut session = Analyzer::open(
            Input::Binary(image.clone()),
            worker(),
            Options {
                loader,
                output_project: Some(project.clone()),
                ..options()
            },
        )
        .unwrap();
        save(&mut session, true);
        drop(session);
        let index =
            Analyzer::index_project(&project, None, worker(), options(), Mode::Listing, |_| {})
                .unwrap();
        assert_eq!(index.progress().restored, restored);
        let saved = index.load(0x1000).unwrap().unwrap();
        assert_eq!(
            saved.view.blocks[0].instructions[0].bytes,
            bytes[offset..offset + 3]
        );
    }
}

#[test]
fn saved_index_follows_the_replayed_context_across_renames_and_comment_only_saves() {
    use ghidra_rust::model::FileIdentity;
    use ghidra_rust::semantic::{LOCAL_FINGERPRINT, LocalIdentity, LocalRename, LocalStorage};
    use ghidra_rust::session::BinaryProtection;

    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("renames.exe");
    let path = dir.path().join("renames.grproj");
    image::write(&image, 1, 3);
    let mut original = open(&image, &path);
    save(&mut original, false);
    drop(original);
    let mode = Mode::ListingAndCode;
    let build = || {
        Analyzer::index_project(
            &path,
            Some(image.clone()),
            worker(),
            options(),
            mode,
            |_| {},
        )
        .unwrap()
    };
    // The streaming index skips interactive presentation preparation. The
    // saved text, exact engine PCs, semantic identities and live graph of
    // this fully mapped leaf still match a fresh interactive render.
    let compare_leaf = |index: &ProjectIndex| {
        let mut live = reopen(&path, Some(image.clone()));
        let Output::Function { analysis } = live
            .execute(Command::Function {
                address: ENTRY,
                refresh: true,
            })
            .unwrap()
        else {
            panic!("missing interactive result")
        };
        let saved = index.load(ENTRY).unwrap().unwrap();
        assert_eq!(saved.decompiled.as_deref(), Some(analysis.text.as_str()));
        assert_eq!(
            serde_json::to_value((&saved.view, &saved.mappings, &saved.semantics)).unwrap(),
            serde_json::to_value((&analysis.view, &analysis.mappings, &analysis.semantics))
                .unwrap()
        );
    };
    let first = build();
    assert_eq!(first.progress().decompiled, 3);
    compare_leaf(&first);
    let mut data = ProjectData::load(&path).unwrap().data;
    data.info.source_identity = FileIdentity::from_file(&std::fs::File::open(&image).unwrap());
    let guard = BinaryProtection::open(&image)
        .unwrap()
        .bind_snapshot(&data.info)
        .unwrap();
    let writer = ghidra_rust::project::ProjectWriter::default();
    let restored = |data: &ProjectData| {
        writer.save(data, &path, &guard, false).unwrap();
        reopen(&path, Some(image.clone()))
            .read_index(&path, mode, |_| {})
            .unwrap()
            .progress()
            .restored
    };
    data.session.annotations.entry(ENTRY).or_default().comment = "keep result".into();
    assert_eq!(restored(&data), 3);
    data.session.annotations.get_mut(&ENTRY).unwrap().label = "value_plus_one".into();
    assert_eq!(restored(&data), 0);
    let changed = build();
    assert_eq!(changed.progress().restored, 0);
    assert_eq!(changed.progress().decompiled, 3);
    compare_leaf(&changed);
    assert!(first.load(ENTRY).unwrap().is_some());
    data.session.local_renames.push(LocalRename {
        identity: LocalIdentity {
            function: ENTRY + STRIDE,
            engine: LOCAL_FINGERPRINT.into(),
            storage: LocalStorage::Stack,
            offset: 0,
            size: 4,
            verification: "a".repeat(64),
        },
        name: "checked_value".into(),
    });
    data.session.upgrade_version();
    assert_eq!(restored(&data), 0);
    data.session.local_renames.clear();
    assert_eq!(restored(&data), 3);
    data.session
        .annotations
        .get_mut(&ENTRY)
        .unwrap()
        .label
        .clear();
    assert_eq!(restored(&data), 3);
    assert_eq!(
        ProjectData::load(&path).unwrap().data.session.annotations[&ENTRY].comment,
        "keep result"
    );
}

#[test]
fn native_worker_resumes_embedded_and_external_projects_without_republishing_earlier_pages() {
    const COUNT: usize = 35;
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("original.exe");
    image::write(&image, 1, COUNT as u32);
    for (embed, mode) in [(true, Mode::Listing), (false, Mode::ListingAndCode)] {
        let project = dir.path().join(format!("fixture-{embed}.grproj"));
        let mut session = open(&image, &project);
        let Output::Info { info, .. } = session.execute(Command::Info {}).unwrap() else {
            panic!("missing info")
        };
        assert_eq!(info.functions.len(), COUNT);
        save(&mut session, embed);
        drop(session);
        let initial = std::fs::read(&project).unwrap();
        let external = (!embed).then(|| image.clone());
        if embed {
            let token = CancellationToken::default();
            let mut cancelled = false;
            let first = Analyzer::index_project(
                &project,
                external.clone(),
                worker(),
                Options {
                    cancellation: token.clone(),
                    ..options()
                },
                mode,
                |progress| {
                    if progress.active.is_some() {
                        assert_eq!(progress.committed, 0);
                        cancelled = true;
                        token.cancel();
                    }
                },
            );
            assert!(cancelled && first.is_err());
            let session = reopen(&project, external.clone());
            let empty = session.read_index(&project, mode, |_| {}).unwrap();
            assert_eq!(empty.progress().committed, 0);
            assert_eq!(std::fs::read_dir(empty.directory()).unwrap().count(), 0);
        }
        let token = CancellationToken::default();
        let mut committed = 0;
        let first = Analyzer::index_project(
            &project,
            external.clone(),
            worker(),
            Options {
                cancellation: token.clone(),
                ..options()
            },
            mode,
            |progress| {
                if progress.committed > 0 {
                    committed = progress.committed;
                    token.cancel();
                }
            },
        );
        assert!(first.is_err() && (1..COUNT).contains(&committed));
        let session = reopen(&project, external.clone());
        let partial = session.read_index(&project, mode, |_| {}).unwrap();
        assert_eq!(partial.progress().committed, committed);
        assert!(partial.load(ENTRY).unwrap().is_some());
        assert!(
            partial
                .load(ENTRY + STRIDE * committed as u64)
                .unwrap()
                .is_none()
        );
        let page = std::fs::read_dir(partial.directory())
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let when = page.metadata().unwrap().modified().unwrap();
        drop((partial, session));
        let resumed = Analyzer::index_project(
            &project,
            external.clone(),
            worker(),
            options(),
            mode,
            |_| {},
        )
        .unwrap();
        assert_eq!(resumed.progress().restored, committed);
        assert_eq!(page.metadata().unwrap().modified().unwrap(), when);
        verify(&resumed, COUNT, mode);
        drop(resumed);
        let session = reopen(&project, external);
        let restored = session.read_index(&project, mode, |_| {}).unwrap();
        assert_eq!(restored.progress().restored, COUNT);
        verify(&restored, COUNT, mode);
        let other = if mode == Mode::Listing {
            Mode::ListingAndCode
        } else {
            Mode::Listing
        };
        assert_eq!(
            session
                .read_index(&project, other, |_| {})
                .unwrap()
                .progress()
                .committed,
            0
        );
        assert_eq!(std::fs::read(&project).unwrap(), initial);
        assert!(
            ProjectData::load(&project)
                .unwrap()
                .data
                .function_results
                .is_empty()
        );
    }
}

#[test]
fn multipart_listing_replay_decodes_every_unit_and_leaves_the_worker_usable() {
    use ghidra_rust::client::{WorkerClient, WorkerEvent};
    use ghidra_rust::listing_edits::{MAX_INSTRUCTIONS, Record};
    use ghidra_rust::model::{Request, Response};
    use sha2::{Digest, Sha256};
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    let binary = dir.path().join("listing.exe");
    image::write_with_padding(&binary, 1, 2, MAX_INSTRUCTIONS as u32);
    let start = ENTRY + 2 * STRIDE;
    let mut client =
        WorkerClient::start_using_executable(eframe::egui::Context::default(), &binary, worker())
            .unwrap();
    let mut request = |request| {
        let id = client.send(request).unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            assert!(Instant::now() < deadline, "Timed out decoding listing");
            match client.poll() {
                Some(WorkerEvent::Reply(reply)) => {
                    assert_eq!(reply.id, id);
                    if !matches!(&reply.response, Response::Progress { .. }) {
                        break reply.response;
                    }
                }
                Some(WorkerEvent::Failed(e)) => panic!("Worker failed: {e}"),
                None => std::thread::sleep(Duration::from_millis(10)),
            }
        }
    };
    let Response::Opened { info, .. } = request(Request::Open {
        loader: Default::default(),
        path: binary.to_string_lossy().into_owned(),
        debug: Default::default(),
    }) else {
        panic!("Unable to open listing fixture")
    };
    let listing: Record = serde_json::from_value(serde_json::json!({
        "runs": [[start, MAX_INSTRUCTIONS]],
        "lengths": vec![1; MAX_INSTRUCTIONS],
        "cleared": [], "bodies": [], "removed": []
    }))
    .unwrap();
    let body = serde_json::to_vec(&listing).unwrap();
    assert!(body.len() > 64 * 1024);
    let context = format!("{:x}", Sha256::digest(body));
    match request(Request::SyncListing {
        binary_sha256: info.sha256.clone(),
        context: context.clone(),
        listing,
    }) {
        Response::ListingSynced {
            binary_sha256,
            context: returned,
            instructions,
            ..
        } => {
            assert_eq!(binary_sha256, info.sha256);
            assert_eq!(returned, context);
            assert_eq!(instructions.len(), MAX_INSTRUCTIONS);
            for (i, unit) in instructions.iter().enumerate() {
                assert_eq!(unit.address, start + i as u64);
                assert_eq!(unit.bytes, [0x90]);
            }
        }
        reply => panic!("Listing synchronization failed: {reply:?}"),
    }
    let Response::Graph { view } = request(Request::Graph { address: ENTRY }) else {
        panic!("Worker did not accept a subsequent graph")
    };
    assert_eq!(view.address, ENTRY);
    client.stop_and_wait().unwrap();
}

#[test]
fn large_manual_signature_state_replays_in_one_worker_transaction() {
    use ghidra_rust::model::FileIdentity;
    use ghidra_rust::session::BinaryProtection;
    use ghidra_rust::signatures::{
        self, FunctionSignature, SignatureBase, SignatureParameter, SignatureType,
    };
    let dir = tempfile::tempdir().unwrap();
    let binary = dir.path().join("signatures.exe");
    let project = dir.path().join("signatures.grproj");
    const COUNT: u32 = 384;
    image::write(&binary, 1, COUNT);
    let mut session = open(&binary, &project);
    save(&mut session, false);
    drop(session);
    let mut data = ProjectData::load(&project).unwrap().data;
    let file = std::fs::File::open(&binary).unwrap();
    data.info.source_identity = FileIdentity::from_file(&file);
    let protection = BinaryProtection::open(&binary)
        .unwrap()
        .bind_snapshot(&data.info)
        .unwrap();
    let abi = signatures::current_abi(&data.info).unwrap();
    let signed = SignatureType {
        base: SignatureBase::I32,
        pointer_depth: 0,
    };
    data.session.signatures = data
        .info
        .functions
        .iter()
        .rev()
        .map(|entry| FunctionSignature {
            arguments: Default::default(),
            function: entry.address,
            engine: signatures::SIGNATURE_FINGERPRINT.into(),
            abi: abi.clone(),
            convention: Default::default(),
            type_context: String::new(),
            return_type: signed,
            parameters: vec![SignatureParameter {
                name: "manual_value".into(),
                ty: signed,
            }],
        })
        .collect();
    data.session.upgrade_version();
    assert!(serde_json::to_vec(&data.session.signatures).unwrap().len() > 64 * 1024);
    data.save(&project, &protection, false).unwrap();
    let mut session = reopen(&project, Some(binary));
    let Output::Info {
        unapplied_signatures,
        ..
    } = session.execute(Command::Info {}).unwrap()
    else {
        panic!("missing replay status")
    };
    assert!(unapplied_signatures.is_empty(), "{unapplied_signatures:?}");
    for address in [ENTRY, ENTRY + (u64::from(COUNT) - 1) * STRIDE] {
        let Output::Function { analysis } = session
            .execute(Command::Function {
                address,
                refresh: true,
            })
            .unwrap()
        else {
            panic!("missing function")
        };
        let prototype = analysis
            .semantics
            .prototype
            .as_ref()
            .expect("manual prototype");
        assert_eq!(prototype.parameters[0].name, "manual_value");
        assert_eq!(prototype.return_type, Some(signed));
    }
}

#[cfg(windows)]
#[test]
#[ignore = "requires the MSVC and Clang PEs built from tests/fixtures/sample.c"]
fn native_project_index_preserves_compiled_function_names_and_calls() {
    // Exercise ordinary runtime metadata and direct calls with debug replay
    // both off and on. The generated dense fixture deliberately omits them.
    for (variable, debug) in [
        ("GHIDRA_RUST_TEST_PE", false),
        ("GHIDRA_RUST_TEST_PE_DWARF", true),
    ] {
        let image = PathBuf::from(std::env::var_os(variable).expect("Build sample.c first"));
        let hash = ghidra_rust::session::fingerprint(&image).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("sample.grproj");
        let settings = || Options {
            use_debug_info: Some(debug),
            ..Default::default()
        };
        let mut session = Analyzer::open(
            Input::Binary(image.clone()),
            worker(),
            Options {
                output_project: Some(project.clone()),
                ..settings()
            },
        )
        .unwrap();
        let Output::Info { info, .. } = session.execute(Command::Info {}).unwrap() else {
            panic!("missing compiled inventory");
        };
        assert_eq!(info.sha256, hash);
        let owner = info
            .functions
            .iter()
            .find(|f| f.name == "branch_loop")
            .unwrap()
            .address;
        save(&mut session, true);
        drop(session);

        let mode = Mode::ListingAndCode;
        let index =
            Analyzer::index_project(&project, None, worker(), settings(), mode, |_| {}).unwrap();
        let progress = index.progress();
        eprintln!("{variable} {progress:?}");
        assert_eq!(
            (progress.total, progress.committed),
            (info.functions.len(), info.functions.len())
        );
        drop(index);
        let session = Analyzer::open(
            Input::Project {
                path: project.clone(),
                external_binary: None,
            },
            worker(),
            settings(),
        )
        .unwrap();
        let index = session.read_index(&project, mode, |_| {}).unwrap();
        assert_eq!(index.progress().restored, progress.committed);
        let entry = index.load(owner).unwrap().expect("indexed branch_loop");
        assert_eq!(entry.view.address, owner);
        assert!(
            entry
                .decompiled
                .as_deref()
                .is_some_and(|s| s.contains("branch_loop"))
        );
        let search = index
            .search(
                &Search {
                    query: "branch_loop".into(),
                    source: Source::Pseudocode,
                    case_sensitive: true,
                },
                &Default::default(),
                |_| {},
            )
            .unwrap();
        assert!(search.hits.iter().any(|h| h.owner == owner));
        let main = info.functions.iter().find(|f| f.name == "main");
        if debug {
            assert!(main.is_some(), "the Clang fixture exports main");
        }
        if let Some(main) = main {
            let page = index.references(Direction::Incoming, owner, None).unwrap();
            let direct = page
                .rows
                .iter()
                .find(|r| r.owner == main.address && r.kind == ReferenceKind::Call)
                .expect("direct call in main");
            let main = index.load(main.address).unwrap().unwrap();
            assert!(
                main.view
                    .calls
                    .iter()
                    .any(|c| c.address == direct.site && c.target == Some(owner))
            );
        }
        assert_eq!(ghidra_rust::session::fingerprint(&image).unwrap(), hash);
    }
}

#[cfg(windows)]
#[test]
#[ignore = "paired repeated saves, original embedded PE, one test thread"]
fn measure_index_checkpoint_windows() {
    use ghidra_rust::model::FileIdentity;
    use ghidra_rust::project::ProjectWriter;
    use ghidra_rust::session::BinaryProtection;
    use std::time::Instant;

    let mib: u32 = std::env::var("GHIDRA_RUST_INDEX_TEST_MIB")
        .unwrap()
        .parse()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("saves.exe");
    let source = dir.path().join("initial.grproj");
    let full = dir.path().join("full.grproj");
    let checkpoint = dir.path().join("checkpoint.grproj");
    image::write(&image, mib, 64);
    let mut session = open(&image, &source);
    save(&mut session, false);
    drop(session);
    let mut data = ProjectData::load(&source).unwrap().data;
    data.info.source_identity = FileIdentity::from_file(&std::fs::File::open(&image).unwrap());
    let protection = BinaryProtection::open(&image)
        .unwrap()
        .bind_snapshot(&data.info)
        .unwrap();
    let writer = ProjectWriter::default();
    data.save(&full, &protection, true).unwrap();
    writer.save(&data, &checkpoint, &protection, true).unwrap();
    let mut full_ms = Vec::new();
    let mut checkpoint_ms = Vec::new();
    for i in 0..4 {
        let comment = format!("iteration {i}");
        data.session
            .annotations
            .entry(ENTRY)
            .or_default()
            .comment
            .clone_from(&comment);
        for incremental in [i % 2 == 1, i % 2 == 0] {
            let started = Instant::now();
            if incremental {
                let stats = writer.save(&data, &checkpoint, &protection, true).unwrap();
                checkpoint_ms.push(started.elapsed().as_millis());
                assert!(stats.reused_image);
                assert_eq!(stats.written, 1);
            } else {
                data.save(&full, &protection, true).unwrap();
                full_ms.push(started.elapsed().as_millis());
            }
        }
    }
    let full_bytes = full.metadata().unwrap().len();
    let checkpoint_bytes = checkpoint.metadata().unwrap().len();
    // Separately measure opening an existing embedded project as a writer
    // and making the first guarded replacement. Neither path may reuse rows
    // from an externally supplied database.
    let mut load_ms = Vec::new();
    let mut guarded_ms = Vec::new();
    let mut first_ms = Vec::new();
    for (round, path) in [&full, &checkpoint].into_iter().enumerate() {
        let mut observed = None;
        for guarded in [round == 1, round == 0] {
            let started = Instant::now();
            let project = if guarded {
                let (project, saving) = ProjectWriter::load(path).unwrap();
                guarded_ms.push(started.elapsed().as_millis());
                observed = Some(saving);
                project
            } else {
                let project = ProjectData::load(path).unwrap();
                load_ms.push(started.elapsed().as_millis());
                project
            };
            assert!(project.binary.is_some());
            assert_eq!(project.data.session.annotations, data.session.annotations);
            assert_eq!(project.data.info.sha256, data.info.sha256);
        }
        let note = &mut data.session.annotations.get_mut(&ENTRY).unwrap().comment;
        let saved = std::mem::replace(note, "after reopen".into());
        let saving = observed.unwrap();
        let started = Instant::now();
        let stats = saving.save(&data, path, &protection, true).unwrap();
        first_ms.push(started.elapsed().as_millis());
        assert_eq!(stats.reused, 0);
        let check = ProjectData::load(path).unwrap();
        assert_eq!(check.data.session.annotations, data.session.annotations);
        data.session.annotations.get_mut(&ENTRY).unwrap().comment = saved;
    }
    println!(
        "SAVE_SAMPLE {}",
        serde_json::json!({
            "image_mib": mib, "sha256": data.info.sha256,
            "full_ms": full_ms, "checkpoint_ms": checkpoint_ms,
            "full_bytes": full_bytes, "checkpoint_bytes": checkpoint_bytes,
            "load_ms": load_ms, "guarded_ms": guarded_ms, "first_ms": first_ms
        })
    );
}

#[cfg(windows)]
#[test]
#[ignore = "opt-in release measurements on original dense PE fixtures, one test thread"]
fn measure_index_windows() {
    use std::time::Instant;
    let mib: u32 = std::env::var("GHIDRA_RUST_INDEX_TEST_MIB")
        .unwrap()
        .parse()
        .unwrap();
    let count: u32 = std::env::var("GHIDRA_RUST_INDEX_TEST_FUNCTIONS")
        .unwrap()
        .parse()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let binary = dir.path().join("dense.exe");
    let project = dir.path().join("analysis.grproj");
    image::write(&binary, mib, count);
    let observations = memory::Sampler::start();
    let time = Instant::now();
    let mut session = open(&binary, &project);
    let opened = time.elapsed();
    observations.phase(memory::Phase::SaveAndRender);
    let time = Instant::now();
    save(&mut session, true);
    let saved = time.elapsed();
    let time = Instant::now();
    // Add one displayed graph and pseudocode to the staged project.
    session
        .execute(Command::Function {
            address: ENTRY,
            refresh: true,
        })
        .unwrap();
    let function = time.elapsed();
    let time = Instant::now();
    save(&mut session, true);
    let checkpoint = time.elapsed();
    // An active desktop can keep its ordinary worker while the indexer's
    // separately isolated session processes the saved project.
    let concurrent = std::env::var_os("GHIDRA_RUST_INDEX_KEEP_SESSION").is_some();
    let active = concurrent.then_some(session);
    observations.phase(memory::Phase::Build);
    let time = Instant::now();
    let mode = Mode::ListingAndCode;
    let index = Analyzer::index_project(&project, None, worker(), options(), mode, |_| {}).unwrap();
    let built = time.elapsed();
    let status = index.progress();
    drop(index);
    drop(active);
    observations.phase(memory::Phase::Reopen);
    let time = Instant::now();
    let mut reader = reopen(&project, None);
    let reopened = time.elapsed();
    observations.phase(memory::Phase::AttachAndQuery);
    let time = Instant::now();
    let restored = reader.read_index(&project, mode, |_| {}).unwrap();
    let attached = time.elapsed();
    let time = Instant::now();
    assert!(
        restored
            .load(ENTRY + STRIDE * (u64::from(count) - 1))
            .unwrap()
            .is_some()
    );
    let lazy = time.elapsed();
    let time = Instant::now();
    let calls = incoming_calls(&restored);
    let lookup = time.elapsed();
    assert_eq!(calls, count as usize - 1);
    let time = Instant::now();
    let absent = restored
        .search(
            &Search {
                query: "absent_literal_4321".into(),
                source: Source::Both,
                case_sensitive: true,
            },
            &Default::default(),
            |_| {},
        )
        .unwrap();
    let miss = time.elapsed();
    assert!(absent.hits.is_empty() && !absent.truncated);
    assert_eq!(absent.checked, count as usize);
    let time = Instant::now();
    let matches = restored
        .search(
            &Search {
                query: "return".into(),
                source: Source::Pseudocode,
                case_sensitive: true,
            },
            &Default::default(),
            |_| {},
        )
        .unwrap();
    let search = time.elapsed();
    assert!(!matches.hits.is_empty());
    let peaks = observations.stop();
    let Output::Info { info, .. } = reader.execute(Command::Info {}).unwrap() else {
        panic!("missing reopened image identity")
    };
    verify(&restored, count as usize, mode);
    println!(
        "INDEX_SAMPLE {}",
        serde_json::json!({
            "image_mib": mib, "functions": count, "sha256": info.sha256,
            "graphs": status.graphs, "code": status.decompiled,
            "kept_open": concurrent,
            "refs": status.references, "bytes": status.bytes, "project_bytes": project.metadata().unwrap().len(),
            "open_ms": opened.as_millis(), "save_ms": saved.as_millis(), "function_ms": function.as_millis(),
            "checkpoint_ms": checkpoint.as_millis(), "build_ms": built.as_millis(), "reopen_ms": reopened.as_millis(),
            "attach_us": attached.as_micros(), "read_us": lazy.as_micros(), "search_us": search.as_micros(),
            "return_hits": matches.hits.len(), "memory": peaks,
            "calls": calls, "lookup_us": lookup.as_micros(), "miss_us": miss.as_micros(),
            "miss_decoded": absent.decoded,
        })
    );
}
