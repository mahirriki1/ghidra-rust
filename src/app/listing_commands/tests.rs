use super::*;
use crate::app::tests::keyboard_app;
use crate::listing_edits::{Selection, Span};
use crate::type_store::BuiltinId;

fn select(start: u64, end: u64) -> Selection {
    Selection::Ranges {
        ranges: vec![Span { start, end }],
    }
}

#[test]
fn retired_type_snapshots_do_not_block_annotation_undo_or_revive_old_code() {
    let mut app = keyboard_app();
    app.edit_annotation(
        0x1040,
        crate::session::Annotation {
            comment: "unrelated".into(),
            ..Default::default()
        },
    );
    for change in [
        Change::Clear(Span {
            start: 0x1070,
            end: 0x1071,
        }),
        Change::Data {
            span: Span {
                start: 0x1080,
                end: 0x1084,
            },
            element: BuiltinId::UInt32,
        },
        Change::Data {
            span: Span {
                start: 0x1084,
                end: 0x1088,
            },
            element: BuiltinId::UInt32,
        },
    ] {
        let prepared = app
            .definitions
            .prepare(
                app.info.clone().unwrap(),
                app.types.clone(),
                change,
                &[],
                std::iter::empty(),
                None,
            )
            .unwrap();
        app.listing_edit.installing = Some(Box::new(Installation {
            binding: Binding::for_edit(&app),
            prepared,
        }));
        app.adopt_listing_change().unwrap();
    }
    assert_eq!(app.undo.len(), 4);
    app.trim_typed_listing_undo(1);
    assert_eq!(app.undo.len(), 2);
    assert_eq!(app.undo.back().unwrap().address, 0x1084);
    app.forget_typed_listing_undo();
    app.undo(&egui::Context::default());
    assert!(
        !app.session
            .as_ref()
            .unwrap()
            .annotations
            .contains_key(&0x1040)
    );
    assert!(app.types.store().memory_at(0x1080).is_some());
    assert!(app.definitions.cleared(0x1070).is_some());
}

#[test]
fn stale_selection_epoch_inventory_and_revision_cannot_publish_edits_or_consume_undo() {
    let context = egui::Context::default();
    for case in 0..6 {
        let mut app = keyboard_app();
        let binding = Binding::new(&app);
        let reply = Response::Disassembled {
            binary_sha256: app.info.as_ref().unwrap().sha256.clone(),
            context: String::new(),
            instructions: vec![Instruction {
                address: 0x1080,
                bytes: vec![0xc3],
                mnemonic: "RET".into(),
                operands: String::new(),
            }],
        };
        let selection = select(0x1080, 0x1081);
        let pending = Pending::new(
            4,
            Request::Disassemble {
                selection: selection.clone(),
            },
            std::time::Instant::now(),
            app.request_origin(),
            None,
        );
        app.listing_edit.decode = Some(Decode {
            binding,
            change: Change::Disassemble(selection),
            sent: Some(4),
        });
        match case {
            0 => app.selection_generation += 1,
            1 => app.worker_epoch += 1,
            2 => app.source_epochs.bump_inventory(),
            3 => app.revision += 1,
            4 => app.selected = Some(0x1002),
            _ => app.generation += 1,
        }
        app.receive(pending, reply, &context);
        assert!(!app.listing_edit.busy());
        assert!(app.definitions.is_empty() && app.undo.is_empty());
        assert!(app.status.contains("discarded"));
    }

    for late_graph in [false, true] {
        let mut app = keyboard_app();
        let info = app.info.clone().unwrap();
        let prepared = app
            .definitions
            .prepare(
                info,
                app.types.clone(),
                Change::Clear(Span {
                    start: 0x1080,
                    end: 0x1081,
                }),
                &[],
                std::iter::empty(),
                None,
            )
            .unwrap();
        let (sender, result) = mpsc::sync_channel(1);
        app.listing_edit.preparing = Some(Preparation {
            binding: Binding::for_edit(&app),
            result,
        });
        sender.send(Ok(prepared)).unwrap();
        if late_graph {
            crate::app::tests::show_view(
                &mut app,
                crate::model::FunctionView {
                    address: 0x1000,
                    blocks: vec![crate::model::BasicBlock {
                        address: 0x107f,
                        instructions: vec![Instruction {
                            address: 0x107f,
                            bytes: vec![0x31, 0xc0],
                            mnemonic: "XOR".into(),
                            operands: "EAX,EAX".into(),
                        }],
                    }],
                    edges: vec![],
                    calls: vec![],
                    warnings: vec![],
                },
            );
        } else {
            app.revision += 1;
        }
        app.poll_listing_change(&context);
        assert!(app.definitions.is_empty() && app.undo.is_empty());
        assert!(app.status.contains("discarded"));
    }
}

#[test]
fn failed_worker_install_does_not_replace_live_items_and_old_graph_replies_cannot_return() {
    let mut app = keyboard_app();
    let info = app.info.clone().unwrap();
    let prepared = app
        .definitions
        .prepare(
            info,
            app.types.clone(),
            Change::Clear(Span {
                start: 0x1080,
                end: 0x1081,
            }),
            &[],
            std::iter::empty(),
            None,
        )
        .unwrap();
    app.listing_edit.installing = Some(Box::new(Installation {
        binding: Binding::for_edit(&app),
        prepared,
    }));
    app.stop_worker();
    assert!(app.definitions.is_empty());
    assert!(app.undo.is_empty());
    assert!(!app.listing_edit.busy());
    let prepared = app
        .definitions
        .prepare(
            app.info.clone().unwrap(),
            app.types.clone(),
            Change::Clear(Span {
                start: 0x1080,
                end: 0x1081,
            }),
            &[],
            std::iter::empty(),
            None,
        )
        .unwrap();
    app.listing_edit.installing = Some(Box::new(Installation {
        binding: Binding::for_edit(&app),
        prepared,
    }));
    app.adopt_listing_change().unwrap();
    let view = crate::model::FunctionView {
        address: 0x1080,
        blocks: vec![],
        edges: vec![],
        calls: vec![],
        warnings: vec![],
    };
    assert!(app.validate_reply(&Response::Graph { view }).is_err());
    let mappings = vec![crate::model::CodeMapping {
        start: 0,
        end: 1,
        addresses: vec![0x1080],
    }];
    let response = Response::Decompiled {
        address: 0x1000,
        text: "x".into(),
        mappings,
        semantics: Default::default(),
    };
    assert!(app.validate_reply(&response).is_err());
}

#[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
#[test]
fn real_worker_edit_refresh_discovery_undo_and_project_reopen() {
    use crate::headless::{Analyzer, Command as ApiCommand, Input, Options, Output};
    use crate::program_listing::{Position, Row};
    use crate::session::Annotation;
    use std::time::{Duration, Instant};
    let dir = tempfile::tempdir().unwrap();
    #[cfg(windows)]
    let binary = {
        let Some(source) = std::env::var_os("GHIDRA_RUST_TEST_PE_LISTING") else {
            assert!(
                std::env::var_os("CI").is_none(),
                "Missing PE listing fixture"
            );
            eprintln!("Set GHIDRA_RUST_TEST_PE_LISTING to a PE build of listing_edits.S");
            return;
        };
        let path = dir.path().join("listing.exe");
        std::fs::copy(source, &path).unwrap();
        path
    };
    #[cfg(target_os = "linux")]
    let binary = dir.path().join("listing");
    #[cfg(target_os = "linux")]
    assert!(
        std::process::Command::new("gcc")
            .args([
                "-nostdlib",
                "-no-pie",
                "-Wl,-e,main",
                "-Wl,--build-id=none",
                "tests/fixtures/listing_edits.S",
                "-o"
            ])
            .arg(&binary)
            .status()
            .unwrap()
            .success()
    );
    let original = std::fs::read(&binary).unwrap();
    let context = egui::Context::default();
    let wait_until_idle = |app: &mut DesktopApp| {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            context
                .run_ui(egui::RawInput::default(), |_| {})
                .textures_delta
                .clear();
            app.poll_graph_preparation(&context);
            app.poll_worker(&context);
            if app.pending.is_none()
                && app.opening.is_none()
                && app.file_job.is_none()
                && app.queue.is_empty()
                && app.preparing_baseline.is_none()
                && app.upgrade.is_none()
                && app.signature_replay.is_none()
                && !app.results.preparing()
                && !app.graph_preparation.awaits(|_| true)
                && !app.listing_edit.busy()
                && !app.discovery_running
                && app.discovery_job.is_none()
                && app.deferred_discovery.is_none()
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "desktop did not settle: {}",
                app.status
            );
            std::thread::sleep(Duration::from_millis(3));
        }
    };
    let settle = |app: &mut DesktopApp| {
        wait_until_idle(app);
        assert!(app.client.is_some(), "worker stopped: {}", app.status);
    };
    let apply = |app: &mut DesktopApp, change| {
        let revision = app.revision;
        app.submit_listing_change(change, &context);
        settle(app);
        assert!(
            app.revision > revision,
            "change not committed: {}",
            app.status
        );
    };
    let mut app = DesktopApp::empty(None);
    app.start_open(binary.clone(), false, None, &context);
    settle(&mut app);
    app.analyze_prompt = None;
    let info = app.info.as_ref().unwrap();
    let main = info.entry;
    let first = main + 64;
    let second = main + 80;
    assert!(function_at(&info.functions, first).is_none());
    assert!(function_at(&info.functions, main + 16).is_some());
    app.edit_annotation(
        first,
        Annotation {
            label: "answer".into(),
            comment: "analyst note".into(),
            decoded: vec![],
        },
    );
    let revision = app.revision;
    app.submit_listing_change(Change::Disassemble(select(first, first + 4)), &context);
    settle(&mut app);
    assert_eq!(revision, app.revision);
    assert!(app.status.contains("cuts"), "{}", app.status);

    app.open_data(first, 6, &context);
    settle(&mut app);
    apply(&mut app, Change::Disassemble(select(first, first + 6)));
    assert_eq!(
        app.manual_instruction(first).unwrap().bytes,
        [0xb8, 42, 0, 0, 0]
    );
    app.program_rows_sync();
    assert!(matches!(
        app.program_layout()
            .unwrap()
            .exact(Position::new(first, Rank::Body)),
        Some(Row::Defined { owner: None, .. })
    ));
    assert!(app.view().is_none());
    app.history_step(false, &context);
    settle(&mut app);
    assert_eq!(app.tab, Tab::Hex);
    assert_eq!(app.hex.focused_span(), Some((first, 6)));
    app.history_step(true, &context);
    settle(&mut app);
    assert_eq!(app.tab, Tab::Listing);
    assert_eq!(app.selected, Some(first));
    assert!(app.view().is_none());
    let standalone = dir.path().join("standalone.grproj");
    app.project_path = Some(standalone.clone());
    app.embed_binary = true;
    app.save_project(false, &context);
    settle(&mut app);
    assert!(!app.dirty(), "{}", app.status);
    app.clear_binary();
    app.open_project(standalone, &context);
    settle(&mut app);
    assert_eq!(app.selected, Some(first));
    assert!(app.view().is_none() && app.decompiled().is_empty());
    assert!(app.manual_instruction(first).is_some());
    assert!(function_at(&app.info.as_ref().unwrap().functions, first).is_none());
    assert!(!app.dirty());
    app.set_listing_scope(ListingScope::Function);
    app.go_to(&format!("{first:x}"), &context).unwrap();
    settle(&mut app);
    assert!(app.program_scope());
    assert_eq!(app.selected, Some(first));
    assert_eq!(app.tab, Tab::Listing);
    assert!(app.view().is_none());
    apply(
        &mut app,
        Change::Function {
            entry: first,
            create: true,
            selection: Selection::Flow { entry: first },
        },
    );
    assert_eq!(app.view().unwrap().address, first);
    assert_eq!(app.listing().len(), 2);
    assert_eq!(
        function_at(&app.info.as_ref().unwrap().functions, first)
            .unwrap()
            .name,
        "answer"
    );
    assert!(!app.decompiled().is_empty(), "{}", app.status);
    let ranges = vec![
        Span {
            start: first,
            end: first + 6,
        },
        Span {
            start: second,
            end: second + 6,
        },
    ];
    apply(
        &mut app,
        Change::Function {
            entry: first,
            create: false,
            selection: Selection::Ranges {
                ranges: ranges.clone(),
            },
        },
    );
    assert_eq!(app.listing().len(), 4);
    assert_eq!(app.observed_owner(second), Some(first));
    // The immediate in the five-byte MOV belongs to the same body, but
    // byte navigation must stay exact and must never select a new PC.
    assert_eq!(app.observed_owner(second + 1), None);
    app.go_to(&format!("{:x}", second + 1), &context).unwrap();
    settle(&mut app);
    assert_eq!(app.tab, Tab::Hex);
    assert_eq!(app.hex.focused_span(), Some((second + 1, 1)));
    app.go_to(&format!("{second:x}"), &context).unwrap();
    settle(&mut app);
    assert_eq!(app.tab, Tab::Listing);
    assert_eq!(app.selected, Some(second));
    assert_eq!(app.view().unwrap().address, first);
    app.refresh_function(&context);
    settle(&mut app);
    assert_eq!(app.listing().len(), 4);
    apply(
        &mut app,
        Change::Function {
            entry: first,
            create: false,
            selection: select(first, first + 6),
        },
    );
    assert_eq!(app.listing().len(), 2);
    assert!(app.manual_instruction(second).is_some());
    apply(
        &mut app,
        Change::Clear(Span {
            start: second,
            end: second + 6,
        }),
    );
    apply(
        &mut app,
        Change::Data {
            span: Span {
                start: second,
                end: second + 4,
            },
            element: BuiltinId::UInt32,
        },
    );
    assert_eq!(app.types.store().memory_at(second).unwrap().2, 4);
    let revision = app.revision;
    app.submit_listing_change(Change::Disassemble(select(second, second + 6)), &context);
    settle(&mut app);
    assert!(
        app.status.contains("Clear the data object"),
        "{}",
        app.status
    );
    assert_eq!(revision, app.revision);
    assert!(app.manual_instruction(second).is_none());
    app.undo(&context);
    settle(&mut app);
    assert!(app.types.store().memory_at(second).is_none());
    assert!(app.definitions.cleared(second).is_some());
    apply(
        &mut app,
        Change::Data {
            span: Span {
                start: second,
                end: second + 4,
            },
            element: BuiltinId::UInt32,
        },
    );
    apply(&mut app, Change::Remove(first));
    assert!(app.view().is_none() && app.manual_instruction(first).is_some());
    assert!(function_at(&app.info.as_ref().unwrap().functions, first).is_none());
    assert_eq!(
        app.session.as_ref().unwrap().annotations[&first].comment,
        "analyst note"
    );
    app.undo(&context);
    settle(&mut app);
    assert_eq!(app.view().unwrap().address, first);

    // Removing an auto function with a real incoming direct call must not
    // allow later discovery to promote that target back into the inventory.
    app.navigate(main + 16, true, &context);
    settle(&mut app);
    apply(&mut app, Change::Remove(main + 16));
    app.start_discovery(&context);
    settle(&mut app);
    let info = app.info.as_ref().unwrap();
    assert!(
        function_at(&info.functions, main + 16).is_none(),
        "{}",
        app.status
    );
    assert!(function_at(&info.functions, first).is_some());
    let snapshot = app.discovery_saved.as_ref().unwrap();
    snapshot.validate(info).unwrap();
    assert!(
        snapshot
            .report
            .references
            .iter()
            .any(|r| r.caller == main && r.target == main + 16)
    );
    app.navigate(first, true, &context);
    settle(&mut app);
    app.project_path = Some(dir.path().join("edit.grproj"));
    app.embed_binary = true;
    app.save_project(false, &context);
    settle(&mut app);
    assert!(!app.dirty(), "{}", app.status);
    let path = app.project_path.clone().unwrap();
    let digest = app.definitions.digest().to_owned();
    app.clear_binary();
    app.open_project(path.clone(), &context);
    settle(&mut app);
    assert_eq!(app.definitions.digest(), digest);
    assert_eq!(
        app.manual_instruction(first).unwrap().bytes,
        [0xb8, 42, 0, 0, 0]
    );
    assert_eq!(app.types.store().memory_at(second).unwrap().2, 4);
    assert_eq!(app.view().unwrap().address, first);
    assert!(app.saved_references && app.saved_analysis);
    app.refresh_function(&context);
    settle(&mut app);
    assert!(!app.saved_analysis);
    assert_eq!(app.listing().len(), 2);
    assert!(!app.decompiled().is_empty(), "{}", app.status);
    app.clear_binary();
    let mut analyzer = Analyzer::open(
        Input::Project {
            path: path.clone(),
            external_binary: None,
        },
        &crate::app::test_worker().unwrap(),
        Options::default(),
    )
    .unwrap();
    let Output::Function { analysis } = analyzer
        .execute(ApiCommand::Function {
            address: first,
            refresh: true,
        })
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(analysis.view.address, first);
    assert_eq!(
        analysis
            .view
            .blocks
            .iter()
            .map(|b| b.instructions.len())
            .sum::<usize>(),
        2
    );
    assert!(!analysis.text.is_empty());
    assert!(
        analyzer
            .execute(ApiCommand::Function {
                address: main + 16,
                refresh: true
            })
            .is_err()
    );
    let Output::Listing(page) = analyzer
        .execute(ApiCommand::Listing {
            address: main + 16,
            length: 72,
            rank: Default::default(),
            limit: None,
        })
        .unwrap()
    else {
        panic!()
    };
    let rows = serde_json::to_value(&page.rows).unwrap();
    let rows = rows.as_array().unwrap();
    assert!(rows.iter().any(|row| row["kind"] == "instruction"
        && row["address"] == main + 16
        && row["function"].is_null()));
    assert!(
        rows.iter()
            .any(|row| row["kind"] == "typed" && row["address"] == second)
    );
    drop(analyzer);

    // The listing digest covers decisions. Even a cache with the same
    // instruction boundaries and binary hash must not replace verified bytes.
    let db = rusqlite::Connection::open(&path).unwrap();
    let blob: Vec<u8> = db
        .query_row(
            "SELECT value FROM project_data WHERE key='body'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let mut body: serde_json::Value = serde_json::from_slice(&blob).unwrap();
    let bytes = &mut body["view"]["blocks"][0]["instructions"][0]["bytes"];
    assert_eq!(*bytes, serde_json::json!([0xb8, 42, 0, 0, 0]));
    bytes[1] = 43.into();
    db.execute(
        "UPDATE project_data SET value=?1 WHERE key='body'",
        [serde_json::to_vec(&body).unwrap()],
    )
    .unwrap();
    drop(db);
    let error = Analyzer::open(
        Input::Project {
            path: path.clone(),
            external_binary: None,
        },
        &crate::app::test_worker().unwrap(),
        Options::default(),
    )
    .err()
    .expect("forged instruction must fail replay");
    assert_eq!(error.code, crate::headless::ErrorCode::Project);
    assert!(
        error.message.contains("Saved instruction bytes"),
        "{error:?}"
    );
    app.open_project(path, &context);
    wait_until_idle(&mut app);
    assert!(app.info.is_none() && app.manual_code.is_empty());
    assert!(
        app.status.contains("Saved instruction bytes"),
        "{}",
        app.status
    );
    assert_eq!(std::fs::read(binary).unwrap(), original);
}
