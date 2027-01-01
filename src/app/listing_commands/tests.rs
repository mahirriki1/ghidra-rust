use super::*;
use crate::app::tests::keyboard_app;
use crate::listing_edits::{Selection, Span};
use crate::type_store::BuiltinId;

#[cfg(any(windows, target_os = "linux"))]
mod roundtrip;

fn select(start: u64, end: u64) -> Selection {
    Selection::Ranges {
        ranges: vec![Span { start, end }],
    }
}

fn apply_known_change(app: &mut DesktopApp, change: Change) {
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
        binding: Binding::for_edit(app),
        prepared,
    }));
    app.adopt_listing_change().unwrap();
}

#[test]
fn follow_pointer_uses_the_focused_table_slot_and_rejects_unmapped_values() {
    use crate::app::commands::Action::FollowPointer;
    use crate::listing_edits::data::{ByteOrder, Format, Formatted, Replay};
    let mut app = keyboard_app();
    let ctx = egui::Context::default();
    let table = Formatted {
        span: Span::new(0x1080, 24).unwrap(),
        format: Format::Pointer {
            width: 8,
            order: ByteOrder::Little,
        },
    };
    apply_known_change(&mut app, Change::Formatted(table));
    let info = app.info.as_ref().unwrap();
    let mut image = [0u8; 256];
    image[0x80..0x88].copy_from_slice(&0x10c0u64.to_le_bytes());
    image[0x88..0x90].copy_from_slice(&0x10d0u64.to_le_bytes());
    image[0x90..0x98].copy_from_slice(&0x1100u64.to_le_bytes());
    let reply = Response::ListingSynced {
        binary_sha256: info.sha256.clone(),
        context: app.definitions.digest().into(),
        instructions: vec![],
        data: Replay::decode(&[table], info, &image).unwrap(),
    };
    app.manual_data = app.definitions.accept(info, reply).unwrap().data;
    app.tab = Tab::Hex;
    app.selected = Some(0x1080);
    app.hex.go_to_span(0x1092, 1, &info.sections);
    let before = (app.history.len(), app.revision);
    app.run_action(FollowPointer, &ctx);
    assert_eq!(app.selected, Some(0x1080));
    assert!(app.status.contains("mapped address"));
    assert_eq!((app.history.len(), app.revision), before);
    app.hex
        .go_to_span(0x108d, 1, &app.info.as_ref().unwrap().sections);
    app.run_action(FollowPointer, &ctx);
    assert_eq!(app.selected, Some(0x10d0), "{}", app.status);
    assert_eq!(app.revision, before.1);
}

#[test]
fn sidecars_preserve_independent_listing_steps_and_retire_conflicting_names() {
    use crate::session::{Annotation, Session};
    let context = egui::Context::default();
    let import = |app: &mut DesktopApp, session: Session| {
        app.apply_file_event(
            crate::app::FileEvent::Loaded {
                generation: app.generation,
                revision: app.revision,
                hash: session.binary_sha256.clone(),
                result: Ok(Some((session, "notes.json".into()))),
            },
            &context,
        );
    };
    let mut app = keyboard_app();
    let note = |text: &str| Annotation {
        comment: text.into(),
        ..Default::default()
    };
    app.edit_annotation(0x1000, note("other")).unwrap();
    apply_known_change(&mut app, Change::Remove(0x1040));
    apply_known_change(
        &mut app,
        Change::Data {
            span: Span::new(0x1080, 4).unwrap(),
            element: BuiltinId::UInt32,
        },
    );
    app.edit_annotation(0x1004, note("old")).unwrap();
    app.edit_annotation(0x1008, note("later")).unwrap();
    app.undo(&context);
    let mut session = app.session.clone().unwrap();
    import(&mut app, session.clone());
    assert!(app.can_redo_edit());
    session.annotations.insert(0x1004, note("imported"));
    import(&mut app, session.clone());
    assert!(!app.can_redo_edit());
    assert_eq!(app.undo.len(), 3);
    assert_eq!(app.undo[1].address, 0x1040);
    session.annotations.entry(0x1040).or_default().label = "new_label".into();
    import(&mut app, session);
    assert_eq!(app.undo.len(), 2);
    assert_eq!(app.undo[0].address, 0x1000);
    assert_eq!(app.undo[1].address, 0x1080);
    assert!(app.can_undo_edit());
    let restored = app.undo[1]
        .listing
        .as_ref()
        .unwrap()
        .restore(app.info.clone().unwrap(), app.types.clone(), false)
        .unwrap();
    assert!(restored.types.store().memory_at(0x1080).is_none());
    assert!(!restored.functions.iter().any(|f| f.address == 0x1040));
    assert_eq!(
        app.session.unwrap().annotations[&0x1004].comment,
        "imported"
    );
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
    )
    .unwrap();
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
        apply_known_change(&mut app, change);
    }
    assert_eq!(app.undo.len(), 4);
    app.trim_type_history(false, 1);
    assert_eq!(app.undo.len(), 2);
    assert_eq!(app.undo.back().unwrap().address, 0x1084);
    app.trim_type_history(false, 0);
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
fn cancelling_local_preparation_keeps_unrelated_requests_and_limits_new_checks() {
    let mut app = keyboard_app();
    let context = egui::Context::default();
    app.pending = Some(Pending::new(
        7,
        Request::Graph { address: 0x1000 },
        std::time::Instant::now(),
        app.request_origin(),
        None,
    ));
    let (sender, result) = mpsc::sync_channel(1);
    let worker = Arc::new(AtomicBool::new(false));
    app.listing_edit.preparer = Arc::downgrade(&worker);
    app.listing_edit.preparing = Some(Preparation {
        binding: Binding::for_edit(&app),
        result,
    });
    app.cancel_listing_change();
    assert!(worker.load(Ordering::Acquire));
    assert_eq!(app.pending.as_ref().map(|p| p.id), Some(7));
    assert!(sender.send(Err("late reply".into())).is_err());
    app.listing_edit.reset();
    app.submit_listing_change(Change::Clear(Span::new(0x1080, 1).unwrap()), &context);
    assert!(!app.listing_edit.busy());
    assert!(app.status.contains("stopping"));
    assert!(app.undo.is_empty() && app.definitions.is_empty());
}

#[test]
fn confirming_an_existing_label_preserves_the_refresh_but_a_real_rename_expires_it() {
    let ctx = egui::Context::default();
    let mut app = keyboard_app();
    app.discovery_running = true;
    app.listing_edit.refresh = Some(Binding::new(&app));
    let address = 0x1000;
    for (name, current) in [("entry", true), ("new_label", false)] {
        app.inventory_synced = true;
        app.receive(
            Pending {
                id: 1,
                request: Request::Rename {
                    address,
                    name: name.into(),
                },
                started: std::time::Instant::now(),
                selection: app.selection_generation,
                revision: app.revision,
                byte_origin: (app.selected, app.tab),
                bytes: None,
                result: None,
            },
            Response::Renamed {
                address,
                name: name.into(),
            },
            &ctx,
        );
        assert!(!app.inventory_synced);
        assert_eq!(app.applied_names[&address], name);
        assert_eq!(app.listing_refresh_current(), current);
    }
}

#[test]
fn targeted_refresh_rejects_cancelled_or_obsolete_publications() {
    let ctx = egui::Context::default();
    for case in 0..6 {
        let mut app = keyboard_app();
        let info = app.info.clone().unwrap();
        let mut prepared = app
            .definitions
            .prepare(
                info.clone(),
                app.types.clone(),
                Change::Clear(Span::new(0x1080, 1).unwrap()),
                &[],
                std::iter::empty(),
                None,
            )
            .unwrap();
        let mut impact = crate::listing_edits::Impact::default();
        impact.graphs.insert(0x1000);
        prepared.prepare_refresh(&info, None, None, impact).unwrap();
        app.begin_listing_refresh(*prepared.refresh.take().unwrap(), false, &ctx);
        let previous = app.discovery_saved.clone().unwrap();
        assert!(app.listing_refresh_current());
        match case {
            0 => app.worker_epoch += 1,
            1 => app.revision += 1,
            2 => app.selection_generation += 1,
            3 => app.generation += 1,
            4 => app.source_epochs.bump_inventory(),
            _ => app.cancel_analysis(),
        }
        assert!(!app.listing_refresh_current());
        assert!(!app.discovery_running && app.discovery.is_none());
        assert!(Arc::ptr_eq(
            &previous,
            app.discovery_saved.as_ref().unwrap()
        ));
        assert!(app.undo.is_empty());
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
                .run_ui(egui::RawInput::default(), |_| {
                    app.type_manager_window(&context)
                })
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
                && app.type_manager.is_none()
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
    let data = info
        .sections
        .iter()
        .find(|s| s.name == ".data")
        .unwrap()
        .address;
    let table = data + 24;
    let original_graph = app.results.lookup(main, "").graph.unwrap().0;
    use crate::listing_edits::data::{ByteOrder, Encoding, Format, Formatted, Value};
    for (address, length, format, actual) in [
        (
            data + 4,
            8,
            Format::String {
                encoding: Encoding::Utf8,
                terminated: true,
            },
            6,
        ),
        (
            data + 12,
            12,
            Format::String {
                encoding: Encoding::Utf16Be,
                terminated: true,
            },
            8,
        ),
        (
            table,
            40,
            Format::Pointer {
                width: 8,
                order: ByteOrder::Little,
            },
            40,
        ),
    ] {
        let item = Formatted {
            span: Span::new(address, length).unwrap(),
            format,
        };
        let action = if address == table {
            Action::Pointer
        } else {
            Action::String
        };
        app.open_listing_dialog(app.listing_target(address, Some(length)), action);
        let revision = app.revision;
        app.submit_listing_change(Change::Formatted(item), &context);
        settle(&mut app);
        assert_eq!(app.revision, revision, "preview must not commit");
        assert_eq!(
            app.listing_edit
                .draft
                .as_ref()
                .unwrap()
                .preview_for(item)
                .unwrap()
                .span
                .length(),
            actual
        );
        apply(&mut app, Change::Formatted(item));
        assert_eq!(
            app.types.store().memory_at(address).unwrap().2 as u64,
            actual
        );
    }
    let Some((_, Value::String(text))) = app.manual_data.at(data + 13) else {
        panic!()
    };
    assert_eq!(text.text, "A😀");
    assert_eq!(
        app.manual_data.incoming(main),
        &[(main, table), (main, table + 16)]
    );
    assert_eq!(app.pointer_destination(table + 24), None);
    assert_eq!(app.pointer_destination(table + 32), None);
    let unchanged = app.results.lookup(main, "").graph.unwrap().0;
    assert!(Arc::ptr_eq(&original_graph, &unchanged));
    app.undo(&context);
    settle(&mut app);
    assert!(app.manual_data.incoming(main).is_empty());
    assert!(app.types.store().memory_at(table).is_none());
    app.redo(&context);
    settle(&mut app);
    assert_eq!(app.manual_data.incoming(main).len(), 2);
    assert!(app.redo.is_empty());
    app.follow_manual_pointer(table + 8, &context);
    settle(&mut app);
    assert_eq!(app.selected, Some(main + 16));
    app.history_step(false, &context);
    settle(&mut app);
    assert_eq!(app.selected, Some(table));
    // One chronology spans type records and the listing objects that use
    // them. Exercise the same modal checks as the global history shortcuts.
    use crate::type_store::{Kind, Ty, TypeRecord, TypeRef};
    let abi = crate::project::type_abi(app.info.as_ref().unwrap()).unwrap();
    let (word, _) = app
        .types
        .commit(abi, |types| {
            types.insert(TypeRecord::new(
                "SampleWord",
                Kind::typedef(Ty::builtin(BuiltinId::UInt16)),
            ))
        })
        .unwrap();
    app.record_edit(Edit {
        types: app.types.step(false).cloned(),
        ..Default::default()
    });
    apply(
        &mut app,
        Change::Array {
            span: Span::new(data + 64, 12).unwrap(),
            element: TypeRef::User(word),
            dimensions: vec![3, 2],
        },
    );
    assert!(!app.manager_history_allowed(false));
    app.undo(&context);
    settle(&mut app);
    assert!(app.types.store().memory_at(data + 64).is_none());
    assert!(app.manager_history_allowed(false));
    app.undo(&context);
    settle(&mut app);
    assert!(app.types.store().get(word).is_none(), "{}", app.status);
    app.redo(&context);
    settle(&mut app);
    assert!(app.types.store().get(word).is_some(), "{}", app.status);
    assert!(!app.manager_history_allowed(true));
    app.redo(&context);
    settle(&mut app);
    assert_eq!(
        app.types.store().memory_at(data + 72),
        Some((data + 64, &Ty::array(Ty::array(Ty::user(word), 2), 3), 12))
    );
    app.undo(&context);
    settle(&mut app);
    assert!(app.can_redo_edit());
    apply(
        &mut app,
        Change::Array {
            span: Span::new(data + 64, 12).unwrap(),
            element: crate::type_store::TypeRef::Builtin(BuiltinId::UInt16),
            dimensions: vec![2, 3],
        },
    );
    assert!(!app.can_redo_edit() && !app.types.can_redo());
    app.edit_annotation(
        first,
        Annotation {
            label: "answer".into(),
            comment: "analyst note".into(),
            decoded: vec![],
            ..Default::default()
        },
    )
    .unwrap();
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
    // Reopening deserializes a new lease. Creating a function in that
    // project must preserve its own independent copy of the entry graph.
    let reopened_graph = app.results.lookup(main, "").graph.unwrap().0;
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
    let targeted = app.discovery_saved.as_ref().expect("automatic refresh");
    assert!(targeted.report.partial);
    assert_eq!(
        targeted.done,
        vec![first],
        "{}; {:?}",
        app.status,
        app.discovery_summary
    );
    assert!(Arc::ptr_eq(
        &reopened_graph,
        &app.results.lookup(main, "").graph.unwrap().0
    ));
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
    assert!(app.can_redo_edit());
    // A rejected transaction must leave both stacks intact.
    let revision = app.revision;
    app.submit_listing_change(
        Change::Array {
            span: Span::new(second, 4).unwrap(),
            element: crate::type_store::TypeRef::Builtin(BuiltinId::UInt32),
            dimensions: vec![2, 2],
        },
        &context,
    );
    settle(&mut app);
    assert_eq!(revision, app.revision);
    assert!(app.can_redo_edit());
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
    assert!(!app.can_redo_edit());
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
    let partial = app
        .discovery_saved
        .as_ref()
        .expect("affected caller refresh");
    partial.validate(app.info.as_ref().unwrap()).unwrap();
    assert!(
        partial
            .report
            .references
            .iter()
            .any(|r| r.caller == main && r.target == main + 16)
    );
    assert_eq!(
        partial.status(main + 16),
        Some(crate::discovery::Status::Failed)
    );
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
    let external = dir.path().join("external.grproj");
    app.project_path = Some(external.clone());
    app.embed_binary = false;
    app.save_project(false, &context);
    settle(&mut app);
    assert!(!app.dirty() && external.is_file(), "{}", app.status);
    app.project_path = Some(dir.path().join("edit.grproj"));
    app.embed_binary = true;
    app.save_project(false, &context);
    settle(&mut app);
    assert!(!app.dirty(), "{}", app.status);
    let path = app.project_path.clone().unwrap();
    let digest = app.definitions.digest().to_owned();
    app.clear_binary();
    // A same-length replacement with a different byte must fail before any
    // saved listing, pointer or cache is adopted.
    let other = dir.path().join("different-image");
    let mut changed = original.clone();
    *changed.last_mut().unwrap() ^= 1;
    std::fs::write(&other, changed).unwrap();
    app.open_project(external.clone(), &context);
    app.file_dialogs.select_project_binary_for_test(other);
    wait_until_idle(&mut app);
    assert!(app.info.is_none() && app.client.is_none() && app.definitions.is_empty());
    assert!(app.manual_data.incoming(main).is_empty());
    app.open_project(external, &context);
    app.file_dialogs
        .select_project_binary_for_test(binary.clone());
    settle(&mut app);
    assert!(!app.embed_binary && app.saved_references && app.saved_analysis);
    assert_eq!(app.definitions.digest(), digest);
    assert_eq!(app.pointer_destination(table + 8), Some(main + 16));
    assert_eq!(app.manual_data.incoming(main).len(), 2);
    assert_eq!(app.view().unwrap().address, first);
    assert!(app.undo.is_empty() && app.redo.is_empty());
    app.clear_binary();
    app.open_project(path.clone(), &context);
    settle(&mut app);
    assert_eq!(app.definitions.digest(), digest);
    assert_eq!(app.pointer_destination(table + 8), Some(main + 16));
    assert_eq!(app.manual_data.incoming(main).len(), 2);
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
    let query =
        |api: &mut Analyzer, command| serde_json::to_value(api.execute(command).unwrap()).unwrap();
    let string = query(&mut analyzer, ApiCommand::Data { address: data + 5 });
    assert_eq!(string["definition"]["preview"], "café");
    let pointer = query(
        &mut analyzer,
        ApiCommand::Data {
            address: table + 10,
        },
    );
    assert_eq!(pointer["definition"]["pointer"]["source"], table + 8);
    assert_eq!(pointer["definition"]["pointer"]["value"], main + 16);
    let incoming = query(
        &mut analyzer,
        ApiCommand::Xrefs {
            address: main,
            direction: crate::headless::queries::XrefDirection::To,
            cursor: None,
            limit: None,
        },
    );
    assert_eq!(
        incoming["references"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["kind"] == "pointer")
            .count(),
        2
    );
    let outgoing = query(
        &mut analyzer,
        ApiCommand::Xrefs {
            address: table + 8,
            direction: crate::headless::queries::XrefDirection::From,
            cursor: None,
            limit: None,
        },
    );
    assert_eq!(outgoing["references"][0]["target"], main + 16);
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

    roundtrip::headless_edits(&binary, dir.path(), main, data);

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
