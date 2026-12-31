//! User-requested work must survive publishing a new type snapshot.
use super::{Item, draft::Change};
use crate::{
    app::{
        AnalysisStep, DesktopApp, Edit, Pending, Request, Response, Tab,
        tests::{keyboard_app, semantic_app},
    },
    model::SectionInfo,
    type_store::{Abi, BuiltinId, Ty},
};
use eframe::egui;
use std::time::Instant;

fn pending(app: &DesktopApp, request: Request) -> Pending {
    Pending {
        id: 1,
        request,
        started: Instant::now(),
        selection: app.selection_generation,
        revision: app.revision,
        byte_origin: (app.selected, app.tab),
        bytes: None,
        result: None,
    }
}

// A manager Undo must refer to the most recent project edit. Seed both
// stacks just as the manager does when the initial assignment is accepted.
fn assign_memory(app: &mut DesktopApp, ty: Ty) {
    app.types
        .commit(Abi::X64Gcc, |edit| edit.set_memory_type(0x2000, Some(ty)))
        .unwrap();
    app.record_edit(Edit {
        types: app.types.step(false).cloned(),
        ..Default::default()
    });
}

#[test]
fn clearing_last_assignment_requeues_an_interrupted_auto_scan_once() {
    let ctx = egui::Context::default();
    crate::theme::install(&ctx);
    for step in [AnalysisStep::Strings, AnalysisStep::Crypto] {
        let mut app = keyboard_app();
        app.info.as_mut().unwrap().sections.push(SectionInfo {
            arm_mode: None,
            name: ".bss".into(),
            address: 0x2000,
            file_offset: 256,
            file_size: 0,
            size: 16,
            executable: false,
        });
        assign_memory(&mut app, Ty::builtin(BuiltinId::UInt32));
        app.analysis_options.strings = step == AnalysisStep::Strings;
        app.analysis_options.crypto = step == AnalysisStep::Crypto;
        app.analysis_options.functions = true;
        app.start_auto_analysis();
        app.pump_analysis(&ctx);
        assert!(app.automatic(step));
        let request = match step {
            AnalysisStep::Strings => app.string_request(),
            AnalysisStep::Crypto => Request::Crypto,
            AnalysisStep::Functions => unreachable!(),
        };
        app.pending = Some(pending(&app, request));

        // Publish through the real modal. Undo removes the only assignment,
        // which requires replacing the worker even with no types to replay.
        app.begin_type_manager();
        let manager = app.type_manager.as_mut().unwrap();
        manager.checks.ready = Some(
            Change::Undo(Item::ROOT)
                .prepare(manager.types.clone(), manager.abi)
                .unwrap(),
        );
        manager.checks.apply();
        let mut output = ctx.run_ui(Default::default(), |_| app.type_manager_window(&ctx));
        output.textures_delta.clear();
        assert!(!app.types.store().has_assignments());
        assert!(app.dirty());

        // The fixture has no client, so model the transport teardown here.
        app.stop_worker_inner();
        let plan = app.analysis_plan.as_ref().unwrap();
        assert_eq!(plan.current, None);
        assert_eq!(plan.steps, [step, AnalysisStep::Functions]);
        app.pump_analysis(&ctx);
        assert!(app.automatic(step));
        assert_eq!(
            app.analysis_plan.as_ref().unwrap().steps,
            [AnalysisStep::Functions]
        );
    }
}

#[test]
fn undo_and_redo_keep_the_selected_array_element_address() {
    use crate::app::program_listing::ListingScope;
    use crate::program_listing::{Rank, Row};

    let ctx = egui::Context::default();
    crate::theme::install(&ctx);
    for file_size in [16, 0] {
        let mut app = keyboard_app();
        let info = app.info.as_mut().unwrap();
        info.sections.push(SectionInfo {
            arm_mode: None,
            name: ".data".into(),
            address: 0x2000,
            file_offset: 256,
            file_size,
            size: 16,
            executable: false,
        });
        info.file_len += file_size;
        assign_memory(&mut app, Ty::array(Ty::builtin(BuiltinId::UInt16), 4));
        app.set_listing_scope(ListingScope::Program);
        assert!(app.land_in_listing(0x2000, 1, Some(Rank::Body), false, &ctx));
        let cursor = |app: &DesktopApp| app.program_cursor(&app.program_layout().unwrap()).unwrap();
        app.toggle_program_row(cursor(&app));
        assert!(app.land_in_listing(0x2002, 1, Some(Rank::Body), false, &ctx));
        assert_eq!(
            app.program.anchor, None,
            "the member already has its own row"
        );
        let history = app.history.clone();

        app.begin_type_manager();
        for change in [Change::Undo(Item::ROOT), Change::Redo(Item::ROOT)] {
            let manager = app.type_manager.as_mut().unwrap();
            manager.checks.ready =
                Some(change.prepare(manager.types.clone(), manager.abi).unwrap());
            manager.checks.apply();
            let mut output = ctx.run_ui(Default::default(), |_| app.type_manager_window(&ctx));
            output.textures_delta.clear();
            assert_eq!(app.program_memory_address(), Some(0x2002));
            assert!(app.program.members.is_empty());
            assert_eq!(app.history, history);
        }
        assert_eq!(
            cursor(&app),
            Row::Typed {
                start: 0x2002,
                end: 0x2008,
                base: 0x2000,
            }
        );
    }
}

#[test]
fn queued_graph_keeps_its_selection_until_the_view_is_adopted() {
    let ctx = egui::Context::default();
    let mut app = semantic_app();
    let view = app.view().unwrap().clone();
    app.pending = Some(pending(&app, Request::SymbolNames { cursor: 0 }));
    app.refresh_function(&ctx);
    assert!(app.view().is_none());
    app.begin_type_manager();
    assert!(app.type_manager.is_none());

    let queued = app.queue.pop_front().unwrap();
    assert!(matches!(queued.request, Request::Graph { address: 0x1000 }));
    app.pending = Some(pending(&app, queued.request));
    app.begin_type_manager();
    assert!(app.type_manager.is_none());
    let graph = app.pending.take().unwrap();
    app.receive(graph, Response::Graph { view }, &ctx);
    app.settle_graph();
    assert_eq!(app.view().unwrap().address, 0x1000);
    assert_eq!(app.selected, Some(0x1000));
    app.begin_type_manager();
    assert!(app.type_manager.is_some());
}

#[test]
fn manual_decompile_blocks_type_edits_while_queued_and_in_flight() {
    let ctx = egui::Context::default();
    let mut app = semantic_app();
    app.auto_decompile = false;
    app.pending = Some(pending(&app, Request::SymbolNames { cursor: 0 }));
    app.refresh_decompilation(&ctx);
    assert!(app.code.is_none());
    app.begin_type_manager();
    assert!(app.type_manager.is_none());

    let queued = app.queue.pop_front().unwrap();
    assert!(matches!(
        queued.request,
        Request::Decompile { address: 0x1000 }
    ));
    app.pending = Some(pending(&app, queued.request));
    app.begin_type_manager();
    assert!(app.type_manager.is_none());
    let decompile = app.pending.take().unwrap();
    let text = "int entry() { return 42; }";
    app.receive(
        decompile,
        Response::Decompiled {
            address: 0x1000,
            text: text.into(),
            mappings: Vec::new(),
            semantics: Default::default(),
        },
        &ctx,
    );
    assert_eq!(app.decompiled(), text);
    assert!(app.tab == Tab::Listing);
    app.begin_type_manager();
    assert!(app.type_manager.is_some());
}

#[test]
fn manual_type_refresh_survives_inventory_rebinding_once_unless_superseded() {
    use crate::{
        app::{Opening, tests::show_code},
        function_results::Invalidation,
        model::CodeMapping,
        semantic::{GlobalToken, SemanticInfo},
    };
    use std::time::Duration;

    for finish in ["apply", "navigate", "cancel"] {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut app = semantic_app();
        app.auto_decompile = false;
        let view = app.view().unwrap().clone();
        app.info.as_mut().unwrap().sections.push(SectionInfo {
            arm_mode: None,
            name: ".bss".into(),
            address: 0x2000,
            file_offset: 256,
            file_size: 0,
            size: 16,
            executable: false,
        });
        app.results.open(&"a".repeat(64), &[]);
        show_code(
            &mut app,
            "return state;",
            vec![CodeMapping {
                start: 7,
                end: 12,
                addresses: vec![0x1004],
            }],
            SemanticInfo {
                globals: vec![GlobalToken {
                    start: 7,
                    end: 12,
                    address: 0x2000,
                }],
                ..Default::default()
            },
        );
        app.select_decompiled_byte(9);
        app.apply_selected_type();
        app.update_result_inputs(Invalidation::Inventory);
        app.poll_worker(&ctx);
        assert!(
            app.results.preparing(),
            "the editor holds its source render"
        );
        app.type_manager.as_mut().unwrap().checks.apply();
        let deadline = Instant::now() + Duration::from_secs(10);
        while app.type_manager.is_some() {
            assert!(Instant::now() < deadline, "{}", app.status);
            let mut out = ctx.run_ui(Default::default(), |_| app.type_manager_window(&ctx));
            out.textures_delta.clear();
            std::thread::yield_now();
        }
        assert!(app.types.store().memory_types().contains_key(&0x2000));
        // Model the same re-open as a live worker. Inventory publication
        // replaces its Decompile follow-up with a fresh Graph request.
        let follow = app.queue.pop_front().unwrap();
        assert!(matches!(
            follow.request,
            Request::Decompile { address: 0x1000 }
        ));
        app.opening = Some(Opening {
            inspected: None,
            path: "fixture".into(),
            preserve: true,
            revision: app.revision,
            follow: Some(follow),
            follow_origin: app.request_origin(),
        });
        while app.results.preparing() {
            assert!(Instant::now() < deadline);
            app.poll_worker(&ctx);
            std::thread::yield_now();
        }
        assert_eq!(app.selected, Some(0x1004));
        if finish == "navigate" {
            // Even returning to the same function is a new selection.
            app.navigate(0x1040, true, &ctx);
            app.navigate(0x1000, true, &ctx);
        }
        let request = app.opening.take().unwrap().follow.unwrap().request;
        assert!(matches!(request, Request::Graph { address: 0x1000 }));
        app.receive(pending(&app, request), Response::Graph { view }, &ctx);
        if finish == "cancel" {
            app.stop_worker();
        }
        app.settle_graph();
        assert!(!app.auto_decompile);
        if finish == "apply" {
            assert_eq!(app.selected, Some(0x1004));
            let request = app.queue.pop_front().unwrap().request;
            assert!(matches!(request, Request::Decompile { address: 0x1000 }));
            app.receive(
                pending(&app, request),
                Response::Decompiled {
                    address: 0x1000,
                    text: "return typed_state;".into(),
                    mappings: vec![],
                    semantics: Default::default(),
                },
                &ctx,
            );
            assert_eq!(app.decompiled(), "return typed_state;");
        }
        assert!(
            app.queue.is_empty() && app.pending_type_refresh.is_none(),
            "{finish}"
        );
    }
}
