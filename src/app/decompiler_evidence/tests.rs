use super::*;
use crate::{
    app::tests::{pointer_events, semantic_app, show_view, text_position},
    class_tables::VirtualTable,
    linkage_ui::Place,
};

fn click(app: &mut DesktopApp, context: &egui::Context, label: &str) {
    let render = |app: &mut DesktopApp, events| {
        let mut frame = context.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(850.0, 550.0),
                )),
                events,
                ..Default::default()
            },
            |ui| app.show_decompiler_evidence(ui),
        );
        frame.textures_delta.clear();
        frame
    };
    let frame = render(app, Vec::new());
    let byte = label.char_indices().nth(2).map_or(0, |(byte, _)| byte);
    let point = text_position(&frame, label, byte);
    render(app, pointer_events(point));
}

fn table_app(methods: Vec<u64>, rtti: u64, size: u64) -> DesktopApp {
    let mut app = semantic_app();
    let info = app.info.as_mut().unwrap();
    info.sections.push(SectionInfo {
        arm_mode: None,
        name: ".data.rel.ro".into(),
        address: 0x2000,
        size,
        file_size: size,
        file_offset: 256,
        executable: false,
    });
    info.file_len += size;
    let report = ClassReport {
        abi: TableAbi::Itanium,
        tables: vec![VirtualTable {
            address: 0x2040,
            rtti,
            name: "sample::Meter".into(),
            subobject_offset: 0,
            base_table: None,
            end: methods.len(),
        }],
        methods,
        truncated: false,
    };
    report.validate(info).unwrap();
    app.decompiler_evidence.receive(app.generation, report);
    app.toggle_decompiler_evidence();
    app
}

#[test]
fn table_bytes_keep_the_callers_history_and_only_land_on_verified_data() {
    let context = egui::Context::default();
    theme::install(&context);
    let mut app = table_app(vec![0x1000, 0x1040], 0x2080, 0x200);
    app.select_instruction(0x1004);
    app.pin_decompiler();
    let generation = app.selection_generation;
    click(&mut app, &context, "C++ tables");
    click(&mut app, &context, "sample::Meter");
    click(&mut app, &context, "+0x8");
    assert!(app.program_scope() && app.tab == Tab::Listing);
    assert_eq!(app.selected, Some(0x2048));
    assert_eq!(app.history[0], Place::Code(0x1004));
    assert!(matches!(
        app.history[1],
        Place::Listing {
            address: 0x2048,
            ..
        }
    ));
    assert_eq!(app.selection_generation, generation);
    assert!(app.semantic.ranges.is_empty() && app.can_unpin_decompiler());
    click(&mut app, &context, "RTTI 0x2080");
    assert_eq!(app.selected, Some(0x2080));
    app.history_step(false, &context);
    assert_eq!(app.selected, Some(0x2048));
    app.history_step(false, &context);
    assert_eq!(app.selected, Some(0x1004));
    assert!(!app.semantic.ranges.is_empty());
    app.history_step(true, &context);
    assert_eq!(app.selected, Some(0x2048));
    app.inspect_table_bytes(0x1008, 8, &context);
    app.inspect_table_bytes(0x21fc, 8, &context);
    assert_eq!(app.selected, Some(0x2048));
    assert_eq!(app.history.len(), 3);
}

#[test]
fn a_linked_call_reveals_its_exact_slot_even_when_all_methods_share_the_same_target() {
    let context = egui::Context::default();
    theme::install(&context);
    let mut app = table_app(vec![0x1040; 120], 0x2500, 0x600);
    let mut graph = app.view().unwrap().clone();
    graph.calls.push(CallSite {
        address: 0x1008,
        target: None,
        inferred: Some(IndirectTarget {
            target: 0x1040,
            pointer_slot: Some(0x2348),
        }),
        no_return: None,
    });
    show_view(&mut app, graph);
    app.select_instruction(0x1008);
    click(&mut app, &context, "Slot 97");
    assert_eq!(app.decompiler_evidence.selected, Some(0));
    assert_eq!(app.decompiler_evidence.slot, Some(97));
    click(&mut app, &context, "+0x308");
    assert_eq!(app.selected, Some(0x2348));
    assert!(!app.decompiler_evidence.reveal_slot);
    app.history_step(false, &context);
    assert_eq!(app.selected, Some(0x1008));
    click(&mut app, &context, "‹ Tables");
    assert_eq!(app.decompiler_evidence.slot, None);
}

#[test]
#[cfg(feature = "capture")]
fn completion_of_a_decompiler_capture_cannot_close_a_changed_project() {
    let context = egui::Context::default();
    let mut app = semantic_app();
    let key = app.fixture_key(crate::capture::Fixture::Decompiler);
    let event = |view| FileEvent::FixtureCaptured {
        key: crate::capture::FixtureKey { view, ..key },
        result: Ok(()),
    };
    let checked = app.capture_binding();
    use crate::capture::ViewBinding;
    for stale in [
        ViewBinding {
            generation: checked.generation.wrapping_sub(1),
            ..checked
        },
        ViewBinding {
            selection: checked.selection.wrapping_sub(1),
            ..checked
        },
        ViewBinding {
            pc: Some(0x1008),
            ..checked
        },
        ViewBinding {
            revision: checked.revision.wrapping_sub(1),
            ..checked
        },
        ViewBinding {
            result_revision: checked.result_revision.wrapping_sub(1),
            ..checked
        },
    ] {
        app.apply_file_event(event(stale), &context);
        assert!(app.info.is_some() && !app.quit_confirmed);
    }
    app.revision = app.saved_revision.wrapping_add(1);
    app.apply_file_event(event(app.capture_binding()), &context);
    assert!(app.info.is_some() && !app.quit_confirmed);
    app.revision = app.saved_revision;
    app.apply_file_event(event(checked), &context);
    assert!(app.info.is_none() && app.quit_confirmed);
}

#[test]
fn evidence_link_rechecks_the_site_and_leaves_history_at_the_call() {
    let context = egui::Context::default();
    theme::install(&context);
    let mut app = semantic_app();
    app.toggle_decompiler_evidence();
    let mut graph = app.view().unwrap().clone();
    let hint = IndirectTarget {
        target: 0x1040,
        pointer_slot: None,
    };
    graph.calls.push(CallSite {
        address: 0x1008,
        target: None,
        inferred: Some(hint),
        no_return: None,
    });
    show_view(&mut app, graph);
    app.select_instruction(0x1004);
    app.follow_decompiler_hint(0x1004, hint, &context);
    app.follow_decompiler_hint(
        0x1008,
        IndirectTarget {
            target: 0x1000,
            ..hint
        },
        &context,
    );
    assert_eq!(app.selected, Some(0x1004));
    click(&mut app, &context, "? next");
    assert_eq!(app.history, [Place::Code(0x1008), Place::Code(0x1040)]);
    assert!(app.semantic.mappings.is_empty());
    app.history_step(false, &context);
    assert_eq!(app.selected, Some(0x1008));
    assert_eq!(app.result_scope, Some(0x1000));
}
