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
    let point = text_position(&frame, label, 2);
    render(app, pointer_events(point));
}

#[test]
fn table_bytes_keep_the_callers_history_and_only_land_on_verified_data() {
    let context = egui::Context::default();
    theme::install(&context);
    let mut app = semantic_app();
    let info = app.info.as_mut().unwrap();
    info.sections.push(SectionInfo {
        name: ".data.rel.ro".into(),
        address: 0x2000,
        size: 0x200,
        file_size: 0x200,
        file_offset: 256,
        executable: false,
    });
    info.file_len += 0x200;
    let report = ClassReport {
        abi: TableAbi::Itanium,
        tables: vec![VirtualTable {
            address: 0x2040,
            rtti: 0x2080,
            name: "sample::Meter".into(),
            subobject_offset: 0,
            base_table: None,
            end: 2,
        }],
        methods: vec![0x1000, 0x1040],
        truncated: false,
    };
    report.validate(info).unwrap();
    app.decompiler_evidence.receive(app.generation, report);
    app.toggle_decompiler_evidence();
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
