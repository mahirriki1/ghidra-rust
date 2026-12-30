//! Independent versions of the original ARM64 PE. Only the worker opens
//! their headers. The two exact differences are part of fixture construction.
use super::*;
use crate::app::tests::{pointer_events, rendered_text, test_ui};
use crate::architecture::fixtures;
use crate::linkage_ui::{Status, Table};

fn versions() -> ([Vec<u8>; 2], u64) {
    let (mut one, base) = fixtures::arm64_pe_metadata();
    // Retain the four named exports of the base PE alongside the IAT.
    let (named, _) = fixtures::pe();
    one[0x108..0x110].copy_from_slice(&named[0x108..0x110]);
    let mut two = one.clone();
    // Same imported name with a different owning library. The second
    // named export now points at fixture_metadata_only in arm64-pe.S.
    two[0x880..0x88b].copy_from_slice(b"version.dll");
    two[0x444..0x448].copy_from_slice(&0x1080_u32.to_le_bytes());
    ([one, two], base)
}

fn wait_for_declarations(app: &mut DesktopApp, ctx: &egui::Context) {
    let deadline = Instant::now() + DEADLINE;
    loop {
        app.analyze_prompt = None;
        app.poll_graph_preparation(ctx);
        app.poll_worker(ctx);
        app.settle_program_open(ctx);
        app.resume_program(ctx);
        if matches!(app.linkage.status(), Status::Ready)
            && app.program_switchable().is_ok()
            && app.pending.is_none()
            && app.queue.is_empty()
            && app.view().is_some()
        {
            return;
        }
        assert!(Instant::now() < deadline, "{}", app.status);
        std::thread::sleep(Duration::from_millis(3));
    }
}

fn click(dialog: &mut Comparison, app: &mut DesktopApp, ctx: &egui::Context, label: &str) {
    let mut draw = |events| {
        test_ui(
            ctx,
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1200., 850.),
                )),
                events,
                ..Default::default()
            },
            |_| dialog.show(app, ctx),
        )
    };
    draw(vec![]);
    let output = draw(vec![]);
    let point = output
        .shapes
        .iter()
        .rev()
        .find_map(|shape| match &shape.shape {
            egui::epaint::Shape::Text(t) if t.galley.text() == label => {
                let center = t.pos + 0.5 * t.galley.size();
                shape.clip_rect.contains(center).then_some(center)
            }
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing {label}: {:?}", rendered_text(&output)));
    draw(pointer_events(point));
}

#[test]
fn worker_verified_arm64_declarations_filter_and_navigate_using_their_own_table() {
    let ctx = egui::Context::default();
    theme::install(&ctx);
    ctx.all_styles_mut(|s| s.animation_time = 0.);
    let dir = tempfile::tempdir().unwrap();
    let mut app = DesktopApp::empty(None);
    let (files, base) = versions();
    let paths = [
        dir.path().join("previous.exe"),
        dir.path().join("updated.exe"),
    ];
    for ((path, bytes), offset) in paths.iter().zip(&files).zip([48, 0x80]) {
        fs::write(path, bytes).unwrap();
        app.open_program(path.clone(), false, &ctx);
        app.auto_decompile = false;
        wait_for_declarations(&mut app, &ctx);
        let table = app.linkage.prepared().unwrap().linkage();
        assert!(!table.partial(), "{:?}", table.gaps);
        assert_eq!(table.exports.len(), 4);
        assert_eq!(table.imports.len(), 1);
        // Cache each real view, then leave its selection on a different PC.
        // Navigation should use the verified declaration, not the current PC.
        app.navigate(base + offset, true, &ctx);
        wait_for_declarations(&mut app, &ctx);
        app.select_instruction(base + offset + 4);
        assert_eq!(app.selected, Some(base + offset + 4));
    }
    let mut dialog = Comparison {
        ids: [0, 1],
        open: true,
        ..Default::default()
    };
    dialog.start(&app).unwrap();
    let deadline = Instant::now() + DEADLINE;
    while dialog.busy() {
        dialog.advance(&app, &ctx);
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(3));
    }
    let Stage::Ready(report) = &dialog.stage else {
        panic!("{:?}", dialog.message)
    };
    let imports = report.declarations.view(Table::Imports).unwrap();
    let changed = imports.matching(true, "fixture_import");
    assert_eq!(changed.len(), 2);
    assert_eq!(imports.cells(changed[0])[1], "fixture.dll");
    assert_eq!(imports.cells(changed[1])[1], "version.dll");
    assert!(imports.detail(changed[0], 1).1.is_none());
    let exports = report.declarations.view(Table::Exports).unwrap();
    let moved = exports.matching(true, "");
    assert_eq!(moved.len(), 1);
    assert_eq!(exports.cells(moved[0])[0], "fixture_sum");
    assert_eq!(exports.cells(moved[0])[3], "Locations changed");
    let other_side = exports.detail(moved[0], 1).1.unwrap();
    // Keep a second Arc alive. Staleness must compare adopted identities
    // even while a previous table is still physically accessible.
    let prior = app.linkage.prepared().unwrap().shared_linkage();
    click(&mut dialog, &mut app, &ctx, "Imports");
    click(&mut dialog, &mut app, &ctx, "Go to right");
    assert!(
        dialog.open && app.workspace.active == 1,
        "no matching left-owned import on the right"
    );
    click(&mut dialog, &mut app, &ctx, "Exports");
    click(&mut dialog, &mut app, &ctx, "Differences only");
    click(&mut dialog, &mut app, &ctx, "Go to left");
    assert!(!dialog.open, "{:?}", dialog.message);
    wait_for_declarations(&mut app, &ctx);
    assert_eq!(app.workspace.active, 0);
    assert_eq!(app.selected, Some(base + 48));
    assert_eq!(app.view().unwrap().address, base + 48);
    dialog.follow(&mut app, 1, other_side, &ctx).unwrap();
    wait_for_declarations(&mut app, &ctx);
    assert_eq!(app.selected, Some(base + 0x80));
    assert_eq!(app.view().unwrap().address, base + 0x80);
    app.cycle_program(true, &ctx);
    assert_eq!(app.workspace.active, 0);
    app.workspace.parked[0].program.linkage.reset();
    assert!(dialog.follow(&mut app, 1, other_side, &ctx).is_err());
    assert_eq!(app.workspace.active, 0);
    dialog.advance(&app, &ctx);
    let Stage::Ready(report) = &dialog.stage else {
        panic!("file results should survive")
    };
    assert!(report.declarations.view(Table::Exports).is_err());
    assert!(report.changed > 0);
    drop(prior);
    app.finish_program_workers();
    for (path, bytes) in paths.iter().zip(files) {
        assert_eq!(fs::read(path).unwrap(), bytes);
    }
}
