use super::*;
use crate::app::tests::{key_event, keyboard_app};
use eframe::egui::{Event, Key, Modifiers};

fn program(name: &str, comment: &str) -> DesktopApp {
    let mut app = keyboard_app();
    app.info.as_mut().unwrap().path = name.into();
    app.binary_path = Some(name.into());
    app.function_filter = name.into();
    app.edit_annotation(
        0x1000,
        Annotation {
            comment: comment.into(),
            ..Default::default()
        },
    );
    app
}

fn frame(app: &mut DesktopApp, ctx: &egui::Context, events: Vec<Event>) {
    let _ = ctx.run_ui(
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1350., 800.),
            )),
            events,
            ..Default::default()
        },
        |ui| app.draw(ui),
    );
}

fn key(key: Key) -> Vec<Event> {
    let down = key_event(key, Modifiers::CTRL);
    let mut up = down.clone();
    if let Event::Key { pressed, .. } = &mut up {
        *pressed = false;
    }
    vec![down, up]
}

#[test]
fn keyboard_switch_preserves_annotations_history_undo_and_widget_memory_at_identical_addresses() {
    let ctx = egui::Context::default();
    theme::install(&ctx);
    let mut app = program("one.exe", "one");
    app.record_location(0x1000, 0x1000);
    app.record_location(0x1040, 0x1040);
    app.selected = Some(0x1040);
    app.tab = Tab::Strings;
    let widget = egui::Id::unique("shared-test-editor");
    ctx.data_mut(|data| data.insert_temp(widget, 22u64));
    app.exchange(Parked::new(1, program("two.exe", "two")), false, &ctx);
    assert!(ctx.data(|data| data.get_temp::<u64>(widget)).is_none());
    assert!(app.history.is_empty());
    assert_eq!(app.selected, Some(0x1000));
    assert_eq!(app.tab, Tab::Listing);
    app.undo(&ctx);
    assert!(app.session.as_ref().unwrap().annotations.is_empty());
    frame(&mut app, &ctx, key(Key::PageUp));
    assert_eq!(app.workspace.active, 0);
    assert_eq!(app.function_filter, "one.exe");
    assert_eq!(app.selected, Some(0x1040));
    assert_eq!(app.tab, Tab::Strings);
    assert_eq!(app.history_index, 1);
    assert_eq!(
        app.session.as_ref().unwrap().annotations[&0x1000].comment,
        "one"
    );
    assert_eq!(ctx.data(|data| data.get_temp::<u64>(widget)), Some(22));
    frame(&mut app, &ctx, key(Key::PageDown));
    assert_eq!(app.workspace.active, 1);
    assert_eq!(app.function_filter, "two.exe");
    assert!(app.session.as_ref().unwrap().annotations.is_empty());
    assert!(app.undo.is_empty());
    assert!(
        app.workspace
            .parked
            .iter()
            .all(|p| p.program.client.is_none() && !p.program.multiple_programs())
    );
}

#[test]
fn quitting_reviews_each_dirty_program_and_cancel_keeps_every_edit() {
    let ctx = egui::Context::default();
    let mut app = program("a", "a");
    app.exchange(Parked::new(1, program("b", "b")), false, &ctx);
    app.exchange(Parked::new(2, program("c", "c")), false, &ctx);
    app.request_intent(Intent::Quit, &ctx);
    assert!(matches!(app.intent.take(), Some(Intent::Quit)));
    app.execute_intent(Intent::Quit, &ctx);
    assert!(matches!(app.intent, Some(Intent::Quit)));
    assert_ne!(app.workspace.active, 2);
    assert!(!app.quit_confirmed);
    app.cancel_intent();
    assert_eq!(app.workspace.parked.len(), 2);
    assert!(app.dirty() && app.workspace.parked.iter().all(|p| p.program.dirty()));
    app.request_intent(Intent::Quit, &ctx);
    let mut asked = vec![];
    for _ in 0..3 {
        assert!(matches!(app.intent.take(), Some(Intent::Quit)));
        asked.push(app.workspace.active);
        app.execute_intent(Intent::Quit, &ctx);
    }
    asked.sort_unstable();
    assert_eq!(asked, vec![0, 1, 2]);
    assert!(app.quit_confirmed);
}

#[test]
fn close_prompts_only_for_active_edits_and_open_failure_falls_back() {
    let ctx = egui::Context::default();
    let mut app = program("first", "keep");
    app.workspace.fallback = Some(0);
    app.exchange(Parked::new(1, DesktopApp::empty(None)), false, &ctx);
    app.status = "invalid fixture".into();
    app.settle_program_open(&ctx);
    assert_eq!(app.status, "invalid fixture");
    assert_eq!(app.program_label(), "first");
    assert!(app.dirty());
    assert!(!app.multiple_programs());
    app.exchange(Parked::new(2, program("second", "remove")), false, &ctx);
    app.request_intent(Intent::Close, &ctx);
    assert!(matches!(app.intent.take(), Some(Intent::Close)));
    app.execute_intent(Intent::Close, &ctx);
    assert_eq!(app.program_label(), "first");
    assert!(app.dirty());
    assert_eq!(app.session.unwrap().annotations[&0x1000].comment, "keep");
}

#[test]
fn program_limit_and_busy_guards_apply_to_shortcuts_and_open_requests() {
    let ctx = egui::Context::default();
    let mut app = program("one", "one");
    for id in 1..MAX_PROGRAMS {
        app.exchange(
            Parked::new(id as u64, program("next", "other")),
            false,
            &ctx,
        );
    }
    app.open_program("fifth.exe".into(), false, &ctx);
    assert_eq!(app.status, LIMIT);
    assert_eq!(app.workspace.parked.len(), MAX_PROGRAMS - 1);
    let active = app.workspace.active;
    app.begin_go_to();
    app.cycle_program(true, &ctx);
    assert_eq!(app.workspace.active, active);
    app.browser_dialog = None;
    let (_sender, rx) = mpsc::sync_channel(1);
    app.file_job = Some(rx);
    frame(&mut app, &ctx, key(Key::PageUp));
    frame(&mut app, &ctx, key(Key::W));
    assert_eq!(app.workspace.active, active);
    assert!(app.intent.is_none());
}

#[test]
fn inactive_source_and_its_alias_cannot_be_overwritten_by_a_different_tab() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("original.exe");
    let alias = dir.path().join("other.grproj");
    std::fs::write(&input, b"original input").unwrap();
    std::fs::hard_link(&input, &alias).unwrap();
    let mut app = program("original.exe", "first");
    app.binary_protection = Some(BinaryProtection::open(&input).unwrap());
    app.exchange(
        Parked::new(1, program("second.exe", "second")),
        false,
        &egui::Context::default(),
    );
    let guards = app.other_tab_guards().resolve().unwrap();
    assert!(guards.check(&alias).is_err());
    assert_eq!(std::fs::read(input).unwrap(), b"original input");
}
