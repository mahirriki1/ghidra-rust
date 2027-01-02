use super::*;
use crate::app::tests::{key_event, keyboard_app, pointer_events, test_ui, text_position};
use egui::Modifiers;

fn draw(app: &mut DesktopApp, ctx: &egui::Context, events: Vec<egui::Event>) -> egui::FullOutput {
    test_ui(
        ctx,
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1120., 760.),
            )),
            events,
            ..Default::default()
        },
        |ui| app.draw(ui),
    )
}
fn tap(key: Key, mods: Modifiers) -> Vec<egui::Event> {
    let down = key_event(key, mods);
    let mut up = down.clone();
    if let egui::Event::Key { pressed, .. } = &mut up {
        *pressed = false;
    }
    vec![down, up]
}
fn run(app: &mut DesktopApp, text: &str) {
    app.console.buffer().draft = text.into();
    app.submit_console(&egui::Context::default());
}
#[test]
fn dock_shortcut_completion_history_filter_and_address_click() {
    let ctx = egui::Context::default();
    theme::install(&ctx);
    let mut app = crate::app::tests::semantic_app();
    assert!(!app.console.open);
    draw(&mut app, &ctx, tap(Key::Backtick, Modifiers::CTRL));
    draw(&mut app, &ctx, vec![]);
    assert!(app.console.open);
    draw(&mut app, &ctx, vec![egui::Event::Text("functIons".into())]);
    draw(&mut app, &ctx, tap(Key::Tab, Modifiers::NONE));
    assert_eq!(app.console.buffer().draft, "functions");
    draw(&mut app, &ctx, tap(Key::Enter, Modifiers::NONE));
    draw(&mut app, &ctx, vec![]);
    draw(&mut app, &ctx, vec![egui::Event::Text("draft".into())]);
    draw(&mut app, &ctx, tap(Key::ArrowUp, Modifiers::NONE));
    assert_eq!(app.console.buffer().draft, "functions");
    draw(&mut app, &ctx, tap(Key::ArrowDown, Modifiers::NONE));
    assert_eq!(app.console.buffer().draft, "draft");
    draw(&mut app, &ctx, tap(Key::F, Modifiers::CTRL));
    draw(&mut app, &ctx, vec![egui::Event::Text("next".into())]);
    assert_eq!(app.console.buffer().query.as_deref(), Some("next"));
    assert_eq!(app.console.buffer().visible.len(), 1);
    let output = draw(&mut app, &ctx, vec![]);
    let point = text_position(&output, "00001040", 3);
    draw(&mut app, &ctx, pointer_events(point));
    assert_eq!(app.selected, Some(0x1040));
    assert_eq!(app.history.last().unwrap().address(), 0x1040);
    app.history_step(false, &ctx);
    assert_eq!(app.selected, Some(0x1000));
    app.console.focus = true;
    draw(&mut app, &ctx, vec![]);
    draw(&mut app, &ctx, tap(Key::Backtick, Modifiers::CTRL));
    assert!(!app.console.open);
}

#[test]
fn real_evidence_and_extension_activity_stay_separate_from_input() {
    let mut app = keyboard_app();
    app.set_call_index(Some(Arc::new(crate::call_analysis::CallIndex::new(
        CallAnalysis {
            references: vec![CallReference {
                caller: 0x1000,
                address: 0x1004,
                target: 0x1040,
            }],
            functions_examined: 1,
            ..Default::default()
        },
    ))));
    app.saved_references = true;
    run(&mut app, "calls");
    run(&mut app, "xrefs next");
    assert_eq!(
        app.console
            .buffer()
            .lines
            .iter()
            .filter(|l| l.search.contains("saved analysis"))
            .count(),
        2
    );
    let row = app.console.buffer().lines.back().unwrap();
    assert!(matches!(
        row.spans[0].link,
        Some(Link::Site {
            owner: 0x1000,
            address: 0x1004,
            ..
        })
    ));
    assert!(matches!(
        row.spans.last().unwrap().link,
        Some(Link::Mapped(0x1040))
    ));
    app.strings = vec![StringEntry {
        address: 0x1080,
        text: "goto next".into(),
        encoding: "ASCII".into(),
        length: None,
    }];
    run(&mut app, "strings NEXT");
    app.scan_console(&egui::Context::default());
    assert!(app.console.buffer().lines.back().unwrap().reuse.is_none());
    assert_eq!(app.selected, Some(0x1000));
    let ctx = egui::Context::default();
    app.execute_extension("@flow/callees", &ctx);
    let line = app.console.buffers[Mode::Output as usize]
        .lines
        .back()
        .unwrap();
    assert!(line.search.contains("next"));
    assert!(matches!(line.spans[0].link, Some(Link::Mapped(0x1040))));
    app.extensions.open = false;
    app.execute_extension("missing/action", &ctx);
    app.console_activity();
    let log = &app.console.buffers[Mode::Output as usize];
    assert_eq!(log.lines.back().unwrap().spans[0].color, theme::ERROR);
    app.extensions.open = false;
    app.console.select(Mode::Debug);
    run(&mut app, "step");
    assert!(
        app.console
            .buffer()
            .lines
            .back()
            .unwrap()
            .search
            .contains("disconnected")
            || !cfg!(target_arch = "x86_64")
    );
}

#[test]
fn limits_clearing_and_generation_guards() {
    let mut app = keyboard_app();
    for i in 0..SCROLLBACK + 1 {
        run(&mut app, &format!("invalid {i}"));
    }
    assert_eq!(app.console.buffer().lines.len(), SCROLLBACK);
    assert_eq!(app.console.buffer().history.len(), HISTORY);
    run(&mut app, "functions");
    run(&mut app, "clear");
    app.scan_console(&egui::Context::default());
    assert!(app.console.buffer().lines.is_empty());
    run(&mut app, "functions");
    app.revision += 1;
    app.scan_console(&egui::Context::default());
    assert!(
        app.console
            .buffer()
            .lines
            .back()
            .unwrap()
            .search
            .contains("changed")
    );
    app.console.program_changed();
    assert!(app.console.buffer().lines.is_empty());
    assert!(app.console.buffer().history.is_empty());
    assert!(!app.console.python.running());
}

#[test]
fn reviewed_interpreter_required_and_no_shell_fallback() {
    let mut app = keyboard_app();
    app.console.python.review();
    assert!(app.console.reviewing());
    assert!(!app.console.python.running());
    assert!(app.python_command("2+2".into()).is_err());
    app.console.python.review = None;
    run(&mut app, "!dir");
    assert!(
        app.console
            .buffer()
            .lines
            .back()
            .unwrap()
            .search
            .contains("unknown command")
    );
    assert!(
        app.native_command("decode 0xffff", &egui::Context::default())
            .is_err()
    );
    assert_ne!(app.tab, Tab::Decode);
}

#[test]
fn narrow_and_maximized_docks_keep_the_prompt_on_screen() {
    let mut app = keyboard_app();
    let ctx = egui::Context::default();
    theme::install(&ctx);
    app.console.toggle();
    for width in [320., 560., 1150.] {
        for max in [false, true, false] {
            app.console.maximized = max;
            let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(width, 570.));
            let output = test_ui(
                &ctx,
                egui::RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                },
                |ui| {
                    assert_eq!(app.console_panel(ui), max);
                },
            );
            let p = text_position(&output, "Type a command", 1);
            assert!(screen.contains(p), "{width} {max} {p:?}");
        }
    }
}

#[test]
fn legacy_binding_and_trust_dialog_own_their_input() {
    let legacy: Vec<commands::Override> =
        serde_json::from_str(r#"[{"action":"go_to","key":{"bound":"Ctrl+Backtick"}}]"#).unwrap();
    let keys = commands::Bindings::from_overrides(&legacy).unwrap();
    assert_eq!(
        keys.lookup(&key_event(Key::Backtick, Modifiers::CTRL)),
        Some(Command::GoTo)
    );
    assert_eq!(keys.get(Command::Console), None);
    let mut app = keyboard_app();
    let ctx = egui::Context::default();
    app.console.python.review();
    draw(&mut app, &ctx, tap(Key::Backtick, Modifiers::CTRL));
    assert!(!app.console.open && app.console.reviewing());
    draw(&mut app, &ctx, tap(Key::Escape, Modifiers::NONE));
    assert!(!app.console.reviewing() && !app.console.python.running());
}

#[test]
fn call_sites_have_exact_owners_and_never_promote_indirect_hints() {
    use crate::app::tests::{semantic_app, show_view};
    let mut app = semantic_app();
    let mut view = app.view().unwrap().clone();
    view.calls = vec![
        CallSite {
            address: 0x1004,
            target: Some(0x1040),
            inferred: None,
            no_return: None,
        },
        CallSite {
            address: 0x1008,
            target: None,
            inferred: Some(IndirectTarget {
                target: 0x1080,
                pointer_slot: None,
            }),
            no_return: None,
        },
    ];
    show_view(&mut app, view);
    app.select_instruction(0x1008);
    let ctx = egui::Context::default();
    let replies = app.native_command("calls", &ctx).unwrap();
    let sites: Vec<_> = replies
        .iter()
        .flat_map(|line| &line.spans)
        .filter_map(|span| span.link)
        .collect();
    assert_eq!(sites.len(), 2);
    app.console_go(sites[0], &ctx).unwrap();
    assert_eq!(app.selected, Some(0x1004));
    assert!(!app.semantic.ranges.is_empty());
    app.reference_revision += 1;
    assert!(app.console_go(sites[0], &ctx).is_err());
    app.native_command("goto next", &ctx).unwrap();
    assert_eq!(app.selected, Some(0x1040));
    let before = app.history.len();
    assert!(app.native_command("goto 0xffff", &ctx).is_err());
    assert_eq!(app.history.len(), before);
}

#[test]
fn decode_uses_command_guards_and_stays_within_the_backed_section() {
    let mut app = keyboard_app();
    let ctx = egui::Context::default();
    app.extensions.open = true;
    assert!(app.native_command("decode 10fe", &ctx).is_err());
    assert_ne!(app.tab, Tab::Decode);
    app.extensions.open = false;
    app.native_command("decode 10fe", &ctx).unwrap();
    assert_eq!(app.tab, Tab::Decode);
}

#[test]
fn console_decode_respects_disabled_tool_and_recovers_when_enabled() {
    let mut app = keyboard_app();
    let ctx = egui::Context::default();
    let disabled = serde_json::from_str(r#"{"entries":[],"disabled":["@decode"]}"#).unwrap();
    app.save_extensions(disabled, &ctx);
    // Hold dispatch so we can inspect the exact request without a worker.
    app.discovery_job = Some(std::sync::mpsc::sync_channel(1).1);
    let before = (app.tab, app.selected, app.byte_intent);
    for command in ["decode", "decode 10fe"] {
        run(&mut app, command);
        let result = &app.console.buffer().lines.back().unwrap().search;
        assert!(result.contains("disabled"), "{result}");
        assert_eq!((app.tab, app.selected, app.byte_intent), before);
        assert!(!app.tool_visible(Tab::Decode));
        assert!(app.discovery_bytes.is_none() && app.pending.is_none() && app.queue.is_empty());
    }

    app.save_extensions(Default::default(), &ctx);
    run(&mut app, "decode 10fe");
    assert_eq!(app.tab, Tab::Decode);
    assert!(matches!(
        app.discovery_bytes,
        Some((
            Request::Bytes {
                address: 0x10fe,
                length: 2
            },
            _
        ))
    ));
}
