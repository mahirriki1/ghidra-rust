use super::*;
use crate::app::tests::{key_event, keyboard_app, pointer_events, rendered_text};
use egui::Modifiers;

#[test]
fn ghidra_import_rejects_ambiguous_loaders_before_opening_any_source() {
    use crate::loader::Loader;

    let mut app = keyboard_app();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input.bin");
    std::fs::write(&path, [0u8; 256]).unwrap();
    app.binary_protection = Some(BinaryProtection::open(&path).unwrap());
    assert!(app.action_available(Action::ImportGhidra).is_ok());
    let ctx = egui::Context::default();
    for loader in [
        Loader::raw("x86-64", "0x1000", "code rom 0 0x1000 16").unwrap(),
        Loader::MachSlice {
            index: 1,
            sha256: "a".repeat(64),
        },
    ] {
        app.info.as_mut().unwrap().loader = loader;
        assert_eq!(
            app.action_available(Action::ImportGhidra).unwrap_err(),
            transfer::MIGRATION_LOADER_ERROR
        );
        app.status.clear();
        app.import_ghidra(&ctx);
        assert_eq!(app.status, transfer::MIGRATION_LOADER_ERROR);
        assert!(app.file_job.is_none() && app.migration_cancel.is_none());
    }
}

fn tap(key: Key, modifiers: Modifiers) -> Vec<egui::Event> {
    let down = key_event(key, modifiers);
    let mut up = down.clone();
    if let egui::Event::Key { pressed, .. } = &mut up {
        *pressed = false;
    }
    vec![down, up]
}

fn draw(app: &mut DesktopApp, ctx: &egui::Context, events: Vec<egui::Event>) -> egui::FullOutput {
    crate::app::tests::test_ui(
        ctx,
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1200., 800.),
            )),
            events,
            ..Default::default()
        },
        |ui| app.draw(ui),
    )
}

fn frame(app: &mut DesktopApp, ctx: &egui::Context, events: Vec<egui::Event>) -> Vec<String> {
    rendered_text(&draw(app, ctx, events))
}

fn click(app: &mut DesktopApp, ctx: &egui::Context, label: &str) {
    let out = draw(app, ctx, vec![]);
    let point = out
        .shapes
        .iter()
        .rev()
        .find_map(|shape| match &shape.shape {
            egui::epaint::Shape::Text(text) if text.galley.text() == label => {
                let center = text.pos + 0.5 * text.galley.size();
                shape.clip_rect.contains(center).then_some(center)
            }
            _ => None,
        })
        .unwrap_or_else(|| panic!("Missing button {label:?} in {:?}", rendered_text(&out)));
    frame(app, ctx, pointer_events(point));
}

#[test]
fn listing_drafts_are_keyboard_searchable_and_rebinding_still_requires_confirmation() {
    let mut app = keyboard_app();
    let ctx = egui::Context::default();
    theme::install(&ctx);
    app.selected = Some(0x1080);
    let revision = app.revision;
    let command = Action::ListingDraft(listing_commands::Action::Disassemble);
    let mut keys = app.commands.bindings.clone();
    keys.set(command, Some(Chord::ctrl(Key::J))).unwrap();
    assert!(
        keys.set(Action::FollowPointer, Some(Chord::ctrl(Key::J)))
            .is_err()
    );
    let settings = serde_json::to_vec(&keys.overrides()).unwrap();
    let saved: Vec<Override> = serde_json::from_slice(&settings).unwrap();
    app.save_bindings(Bindings::from_overrides(&saved).unwrap(), &ctx);
    assert!(
        app.commands
            .help()
            .contains(&("Ctrl+J".into(), "Disassemble…"))
    );
    let palette = || tap(Key::P, Modifiers::CTRL | Modifiers::SHIFT);
    frame(&mut app, &ctx, palette());
    for _ in 0..2 {
        frame(&mut app, &ctx, vec![]);
    }
    let rows = frame(
        &mut app,
        &ctx,
        vec![egui::Event::Text("listing disassemble".into())],
    );
    assert!(rows.iter().any(|s| s.ends_with("Disassemble…")), "{rows:?}");
    frame(&mut app, &ctx, tap(Key::Enter, Modifiers::NONE));
    assert!(app.listing_edit.active() && !app.commands.open());
    for _ in 0..2 {
        frame(&mut app, &ctx, vec![]);
    }
    let draft = frame(&mut app, &ctx, palette());
    assert!(draft.iter().any(|s| s == "Decode one instruction"));
    assert!(!app.commands.open());
    frame(&mut app, &ctx, tap(Key::Escape, Modifiers::NONE));
    assert!(!app.listing_edit.active());
    frame(&mut app, &ctx, vec![]);
    frame(&mut app, &ctx, tap(Key::J, Modifiers::CTRL));
    assert!(app.listing_edit.active() && !app.listing_edit.busy());
    assert_eq!(app.revision, revision);
    assert_eq!(app.selected, Some(0x1080));
    assert!(app.undo.is_empty() && app.file_job.is_none());
}

#[test]
fn debug_companion_actions_respect_format_worker_and_dialog_state() {
    let mut app = keyboard_app();
    assert!(app.action_available(Action::LoadPdb).is_err());
    app.info.as_mut().unwrap().format = "PE".into();
    assert!(app.action_available(Action::LoadPdb).is_ok());
    assert!(app.action_available(Action::UnloadPdb).is_err());
    assert!(app.action_available(Action::DebugInfo).is_err());
    let (_tx, rx) = mpsc::sync_channel(1);
    app.file_job = Some(rx);
    assert!(app.action_available(Action::LoadPdb).is_err());
    app.file_job = None;
    app.info.as_mut().unwrap().format = "Mach-O".into();
    assert!(app.action_available(Action::LoadPdb).is_err());
    assert!(app.action_available(Action::DebugInfo).is_ok());
}

#[test]
fn evidence_action_uses_the_header_state_and_respects_hidden_panes() {
    let mut app = keyboard_app();
    let ctx = egui::Context::default();
    theme::install(&ctx);
    assert!(!app.decompiler_evidence_open());
    assert!(app.action_available(Action::ExpandDecompiler).is_err());
    frame(
        &mut app,
        &ctx,
        tap(Key::P, Modifiers::CTRL | Modifiers::SHIFT),
    );
    for _ in 0..2 {
        frame(&mut app, &ctx, vec![]);
    }
    frame(
        &mut app,
        &ctx,
        vec![egui::Event::Text("decompiler evidence".into())],
    );
    frame(&mut app, &ctx, tap(Key::Enter, Modifiers::NONE));
    assert!(app.decompiler_evidence_open());
    assert!(!app.commands.open());
    app.toggle_decompiler_evidence();
    let hidden = serde_json::from_str(
        r#"{
        "active":{"sidebar":"left","decompiler":"hidden","tree_below":false},
        "saved":[]
    }"#,
    )
    .unwrap();
    app.save_layouts(hidden, &ctx);
    assert!(app.action_available(Action::Evidence).is_err());
    app.run_action(Action::Evidence, &ctx);
    assert!(!app.decompiler_evidence_open());
    assert!(app.status.contains("Layouts"));
}

#[test]
fn riscv_exposes_types_and_limits_debug_recovery_to_linked_images() {
    check_riscv_actions(crate::architecture::RV32);
    check_riscv_actions(crate::architecture::RV64);
}

fn check_riscv_actions(architecture: &str) {
    let ctx = egui::Context::default();
    let mut app = keyboard_app();
    assert!(app.action_available(Action::UseDebugInfo).is_ok());
    app.info.as_mut().unwrap().architecture = architecture.into();
    assert!(app.action_available(Action::UseDebugInfo).is_ok());
    let before = (app.revision, app.worker_epoch, app.use_debug_info);
    use listing_commands::Action as Draft;
    app.info.as_mut().unwrap().loader = crate::loader::Loader::raw(
        if architecture == crate::architecture::RV32 {
            "rv32d"
        } else {
            "rv64d"
        },
        "4096",
        "code flash 0 4096 8",
    )
    .unwrap();
    let message = app.action_available(Action::UseDebugInfo).unwrap_err();
    app.run_action(Action::UseDebugInfo, &ctx);
    assert_eq!(app.status, message);
    app.info.as_mut().unwrap().loader = Default::default();
    for action in [
        Action::Types,
        Action::ListingDraft(Draft::Data),
        Action::ListingDraft(Draft::Array),
        Action::ListingDraft(Draft::Pointer),
        Action::ListingDraft(Draft::String),
    ] {
        assert!(app.action_available(action).is_ok(), "{action:?}");
    }
    assert!(app.file_job.is_none() && app.type_manager.is_none() && !app.listing_edit.active());
    assert!(
        app.action_available(Action::ListingDraft(Draft::Disassemble))
            .is_ok()
    );
    app.selected = Some(0x1001);
    assert!(
        app.action_available(Action::ListingDraft(Draft::Disassemble))
            .is_err()
    );
    app.selected = Some(0x1000);
    assert_eq!(before, (app.revision, app.worker_epoch, app.use_debug_info));
    assert!(app.action_available(Action::Rename).is_ok());

    app.commands
        .bindings
        .set(Action::ApplyType, Some(Chord::ctrl(Key::J)))
        .unwrap();
    let reason = app.action_available(Action::ApplyType).unwrap_err();
    app.status = "Before shortcut".into();
    frame(&mut app, &ctx, tap(Key::T, Modifiers::NONE));
    assert_eq!(app.status, "Before shortcut");
    frame(&mut app, &ctx, tap(Key::J, Modifiers::CTRL));
    assert_eq!(app.status, reason);
    assert!(app.type_manager.is_none() && app.file_job.is_none());
}

#[test]
fn escape_declines_the_analysis_prompt_without_leaking_shortcuts() {
    let mut app = keyboard_app();
    let ctx = egui::Context::default();
    theme::install(&ctx);
    frame(
        &mut app,
        &ctx,
        vec![key_event(Key::Escape, Modifiers::NONE)],
    );
    app.analyze_prompt = Some(AnalyzePrompt {
        generation: app.generation,
        first_open: true,
    });
    for _ in 0..2 {
        frame(&mut app, &ctx, vec![]);
    }
    frame(&mut app, &ctx, tap(Key::Escape, Modifiers::NONE));
    assert!(app.analyze_prompt.is_some(), "a held key must be ignored");
    frame(
        &mut app,
        &ctx,
        tap(Key::P, Modifiers::CTRL | Modifiers::SHIFT),
    );
    assert!(app.analyze_prompt.is_some());
    assert!(!app.commands.open());
    frame(&mut app, &ctx, tap(Key::Escape, Modifiers::NONE));
    assert!(app.analyze_prompt.is_none());
    assert!(app.analysis_plan.is_none());
    assert!(!app.commands.open());
}

#[test]
fn configure_dialog_captures_only_the_next_key_and_applies_the_valid_draft() {
    let mut app = keyboard_app();
    let ctx = egui::Context::default();
    theme::install(&ctx);
    ctx.all_styles_mut(|s| s.animation_time = 0.);
    app.run_action(Action::ConfigureKeys, &ctx);
    for _ in 0..2 {
        frame(&mut app, &ctx, vec![]);
    }
    frame(&mut app, &ctx, vec![egui::Event::Text("go to".into())]);

    click(&mut app, &ctx, "G");
    frame(&mut app, &ctx, tap(Key::Escape, Modifiers::NONE));
    assert!(app.commands.open(), "Escape cancels a capture first");
    click(&mut app, &ctx, "G");
    let labels = frame(&mut app, &ctx, tap(Key::S, Modifiers::CTRL));
    assert!(
        labels
            .iter()
            .any(|s| s.contains("is assigned to Save project"))
    );
    assert!(app.file_job.is_none());
    // Hold the key before capture. Egui derives repeat from its keys-down set.
    frame(&mut app, &ctx, vec![key_event(Key::J, Modifiers::CTRL)]);
    click(&mut app, &ctx, "G");
    let labels = frame(&mut app, &ctx, tap(Key::J, Modifiers::CTRL));
    assert!(labels.iter().any(|s| s == "Press a key…"));
    frame(&mut app, &ctx, tap(Key::J, Modifiers::CTRL));
    assert!(app.browser_dialog.is_none());
    assert_eq!(app.commands.bindings.label(Action::GoTo), "G");
    click(&mut app, &ctx, "Apply");
    assert!(!app.commands.open());
    assert_eq!(app.commands.bindings.label(Action::GoTo), "Ctrl+J");
    frame(&mut app, &ctx, vec![]);
    frame(&mut app, &ctx, tap(Key::G, Modifiers::NONE));
    assert!(app.browser_dialog.is_none());
    frame(&mut app, &ctx, tap(Key::J, Modifiers::CTRL));
    assert!(matches!(
        app.browser_dialog.unwrap().kind,
        BrowserDialogKind::GoTo
    ));
}

#[test]
fn reopening_a_scrolled_palette_reveals_the_action_enter_will_run() {
    let mut app = keyboard_app();
    let ctx = egui::Context::default();
    theme::install(&ctx);
    ctx.all_styles_mut(|s| s.animation_time = 0.);
    let visible = |output: egui::FullOutput, needle: &str| {
        output.shapes.iter().any(|shape| {
            matches!(&shape.shape, egui::epaint::Shape::Text(text)
                if text.galley.text().contains(needle)
                && shape.clip_rect.contains(text.pos + 0.5 * text.galley.size()))
        })
    };
    app.run_action(Action::Palette, &ctx);
    for _ in 0..3 {
        frame(&mut app, &ctx, vec![]);
    }
    frame(&mut app, &ctx, tap(Key::ArrowUp, Modifiers::NONE));
    for _ in 0..20 {
        frame(&mut app, &ctx, vec![]);
    }
    assert!(visible(draw(&mut app, &ctx, vec![]), "About Ghidra Rust"));
    frame(&mut app, &ctx, tap(Key::Escape, Modifiers::NONE));
    frame(&mut app, &ctx, vec![]);
    app.run_action(Action::Palette, &ctx);
    for _ in 0..3 {
        frame(&mut app, &ctx, vec![]);
    }
    assert!(visible(draw(&mut app, &ctx, vec![]), "Configure shortcuts"));
    frame(&mut app, &ctx, tap(Key::Enter, Modifiers::NONE));
    for _ in 0..2 {
        frame(&mut app, &ctx, vec![]);
    }
    assert!(visible(draw(&mut app, &ctx, vec![]), "Restore defaults"));
}

#[test]
fn palette_keyboard_search_runs_one_action_and_leaves_the_listing_alone() {
    let mut app = keyboard_app();
    let ctx = egui::Context::default();
    theme::install(&ctx);
    frame(
        &mut app,
        &ctx,
        tap(Key::P, Modifiers::CTRL | Modifiers::SHIFT),
    );
    assert!(app.commands.open());
    for _ in 0..2 {
        frame(&mut app, &ctx, vec![]);
    }
    let labels = frame(&mut app, &ctx, vec![egui::Event::Text("view graph".into())]);
    assert!(
        labels.iter().any(|s| s.contains("Function Graph")),
        "{labels:?}"
    );
    frame(&mut app, &ctx, tap(Key::ArrowDown, Modifiers::NONE));
    frame(&mut app, &ctx, tap(Key::Enter, Modifiers::NONE));
    assert_eq!(app.tab, Tab::Graph);
    assert!(!app.commands.open());
    assert_eq!(app.selected, Some(0x1000));
    assert!(app.browser_dialog.is_none());
}

#[test]
fn apply_layout_by_name_uses_the_saved_preset_and_respects_file_jobs() {
    let mut app = keyboard_app();
    let ctx = egui::Context::default();
    theme::install(&ctx);
    let layouts = serde_json::from_str(r#"{
        "active":{"sidebar":"left","decompiler":"right","tree_below":false},
        "saved":[
            {"name":"Reading","layout":{"sidebar":"right","decompiler":"left","tree_below":false}},
            {"name":"Code review","layout":{"sidebar":"hidden","decompiler":"bottom","tree_below":true}}
        ]
    }"#).unwrap();
    app.save_layouts(layouts, &ctx);
    let (_tx, rx) = mpsc::sync_channel(1);
    app.file_job = Some(rx);
    app.apply_named_layout("Code review", &ctx);
    assert!(!app.docks.sidebar_hidden());
    app.file_job = None;
    frame(
        &mut app,
        &ctx,
        tap(Key::P, Modifiers::CTRL | Modifiers::SHIFT),
    );
    for _ in 0..2 {
        frame(&mut app, &ctx, vec![]);
    }
    let labels = frame(
        &mut app,
        &ctx,
        vec![egui::Event::Text("review layout".into())],
    );
    assert!(labels.iter().any(|s| s.contains("Code review")));
    frame(&mut app, &ctx, tap(Key::Enter, Modifiers::NONE));
    assert!(!app.commands.open() && app.docks.sidebar_hidden());
    assert_eq!(
        app.preferences.layout_names().collect::<Vec<_>>(),
        ["Reading", "Code review"]
    );
    assert!(!app.dirty());
}

#[test]
fn enter_does_not_activate_a_different_row_when_context_changes() {
    let mut app = keyboard_app();
    let ctx = egui::Context::default();
    theme::install(&ctx);
    frame(
        &mut app,
        &ctx,
        tap(Key::P, Modifiers::CTRL | Modifiers::SHIFT),
    );
    for _ in 0..2 {
        frame(&mut app, &ctx, vec![]);
    }
    frame(&mut app, &ctx, vec![egui::Event::Text("view graph".into())]);
    // Toggle Listing / Graph loses availability, moving Function Graph up.
    app.tab = Tab::Strings;
    frame(&mut app, &ctx, tap(Key::Enter, Modifiers::NONE));
    assert!(app.commands.open());
    assert_eq!(app.tab, Tab::Strings);
    frame(&mut app, &ctx, tap(Key::Enter, Modifiers::NONE));
    assert!(!app.commands.open());
    assert_eq!(app.tab, Tab::Graph);
}

#[test]
fn cancel_menu_stops_worker_start_but_yields_to_dialogs_and_unrelated_file_jobs() {
    let ctx = egui::Context::default();
    let mut app = keyboard_app();
    let (sender, receiver) = mpsc::sync_channel(1);
    app.file_job = Some(receiver);
    assert!(app.action_available(Action::Cancel).is_err());
    app.opening = Some(Opening {
        inspected: None,
        path: "fixture".into(),
        preserve: true,
        follow: Some(Request::Graph { address: 0x1000 }.into()),
        revision: app.revision,
        follow_origin: app.request_origin(),
    });
    app.help_dialog = Some(crate::help::HelpDialog::Shortcuts);
    assert!(app.action_available(Action::Cancel).is_err());
    app.help_dialog = None;
    app.commands
        .bindings
        .set(Action::Cancel, Some(Chord::plain(Key::F8)))
        .unwrap();
    frame(&mut app, &ctx, tap(Key::F8, Modifiers::NONE));
    assert!(app.opening.is_some());
    assert!(app.action_available(Action::Cancel).is_ok());
    app.run_action(Action::Cancel, &ctx);
    assert!(app.opening.is_none() && app.file_job.is_some());
    assert!(app.action_available(Action::Open).is_err());
    assert!(
        sender
            .send(FileEvent::WorkerStarted {
                epoch: app.worker_epoch,
                result: Err("late error".into())
            })
            .is_ok()
    );
    app.poll_files(&ctx);
    assert_eq!(app.status, "Analysis cancelled");
    assert!(app.client.is_none() && app.file_job.is_none());
    assert!(app.action_available(Action::Open).is_ok());
}

#[test]
fn save_and_continue_returns_to_the_prompt_when_save_cannot_start() {
    let ctx = egui::Context::default();
    let mut app = keyboard_app();
    app.revision += 1;
    assert!(app.binary_protection.is_none());
    app.request_intent(Intent::Close, &ctx);
    frame(&mut app, &ctx, vec![]);
    frame(&mut app, &ctx, vec![]);
    click(&mut app, &ctx, "Save and continue");
    assert!(app.dirty() && matches!(app.intent, Some(Intent::Close)));
    assert!(app.after_save.is_none() && app.file_job.is_none());
    click(&mut app, &ctx, "Cancel");
    assert!(app.dirty() && app.program_switchable().is_ok());
}

#[test]
fn palette_does_not_open_in_fields_or_file_jobs_or_invoke_disabled_items() {
    let mut app = DesktopApp::empty(None);
    let ctx = egui::Context::default();
    let palette = || tap(Key::P, Modifiers::CTRL | Modifiers::SHIFT);
    let (sender, receiver) = mpsc::sync_channel(1);
    app.file_job = Some(receiver);
    frame(&mut app, &ctx, palette());
    assert!(!app.commands.open());
    app.file_job = None;
    drop(sender);
    let entry = egui::Id::unique("toolbar-go-to");
    ctx.memory_mut(|m| m.request_focus(entry));
    frame(&mut app, &ctx, palette());
    assert!(!app.commands.open());
    ctx.memory_mut(|m| m.surrender_focus(entry));
    frame(&mut app, &ctx, palette());
    for _ in 0..2 {
        frame(&mut app, &ctx, vec![]);
    }
    frame(&mut app, &ctx, vec![egui::Event::Text("rename".into())]);
    frame(&mut app, &ctx, tap(Key::Enter, Modifiers::NONE));
    assert!(app.commands.open());
    assert!(app.browser_dialog.is_none());
    frame(&mut app, &ctx, tap(Key::Escape, Modifiers::NONE));
    assert!(!app.commands.open());
}

#[test]
fn shortcuts_are_reversible_and_help_shows_the_active_bindings() {
    let mut app = keyboard_app();
    let ctx = egui::Context::default();
    let mut keys = app.commands.bindings.clone();
    keys.set(Action::GoTo, Some(Chord::ctrl(Key::J))).unwrap();
    keys.set(Action::Rename, None).unwrap();
    keys.set(Action::ToggleGraph, Some(Chord::plain(Key::G)))
        .unwrap();
    let decoded = Bindings::from_overrides(&keys.overrides()).unwrap();
    app.save_bindings(decoded, &ctx);
    assert!(
        app.commands
            .help()
            .contains(&("Ctrl+J".to_owned(), "Go to…"))
    );
    frame(&mut app, &ctx, tap(Key::L, Modifiers::NONE));
    assert!(app.browser_dialog.is_none());
    frame(&mut app, &ctx, tap(Key::G, Modifiers::NONE));
    assert_eq!(app.tab, Tab::Graph);
    frame(&mut app, &ctx, tap(Key::J, Modifiers::CTRL));
    assert!(matches!(
        app.browser_dialog.unwrap().kind,
        BrowserDialogKind::GoTo
    ));
}

#[test]
fn both_redo_defaults_follow_configuration_and_reset_checks_both_for_conflicts() {
    let mut keys = Bindings::default();
    let y = key_event(Key::Y, Modifiers::CTRL);
    let shift_z = key_event(Key::Z, Modifiers::CTRL | Modifiers::SHIFT);
    assert_eq!(keys.lookup(&y), Some(Action::Redo));
    assert_eq!(keys.lookup(&shift_z), Some(Action::Redo));
    assert!(keys.label(Action::Redo).contains("Shift+Z"));
    keys.set(Action::Redo, Some(Chord::ctrl(Key::J))).unwrap();
    assert_eq!(keys.lookup(&y), None);
    assert_eq!(keys.lookup(&shift_z), None);
    keys.set(Action::Rename, Chord::pressed(&shift_z)).unwrap();
    let mut keys = Bindings::from_overrides(&keys.overrides()).unwrap();
    assert!(keys.set(Action::Redo, Action::Redo.default_key()).is_err());
    assert_eq!(keys.lookup(&shift_z), Some(Action::Rename));
    assert_eq!(
        keys.lookup(&key_event(Key::J, Modifiers::CTRL)),
        Some(Action::Redo)
    );
    keys.set(Action::Rename, None).unwrap();
    keys.set(Action::Redo, Action::Redo.default_key()).unwrap();
    assert_eq!(keys.lookup(&shift_z), Some(Action::Redo));
    keys.set(Action::Redo, None).unwrap();
    assert_eq!(keys.lookup(&y), None);
    assert_eq!(keys.lookup(&shift_z), None);
}

#[test]
fn binding_collisions_and_reserved_local_controls_never_displace_an_action() {
    let mut keys = Bindings::default();
    for key in [
        Chord::ctrl(Key::S),
        Chord::plain(Key::G),
        Chord::plain(Key::Enter),
        Chord::plain(Key::ArrowDown),
        Chord::ctrl(Key::End),
        Chord::ctrl(Key::Y),
        Chord::ctrl(Key::Z).shifted(),
        Chord::plain(Key::F5),
        Chord::plain(Key::F9),
        Chord::plain(Key::F11).shifted(),
        Chord::alt(Key::F4),
        Chord::pressed(&key_event(Key::ArrowLeft, Modifiers::CTRL | Modifiers::ALT)).unwrap(),
    ] {
        assert!(keys.set(Action::Rename, Some(key)).is_err(), "{key:?}");
    }
    assert_eq!(
        keys.lookup(&key_event(Key::L, Modifiers::NONE)),
        Some(Action::Rename)
    );
    assert_eq!(
        keys.lookup(&key_event(Key::S, Modifiers::COMMAND)),
        Some(Action::Save)
    );
    assert!(
        keys.lookup(&key_event(
            Key::ArrowDown,
            Modifiers {
                mac_cmd: true,
                command: true,
                ..Modifiers::NONE
            }
        ))
        .is_none()
    );
    assert_eq!(
        keys.lookup(&key_event(Key::ArrowDown, Modifiers::CTRL)),
        Some(Action::NextFunction)
    );
    assert_eq!(keys, Bindings::default());
}
