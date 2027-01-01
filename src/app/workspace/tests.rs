use super::*;
use crate::app::tests::{key_event, keyboard_app};
use eframe::egui::{Event, Key, Modifiers};

#[cfg(all(any(windows, target_os = "linux"), target_arch = "x86_64"))]
mod projects;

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
    )
    .unwrap();
    app
}

fn frame(app: &mut DesktopApp, ctx: &egui::Context, events: Vec<Event>) {
    crate::app::tests::test_ui(
        ctx,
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

#[test]
fn two_programs_with_the_same_addresses_keep_inline_notes_and_text_input_separate() {
    let ctx = egui::Context::default();
    crate::theme::install(&ctx);
    let mut app = program("left.exe", "left");
    app.workspace
        .parked
        .push(Parked::new(1, program("right.exe", "right")));
    for (id, text) in [(0, " first"), (1, " second")] {
        if id != 0 {
            app.activate_program(id, &ctx);
        }
        app.begin_comment_edit();
        frame(&mut app, &ctx, vec![]);
        frame(&mut app, &ctx, vec![Event::Text(text.into())]);
        assert!(app.notes.has_drafts());
    }
    for (id, saved, draft) in [(0, "left", "left first"), (1, "right", "right second")] {
        app.activate_program(id, &ctx);
        app.begin_comment_edit();
        frame(&mut app, &ctx, vec![]);
        assert_eq!(app.comment_edit, draft);
        assert_eq!(app.note_at(0x1000).unwrap().comment, saved);
    }
}

#[test]
fn leaving_a_program_retires_its_cached_redraw_even_on_a_same_pass_return() {
    let ctx = egui::Context::default();
    let cached = || {
        let mut program = crate::app::tests::retained_app();
        program.tab = Tab::Listing;
        program.navigate_location(0x1004, Some(0x1000), true, &ctx);
        program.navigate(0x1040, true, &ctx);
        program
    };
    let mut app = cached();
    app.workspace.parked.push(Parked::new(1, cached()));
    let before = app.history_index;
    let mut passes = 0;
    let mut output = ctx.run_ui(Default::default(), |ui| {
        passes += 1;
        app.mark_function_panes(ui.ctx(), Instant::now() + Duration::from_secs(5));
        app.activate_program(1, ui.ctx());
        app.history_step(false, ui.ctx());
        assert_eq!(app.workspace.active, 1);
        assert_eq!(app.selected, Some(0x1004));
        app.activate_program(0, ui.ctx());
        assert_eq!(app.selected, Some(0x1040));
        app.history_step(false, ui.ctx());
    });
    output.textures_delta.clear();
    assert_eq!(passes, 1);
    assert_eq!(app.workspace.active, 0);
    assert_eq!(app.selected, Some(0x1004));
    assert_eq!(app.history_index, before - 1);
    assert_eq!(app.workspace.parked[0].program.history_index, before - 1);
}

fn key(key: Key) -> Vec<Event> {
    let down = key_event(key, Modifiers::CTRL);
    let mut up = down.clone();
    if let Event::Key { pressed, .. } = &mut up {
        *pressed = false;
    }
    vec![down, up]
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn dropping_multiple_files_retains_explicit_choices_and_protects_pending_inputs() {
    use crate::app::tests::{pointer_events, rendered_text};

    #[derive(Debug)]
    struct DropPath(PathBuf);

    impl egui::DroppedFile for DropPath {
        fn path(&self) -> &Path {
            &self.0
        }
        fn bytes(&self) -> Result<Vec<u8>, String> {
            panic!("the UI must not read dropped binaries");
        }
    }

    let ctx = egui::Context::default();
    theme::install(&ctx);
    let dir = tempfile::tempdir().unwrap();
    let pending = dir.path().join("pending.exe");
    let alias = dir.path().join("alias.grproj");
    std::fs::write(&pending, b"fixture").unwrap();
    std::fs::hard_link(&pending, &alias).unwrap();
    let first = dir.path().join("one.exe");
    let second = dir.path().join("two.exe");
    let (one, two) = (first.as_path(), second.as_path());
    std::fs::write(one, b"left fixture").unwrap();
    std::fs::write(two, b"right fixture").unwrap();
    let mut app = program(one.to_str().unwrap(), "one");
    app.exchange(
        Parked::new(1, program(two.to_str().unwrap(), "two")),
        false,
        &ctx,
    );
    let draw = |app: &mut DesktopApp, paths: &[&Path], events| {
        crate::app::tests::test_ui(
            &ctx,
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1350., 800.),
                )),
                dropped_files: paths
                    .iter()
                    .map(|path| {
                        std::sync::Arc::new(DropPath(path.to_path_buf())) as egui::DroppedFileHandle
                    })
                    .collect(),
                events,
                ..Default::default()
            },
            |ui| app.draw(ui),
        )
    };
    let _ = draw(&mut app, &[one; MAX_PROGRAMS + 1], vec![]);
    assert_eq!(app.program_label(), "two.exe");
    assert!(app.workspace.dropped.is_empty());
    let _ = draw(&mut app, &[one, two, &pending, two], vec![]);
    assert_eq!(app.program_label(), "one.exe");
    assert!(app.file_job.is_none());
    assert_eq!(app.workspace.dropped, [two.to_owned(), pending.clone()]);
    let guards = app.other_tab_guards().resolve().unwrap();
    assert!(guards.check(&alias.canonicalize().unwrap()).is_err());
    let _ = draw(&mut app, &[two, one], vec![]);
    assert_eq!(
        app.program_label(),
        "one.exe",
        "a second group must not replace the first"
    );

    let click = |app: &mut DesktopApp, name: &str| {
        let out = draw(app, &[], vec![]);
        let pos = out
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::epaint::Shape::Text(t) if t.galley.text() == name => {
                    Some(t.pos + 0.5 * t.galley.size())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing {name}: {:?}", rendered_text(&out)));
        let _ = draw(app, &[], pointer_events(pos));
    };
    click(&mut app, "1  two.exe");
    assert_eq!(app.program_label(), "two.exe");
    assert_eq!(app.workspace.dropped, std::slice::from_ref(&pending));
    click(&mut app, "Clear pending");
    assert!(app.workspace.dropped.is_empty());
    assert!(app.dirty() && app.workspace.parked[0].program.dirty());
    assert_eq!(std::fs::read(&pending).unwrap(), b"fixture");
    assert_eq!(std::fs::read(one).unwrap(), b"left fixture");
    assert_eq!(std::fs::read(two).unwrap(), b"right fixture");

    app.intent = Some(Intent::Close);
    let _ = draw(&mut app, &[one, &pending], vec![]);
    assert_eq!(app.program_label(), "two.exe");
    assert!(app.workspace.dropped.is_empty());
}

#[test]
fn type_exports_protect_vacated_input_paths_from_other_programs() {
    use crate::model::FileIdentity;
    use crate::session::BinaryProtection;
    use crate::type_library::{self, Header};
    use crate::type_store::{Abi, CategoryId};
    use sha2::{Digest, Sha256};
    use std::fs;

    let dir = tempfile::tempdir().unwrap();
    let first_path = dir.path().join("first.exe");
    let renamed = dir.path().join("renamed.exe");
    let second_path = dir.path().join("second.exe");
    let new_file = dir.path().join("approved.grtypes");
    let make = |path: &Path, tag: &str| {
        fs::write(path, tag).unwrap();
        let mut tab = program(path.to_str().unwrap(), tag);
        let info = tab.info.as_mut().unwrap();
        let guard = BinaryProtection::open(path).unwrap();
        info.source_identity = FileIdentity::from_file(guard.retained_file());
        info.sha256 = format!("{:x}", Sha256::digest(tag.as_bytes()));
        info.file_len = tag.len() as u64;
        tab.binary_protection = Some(guard.bind_snapshot(info).unwrap());
        tab
    };
    let mut app = make(&first_path, "one");
    let second = make(&second_path, "two");
    app.exchange(Parked::new(1, second), false, &egui::Context::default());

    let abi = Abi::X64Gcc;
    let root = CategoryId::ROOT;
    let header = Header {
        name: "types.h".into(),
        text: "typedef int Count;".into(),
    };
    let catalog = type_library::parse_headers(&[header], abi, &app.types, root).unwrap();
    let plan = catalog
        .preview(&app.types, abi, &catalog.all(root))
        .unwrap();
    let roots = plan.result().store().records().map(|r| r.id).collect();
    let library = type_library::export(plan.result(), abi, &roots, "Example", "1.0.0").unwrap();
    let other = app.other_tab_guards();
    let binary = app.binary_protection.as_ref().unwrap();
    fs::rename(&first_path, &renamed).unwrap();
    let other = other.resolve().unwrap();
    let save = |path| library.save_with_guards(path, binary, &second_path, &[], &other);
    assert!(save(&first_path).is_err());
    assert!(!first_path.exists());
    save(&new_file).unwrap();
    assert_eq!(fs::read(&new_file).unwrap(), library.bytes());
    assert!(save(&new_file).is_err());
    assert_eq!(fs::read(renamed).unwrap(), b"one");
    assert_eq!(fs::read(second_path).unwrap(), b"two");
}

#[test]
fn tab_and_unsaved_prompt_labels_cannot_reorder_the_file_suffix() {
    let app = program("build\u{202e}txt.exe", "keep");
    assert_eq!(app.program_label(), "build\\u{202e}txt.exe");
    assert_eq!(
        app.binary_path.unwrap(),
        PathBuf::from("build\u{202e}txt.exe")
    );
}

#[test]
fn quit_disambiguates_equal_project_names_and_equal_binary_hashes() {
    let ctx = egui::Context::default();
    theme::install(&ctx);
    let make = |directory: &str| {
        let mut tab = program("same.exe", directory);
        tab.project_path = Some(Path::new(directory).join("same.grproj"));
        tab
    };
    let mut app = make("first");
    app.exchange(Parked::new(1, make("second")), false, &ctx);
    app.request_intent(Intent::Quit, &ctx);
    for (number, directory) in [(2, "second"), (1, "first")] {
        let render = |app: &mut DesktopApp| {
            crate::app::tests::test_ui(&ctx, egui::RawInput::default(), |_| {
                app.unsaved_window(&ctx)
            })
        };
        render(&mut app);
        render(&mut app);
        let text = crate::app::tests::rendered_text(&render(&mut app));
        let prompt = format!("Save program {number} (same.grproj)");
        assert!(text.iter().any(|s| s.contains(&prompt)), "{text:?}");
        assert!(text.iter().any(|s| s.contains(directory)), "{text:?}");
        let intent = app.intent.take().unwrap();
        app.execute_intent(intent, &ctx);
    }
    assert!(app.quit_confirmed);
}

#[cfg(all(any(windows, target_os = "linux"), target_arch = "x86_64"))]
#[test]
fn close_and_quit_review_recordings_separately_from_project_edits() {
    use crate::app::tests::{pointer_events, rendered_text, test_ui};
    let ctx = egui::Context::default();
    theme::install(&ctx);
    ctx.all_styles_mut(|s| s.animation_time = 0.);
    let click = |app: &mut DesktopApp, label: &str| {
        let mut draw = |events| {
            test_ui(
                &ctx,
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1200., 800.),
                    )),
                    events,
                    ..Default::default()
                },
                |_| app.unsaved_window(&ctx),
            )
        };
        draw(vec![]);
        let out = draw(vec![]);
        let text = rendered_text(&out);
        assert!(
            text.iter().any(|t| t == "Unexported debugger recordings"),
            "{text:?}"
        );
        let point = out
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::epaint::Shape::Text(t) if t.galley.text() == label => {
                    Some(t.pos + 0.5 * t.galley.size())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing {label}: {text:?}"));
        draw(pointer_events(point));
        text
    };

    let mut app = program("edits.exe", "do not drop");
    let edits = Arc::downgrade(&app.live_debugger.history.observe_fixture(1));
    let mut clean = program("clean.exe", "saved");
    clean.saved_revision = clean.revision;
    let recording = Arc::downgrade(&clean.live_debugger.history.observe_fixture(1));
    app.exchange(Parked::new(1, clean), false, &ctx);
    assert!(!app.dirty());
    assert!(app.needs_confirmation(&Intent::InstallUpdate));
    assert!(!app.needs_confirmation(&Intent::LoadAnnotations));
    app.request_intent(Intent::Quit, &ctx);
    let text = click(&mut app, "Discard recordings");
    assert!(text.iter().any(|t| t.contains("clean.exe")));
    assert!(!text.iter().any(|t| t.contains("Save project")));
    assert_eq!(app.workspace.active, 0);
    let text = click(&mut app, "Cancel");
    assert!(
        text.iter()
            .any(|t| t.contains("Save project and discard recordings"))
    );
    assert!(app.dirty() && !app.quit_confirmed);
    assert!(edits.upgrade().is_some() && recording.upgrade().is_some());

    app.activate_program(1, &ctx);
    app.request_intent(Intent::Close, &ctx);
    click(&mut app, "Discard recordings");
    assert!(recording.upgrade().is_none());
    assert!(edits.upgrade().is_some());
    assert_eq!(app.program_label(), "edits.exe");
    app.debug_follow.active = Some((0x1000, 0x1004));
    app.request_intent(Intent::Close, &ctx);
    click(&mut app, "Discard both");
    assert!(!app.needs_confirmation(&Intent::Quit));
    assert!(app.info.is_none() && app.debug_follow.active.is_none());
    assert!(edits.upgrade().is_none());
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
fn redo_belongs_to_the_program_and_the_listing_editor_blocks_workspace_commands() {
    let ctx = egui::Context::default();
    theme::install(&ctx);
    let mut app = program("same.exe", "left");
    frame(&mut app, &ctx, key(Key::Z));
    assert!(app.can_redo_edit());
    app.exchange(Parked::new(1, program("same.exe", "right")), false, &ctx);
    assert!(!app.can_redo_edit());
    frame(&mut app, &ctx, key(Key::Z));
    assert!(app.session.as_ref().unwrap().annotations.is_empty());
    let mut alternate = key(Key::Z);
    for event in &mut alternate {
        if let Event::Key { modifiers, .. } = event {
            modifiers.shift = true;
        }
    }
    frame(&mut app, &ctx, alternate);
    assert_eq!(
        app.session.as_ref().unwrap().annotations[&0x1000].comment,
        "right"
    );
    frame(&mut app, &ctx, key(Key::Z));
    app.edit_annotation(
        0x1000,
        Annotation {
            comment: "new right".into(),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!app.can_redo_edit());
    frame(&mut app, &ctx, key(Key::PageUp));
    assert_eq!(app.workspace.active, 0);
    assert!(app.can_redo_edit());
    app.run_action(commands::Action::EditListing, &ctx);
    assert!(app.listing_edit.active());
    frame(&mut app, &ctx, vec![]);
    frame(&mut app, &ctx, key(Key::PageDown));
    frame(&mut app, &ctx, key(Key::Y));
    assert_eq!(app.workspace.active, 0);
    assert!(app.session.as_ref().unwrap().annotations.is_empty());
    frame(
        &mut app,
        &ctx,
        vec![key_event(Key::Escape, Modifiers::NONE)],
    );
    frame(&mut app, &ctx, vec![]);
    assert!(!app.listing_edit.active());
    frame(&mut app, &ctx, key(Key::Y));
    assert_eq!(
        app.session.as_ref().unwrap().annotations[&0x1000].comment,
        "left"
    );
    frame(&mut app, &ctx, key(Key::PageDown));
    assert_eq!(app.workspace.active, 1);
    assert!(!app.can_redo_edit());
    assert_eq!(
        app.session.as_ref().unwrap().annotations[&0x1000].comment,
        "new right"
    );
}

#[test]
fn palette_switches_to_a_specific_numbered_project_with_an_identical_name() {
    let ctx = egui::Context::default();
    theme::install(&ctx);
    let mut app = program("same.exe", "first");
    app.exchange(Parked::new(1, program("same.exe", "second")), false, &ctx);
    app.exchange(Parked::new(2, program("same.exe", "third")), false, &ctx);
    app.run_action(commands::Action::Palette, &ctx);
    for _ in 0..2 {
        frame(&mut app, &ctx, vec![]);
    }
    frame(&mut app, &ctx, vec![Event::Text("switch same.exe".into())]);
    frame(
        &mut app,
        &ctx,
        vec![key_event(Key::ArrowDown, Modifiers::NONE)],
    );
    frame(&mut app, &ctx, vec![key_event(Key::Enter, Modifiers::NONE)]);
    assert!(!app.commands.open());
    assert_eq!(app.workspace.active, 1);
    assert_eq!(
        app.session.as_ref().unwrap().annotations[&0x1000].comment,
        "second"
    );
    assert!(app.dirty() && app.workspace.parked.iter().all(|slot| slot.program.dirty()));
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
fn disconnected_worker_start_returns_to_the_edited_tab() {
    let ctx = egui::Context::default();
    let mut app = program("first.exe", "unedited by late callback");
    app.workspace.fallback = Some(0);
    app.exchange(Parked::new(1, DesktopApp::empty(None)), false, &ctx);
    app.opening = Some(Opening {
        inspected: None,
        path: "second.exe".into(),
        preserve: false,
        follow: None,
        revision: app.revision,
        follow_origin: app.request_origin(),
    });
    let (sender, receiver) = mpsc::sync_channel(1);
    app.file_job = Some(receiver);
    drop(sender);
    frame(&mut app, &ctx, vec![]);
    assert_eq!(app.program_label(), "first.exe");
    assert_eq!(app.status, "File operation stopped unexpectedly");
    assert!(app.dirty() && app.program_switchable().is_ok());
    assert!(!app.multiple_programs());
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
fn closing_the_only_program_releases_its_tables_and_filters_but_keeps_preferences() {
    let ctx = egui::Context::default();
    let mut app = program("private.exe", "work");
    let names = Arc::<crate::symbol_names::SymbolNames>::default();
    let table = Arc::downgrade(&names);
    app.symbol_names = Some((app.generation, names));
    app.debug_path = Some("local.dSYM".into());
    app.debug_state = "verified source".into();
    app.debug_skip.push(0x1000);
    app.string_filter = "secret".into();
    app.linkage_filters = ["one".into(), "two".into()];
    app.comment_rows.inline.insert(0, 0x1000);
    let widget = egui::Id::unique("private-widget");
    ctx.data_mut(|data| data.insert_temp(widget, "typed text".to_owned()));
    let mut keys = app.commands.bindings.clone();
    keys.set(commands::Action::GoTo, None).unwrap();
    app.save_bindings(keys.clone(), &ctx);
    app.docks.toggle_sidebar();

    app.request_intent(Intent::Close, &ctx);
    assert!(matches!(app.intent.take(), Some(Intent::Close)));
    app.execute_intent(Intent::Close, &ctx);
    assert!(app.info.is_none() && app.session.is_none());
    assert!(table.upgrade().is_none());
    assert!(app.debug_path.is_none() && app.debug_state.is_empty() && app.debug_skip.is_empty());
    assert!(app.function_filter.is_empty() && app.string_filter.is_empty());
    assert!(app.linkage_filters.iter().all(String::is_empty));
    assert!(app.comment_rows.inline.is_empty());
    assert!(ctx.data(|data| data.get_temp::<String>(widget)).is_none());
    assert!(app.docks.sidebar_hidden());
    assert_eq!(app.commands.bindings, keys);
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

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn switching_during_real_graph_requests_drops_the_worker_and_rechecks_each_image() {
    use std::time::{Duration, Instant};

    fn wait_for_graph(app: &mut DesktopApp, ctx: &egui::Context, entry: u64) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            app.poll_files(ctx);
            app.poll_graph_preparation(ctx);
            app.poll_worker(ctx);
            app.settle_program_open(ctx);
            app.resume_program(ctx);
            app.analyze_prompt = None;
            if app.view().is_some_and(|v| v.address == entry)
                && app.pending.is_none()
                && app.queue.is_empty()
                && app.program_switchable().is_ok()
            {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "graph {entry:#x}: {}",
                app.status
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    test_worker().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (left, base) = crate::architecture::fixtures::elf(true);
    let mut right = left.clone();
    let entry = base + 48;
    let offset = 0x100 + 48;
    // Both original AArch64 images use the same symbol and PC. The second
    // initializes the running sum to one instead of zero. Neither is run.
    right[offset..offset + 4].copy_from_slice(&0x5280_0021u32.to_le_bytes());
    let paths = [dir.path().join("one.elf"), dir.path().join("two.elf")];
    let images = [left, right];
    let ctx = egui::Context::default();
    let mut app = DesktopApp::empty(None);
    for (path, image) in paths.iter().zip(&images) {
        std::fs::write(path, image).unwrap();
        app.open_program(path.clone(), false, &ctx);
        app.auto_decompile = false;
        wait_for_graph(&mut app, &ctx, base);
        app.navigate(entry, true, &ctx);
        // No polling between navigation and parking. Even a reply already
        // waiting on the outgoing channel must be discarded.
        assert!(
            matches!(app.interrupted_view(), Some(Request::Graph { address }) if address == entry)
        );
        assert!(app.client.is_some());
    }
    assert_eq!(app.workspace.parked.len(), 1);
    for (i, image) in images.iter().enumerate() {
        let parked = &app.workspace.parked[0];
        assert!(parked.program.client.is_none());
        assert!(parked.program.pending.is_none());
        assert!(parked.program.queue.is_empty());
        assert!(matches!(parked.resume, Some(Request::Graph { address }) if address == entry));
        let epoch = parked.program.worker_epoch;
        app.cycle_program(true, &ctx);
        wait_for_graph(&mut app, &ctx, entry);
        assert!(app.workspace.workers.ready().is_ok());
        assert_eq!(app.workspace.active, i as u64);
        assert_ne!(app.worker_epoch, epoch);
        assert_eq!(app.selected, Some(entry));
        let first = &app.view().unwrap().blocks[0].instructions[0];
        assert_eq!(first.address, entry);
        assert_eq!(first.bytes, image[offset..offset + 4]);
        assert!(app.workspace.parked[0].program.client.is_none());
        app.select_instruction(entry + 4);
        assert_eq!(app.selected, Some(entry + 4));
    }
    // A completed view survives a second switch with no idle worker.
    app.cycle_program(true, &ctx);
    assert_eq!(app.workspace.active, 0);
    assert_eq!(app.view().unwrap().address, entry);
    assert!(app.client.is_none() && app.file_job.is_none());
    app.check_reloaded_difference(entry, offset as u64, &ctx);
    for (path, expected) in paths.iter().zip(images) {
        assert_eq!(std::fs::read(path).unwrap(), expected);
    }
}
