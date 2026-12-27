use super::*;
use crate::app::tests::{key_event, keyboard_app, pointer_events, rendered_text, semantic_app};
use crate::app::{DesktopApp, FileEvent, Request};
use crate::type_store::TypeStore;
use egui::{Event, Key, Modifiers};
use std::{sync::mpsc, time::Instant};

fn context() -> egui::Context {
    let ctx = egui::Context::default();
    theme::install(&ctx);
    ctx.all_styles_mut(|s| s.animation_time = 0.);
    ctx
}

// Exercise the production modal and shortcut dispatch at the minimum window size
// without polling a real analysis worker.
fn frame(ctx: &egui::Context, app: &mut DesktopApp, events: Vec<Event>) -> egui::FullOutput {
    let mut output = ctx.run_ui(
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                vec2(1000., 640.),
            )),
            events,
            ..Default::default()
        },
        |_| {
            app.type_manager_window(ctx);
            app.handle_shortcuts(ctx);
        },
    );
    output.textures_delta.clear();
    output
}

fn click(ctx: &egui::Context, app: &mut DesktopApp, label: &str) {
    let output = frame(ctx, app, vec![]);
    let pos = output
        .shapes
        .iter()
        .find_map(|shape| {
            if let egui::epaint::Shape::Text(t) = &shape.shape
                && t.galley.text() == label
            {
                Some(t.pos + 0.5 * t.galley.size())
            } else {
                None
            }
        })
        .unwrap_or_else(|| panic!("missing {label:?} in {:?}", rendered_text(&output)));
    assert!(
        (0.0..1000.).contains(&pos.x) && (0.0..640.).contains(&pos.y),
        "{label}: {pos}"
    );
    frame(ctx, app, pointer_events(pos));
}

fn settle(ctx: &egui::Context, app: &mut DesktopApp) {
    let until = Instant::now() + Duration::from_secs(10);
    while app
        .type_manager
        .as_ref()
        .is_some_and(|m| m.checks.applying || m.checks.pending())
    {
        assert!(Instant::now() < until, "preview did not settle");
        frame(ctx, app, vec![]);
        std::thread::yield_now();
    }
    frame(ctx, app, vec![]);
}

#[test]
fn desktop_apply_is_atomic_and_type_history_preserves_listing_and_annotations() {
    let ctx = context();
    let mut app = semantic_app();
    app.auto_decompile = true;
    app.select_instruction(0x1004);
    app.edit_annotation(
        0x1004,
        crate::session::Annotation {
            comment: "check tag".into(),
            ..Default::default()
        },
    );
    let revision = app.revision;
    let selection = app.selection_generation;
    let source = app.decompiled().to_owned();
    frame(&ctx, &mut app, vec![key_event(Key::T, Modifiers::COMMAND)]);
    assert!(app.navigation_commands_blocked());
    frame(&ctx, &mut app, vec![]);
    click(&ctx, &mut app, "+ Structure");
    settle(&ctx, &mut app);
    frame(&ctx, &mut app, vec![Event::Text("Packet".into())]);
    click(&ctx, &mut app, "+ Field");
    click(&ctx, &mut app, "+ Pointer");
    settle(&ctx, &mut app);
    let manager = app.type_manager.as_ref().unwrap();
    assert_eq!(manager.draft.name(), "Packet");
    let prepared = manager.checks.ready.as_ref().unwrap();
    assert_eq!(prepared.preview.as_ref().unwrap().layout.layout.size, 16);
    assert!(app.types.pristine() && app.revision == revision);
    assert_eq!(app.decompiled(), source);
    click(&ctx, &mut app, "Apply");
    settle(&ctx, &mut app);
    assert_eq!(app.revision, revision + 1);
    assert!(app.dirty() && app.code.is_none());
    assert_eq!(app.view().unwrap().address, 0x1000);
    assert_eq!(app.selected, Some(0x1004));
    assert_eq!(app.selection_generation, selection);
    let id = app
        .types
        .store()
        .find(CategoryId::ROOT, "Packet")
        .unwrap()
        .id;
    for (button, exists) in [("Undo", false), ("Redo", true)] {
        click(&ctx, &mut app, button);
        settle(&ctx, &mut app);
        assert_eq!(app.types.store().get(id).is_some(), exists);
        assert_eq!(
            app.session.as_ref().unwrap().annotations[&0x1004].comment,
            "check tag"
        );
        assert_eq!(app.undo.len(), 1);
    }
    assert_eq!(
        app.queue
            .iter()
            .filter(|q| matches!(q.request, Request::Decompile { address: 0x1000 }))
            .count(),
        1
    );
    click(&ctx, &mut app, "Close");
    assert!(app.type_manager.is_none());
}

#[test]
fn selecting_a_packing_override_recalculates_the_pointer_offset_and_survives_apply() {
    let ctx = context();
    let mut app = keyboard_app();
    app.begin_type_manager();
    let m = app.type_manager.as_mut().unwrap();
    m.act(Action::New(New::Structure), false);
    settle(&ctx, &mut app);
    click(&ctx, &mut app, "+ Field");
    frame(&ctx, &mut app, vec![Event::Text("link".into())]);
    click(&ctx, &mut app, "+ Pointer");
    settle(&ctx, &mut app);
    let layout = |app: &DesktopApp| {
        let m = app.type_manager.as_ref().unwrap();
        let l = &m
            .checks
            .ready
            .as_ref()
            .unwrap()
            .preview
            .as_ref()
            .unwrap()
            .layout;
        (l.layout.size, l.members[1].unwrap().offset)
    };
    assert_eq!(layout(&app), (16, 8));
    click(&ctx, &mut app, "Natural");
    frame(&ctx, &mut app, vec![]);
    click(&ctx, &mut app, "Pack 1");
    settle(&ctx, &mut app);
    assert_eq!(layout(&app), (12, 4));
    click(&ctx, &mut app, "Apply");
    settle(&ctx, &mut app);
    assert!(matches!(
        &app.types.store().records().next().unwrap().kind,
        Kind::Struct(c) if c.packing == crate::type_store::Packing::Value(1)
            && c.fields[1].name == "link"
    ));
    click(&ctx, &mut app, "Pack 1");
    frame(&ctx, &mut app, vec![]);
    click(&ctx, &mut app, "Natural");
    settle(&ctx, &mut app);
    assert_eq!(layout(&app), (16, 8));
}

#[test]
fn manual_offset_input_blocks_partial_and_overlapping_values_until_corrected() {
    let ctx = context();
    let mut app = keyboard_app();
    app.begin_type_manager();
    app.type_manager
        .as_mut()
        .unwrap()
        .act(Action::New(New::Structure), false);
    settle(&ctx, &mut app);
    click(&ctx, &mut app, "+ Field");
    settle(&ctx, &mut app);
    click(&ctx, &mut app, "Natural");
    frame(&ctx, &mut app, vec![]);
    click(&ctx, &mut app, "Manual");
    settle(&ctx, &mut app);
    for (previous, input) in [("0x4", "0x1g"), ("0x1g", "0x1"), ("0x1", "0x4")] {
        click(&ctx, &mut app, previous);
        frame(
            &ctx,
            &mut app,
            vec![
                key_event(Key::A, Modifiers::COMMAND),
                Event::Text(input.into()),
            ],
        );
        frame(
            &ctx,
            &mut app,
            vec![key_event(Key::Enter, Modifiers::COMMAND)],
        );
        settle(&ctx, &mut app);
        let error = app.type_manager.as_ref().unwrap().checks.error.as_deref();
        if input != "0x4" {
            assert!(app.types.pristine() && error.is_some(), "{input}");
        } else {
            assert_eq!(error, None);
            assert!(matches!(
                &app.types.store().records().next().unwrap().kind,
                Kind::Struct(c) if c.packing == crate::type_store::Packing::Disabled
                    && c.fields[1].offset == 4 && c.size == 8
            ));
        }
    }
}

#[test]
fn invalid_drafts_block_apply_and_escape_offers_cancel_or_discard() {
    let ctx = context();
    let mut app = keyboard_app();
    app.begin_type_manager();
    frame(&ctx, &mut app, vec![]);
    click(&ctx, &mut app, "+ Structure");
    settle(&ctx, &mut app);
    frame(&ctx, &mut app, vec![Event::Text("not a C name".into())]);
    frame(
        &ctx,
        &mut app,
        vec![key_event(Key::Enter, Modifiers::COMMAND)],
    );
    settle(&ctx, &mut app);
    assert!(app.type_manager.as_ref().unwrap().checks.error.is_some());
    assert!(app.types.pristine() && !app.dirty());
    click(&ctx, &mut app, "Close");
    frame(&ctx, &mut app, vec![]);
    click(&ctx, &mut app, "Cancel");
    // egui routes Escape to the previous frame's top modal. Present the
    // manager again after the confirmation closes before pressing Escape.
    frame(&ctx, &mut app, vec![]);
    assert!(app.type_manager.as_ref().unwrap().confirm.is_none());
    assert_eq!(
        app.type_manager.as_ref().unwrap().draft.name(),
        "not a C name"
    );
    frame(
        &ctx,
        &mut app,
        vec![key_event(Key::Escape, Modifiers::NONE)],
    );
    frame(&ctx, &mut app, vec![]);
    click(&ctx, &mut app, "Discard changes");
    assert!(app.type_manager.is_none() && app.types.pristine() && !app.dirty());
}

#[test]
fn stale_preview_cannot_replace_a_new_draft_or_another_project() {
    let ctx = context();
    let mut app = keyboard_app();
    app.begin_type_manager();
    let m = app.type_manager.as_mut().unwrap();
    m.act(Action::New(New::Structure), false);
    m.checks.poll(&ctx, &m.types, m.abi, &m.draft);
    m.act(Action::New(New::Enum), true);
    m.act(Action::Apply, false);
    settle(&ctx, &mut app);
    let r = app.types.store().records().next().unwrap();
    assert!(matches!(r.kind, Kind::Enum { .. }));
    let m = app.type_manager.as_mut().unwrap();
    m.act(Action::New(New::Union), false);
    m.act(Action::Apply, false);
    m.checks.poll(&ctx, &m.types, m.abi, &m.draft);
    app.generation += 1;
    app.types = Default::default();
    frame(&ctx, &mut app, vec![]);
    assert!(app.type_manager.is_none() && app.types.pristine());
    app.info.as_mut().unwrap().format = "Mach-O".into();
    app.begin_type_manager();
    assert!(app.type_manager.is_none() && app.status.contains("not supported"));
}

#[test]
fn json_sidecars_cannot_acknowledge_unsaved_type_edits() {
    let ctx = context();
    let mut app = keyboard_app();
    app.begin_type_manager();
    let m = app.type_manager.as_mut().unwrap();
    m.set_draft(
        New::Category.create(&TypeStore::new(), CategoryId::ROOT),
        true,
    );
    m.act(Action::Apply, false);
    settle(&ctx, &mut app);
    app.type_manager = None;
    let session = app.session.clone().unwrap();
    for event in [
        FileEvent::Saved {
            generation: app.generation,
            revision: app.revision,
            result: Ok(Some("notes.json".into())),
        },
        FileEvent::Loaded {
            generation: app.generation,
            revision: app.revision,
            hash: session.binary_sha256.clone(),
            result: Ok(Some((session, "notes.json".into()))),
        },
    ] {
        let (tx, rx) = mpsc::channel();
        app.file_job = Some(rx);
        tx.send(event).unwrap();
        app.poll_files(&ctx);
        assert!(app.dirty());
        assert_eq!(app.types.store().categories().count(), 1);
    }
}

#[test]
fn enum_text_keeps_focus_when_the_layout_preview_is_invalidated() {
    let ctx = context();
    let mut app = keyboard_app();
    app.begin_type_manager();
    let m = app.type_manager.as_mut().unwrap();
    m.act(Action::New(New::Enum), false);
    settle(&ctx, &mut app);
    click(&ctx, &mut app, "VALUE_0");
    for letter in ["A", "B", "C"] {
        frame(&ctx, &mut app, vec![Event::Text(letter.into())]);
    }
    let m = app.type_manager.as_ref().unwrap();
    let Draft::Record(r) = &m.draft else {
        unreachable!()
    };
    let Kind::Enum { values, .. } = &r.kind else {
        unreachable!()
    };
    assert!(values[0].name.contains("ABC"), "{}", values[0].name);
}

#[test]
fn failed_delete_preserves_layout_and_navigation_to_dependent_type() {
    use crate::type_store::{Ty, TypeRecord};
    let ctx = context();
    let mut app = keyboard_app();
    let ((id, alias), _) = app
        .types
        .commit(Abi::X64Gcc, |edit| {
            let id = edit.insert(TypeRecord::new(
                "Number",
                Kind::typedef(Ty::builtin(BuiltinId::Int)),
            ))?;
            let alias = edit.insert(TypeRecord::new("Other", Kind::typedef(Ty::user(id))))?;
            Ok((id, alias))
        })
        .unwrap();
    app.begin_type_manager();
    app.type_manager
        .as_mut()
        .unwrap()
        .act(Action::Select(Item::Record(id)), false);
    settle(&ctx, &mut app);
    let before = app.types.clone();
    app.type_manager.as_mut().unwrap().act(Action::Delete, true);
    settle(&ctx, &mut app);
    let m = app.type_manager.as_ref().unwrap();
    assert!(m.checks.error.as_ref().unwrap().contains("Other"));
    assert!(m.checks.ready.as_ref().unwrap().preview.is_some());
    assert!(app.types.same_snapshot(&before) && !app.dirty());
    click(&ctx, &mut app, "Uses 0 · Used by 1");
    frame(&ctx, &mut app, vec![]);
    // The popup is the only place in this view containing this action label.
    click(&ctx, &mut app, "Used by");
    settle(&ctx, &mut app);
    assert_eq!(
        app.type_manager.as_ref().unwrap().draft.item(),
        Some(Item::Record(alias))
    );
}

#[test]
fn a_new_alias_uses_the_selected_builtin_and_target_abi() {
    for (format, bytes) in [("ELF", 8), ("PE", 4)] {
        let ctx = context();
        let mut app = keyboard_app();
        app.info.as_mut().unwrap().format = format.into();
        app.begin_type_manager();
        frame(&ctx, &mut app, vec![]);
        click(&ctx, &mut app, "unsigned long");
        click(&ctx, &mut app, "Create typedef…");
        settle(&ctx, &mut app);
        frame(&ctx, &mut app, vec![Event::Text("Counter".into())]);
        frame(
            &ctx,
            &mut app,
            vec![key_event(Key::Enter, Modifiers::COMMAND)],
        );
        settle(&ctx, &mut app);
        let store = app.types.store();
        let r = store.find(CategoryId::ROOT, "Counter").unwrap();
        assert_eq!(
            r.kind,
            Kind::typedef(crate::type_store::Ty::builtin(BuiltinId::ULong))
        );
        let m = app.type_manager.as_ref().unwrap();
        assert_eq!(
            m.checks
                .ready
                .as_ref()
                .unwrap()
                .preview
                .as_ref()
                .unwrap()
                .layout
                .layout
                .size,
            bytes
        );
    }
}
