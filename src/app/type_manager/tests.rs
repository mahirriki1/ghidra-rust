use super::*;
use crate::app::tests::{key_event, keyboard_app, pointer_events, rendered_text, semantic_app};
use crate::app::{DesktopApp, FileEvent, Request};
use crate::type_store::TypeStore;
use egui::{Event, Key, Modifiers};
use std::{sync::mpsc, time::Instant};

mod imports;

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
            app.poll_files(ctx);
            app.file_dialogs.show(ctx);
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
    while app.file_job.is_some()
        || app
            .type_manager
            .as_ref()
            .is_some_and(|m| m.checks.applying || m.checks.pending())
    {
        let output = frame(ctx, app, vec![]);
        assert!(
            Instant::now() < until,
            "preview did not settle: {:?}",
            rendered_text(&output)
        );
        std::thread::yield_now();
    }
    frame(ctx, app, vec![]);
}

#[test]
fn recovered_layout_is_a_reviewed_draft_with_no_automatic_assignment() {
    use crate::semantic::{
        AccessKind, LocalIdentity, LocalStorage, LocalVariable, RecoveryFact, SemanticInfo,
    };
    let ctx = context();
    let mut app = semantic_app();
    app.auto_decompile = true;
    let original = app.revision;
    let facts =
        [(0, 1, 0x1000), (4, 4, 0x1004), (8, 8, 0x1008)].map(|(offset, bytes, pc)| RecoveryFact {
            local: 0,
            offset,
            bytes,
            pc,
            kind: AccessKind::FieldRead,
        });
    let semantics = SemanticInfo {
        recovery: facts.into(),
        locals: vec![LocalVariable {
            identity: LocalIdentity {
                function: 0x1000,
                engine: crate::semantic::LOCAL_FINGERPRINT.into(),
                storage: LocalStorage::Register,
                offset: 8,
                size: 8,
                verification: "a".repeat(64),
            },
            name: "reading".into(),
            signature_parameter: None,
        }],
        ..Default::default()
    };
    crate::app::tests::show_code(&mut app, "void sample() {}", vec![], semantics);
    let revision = app.code_text_revision;
    app.begin_recovered_structure(0, revision.wrapping_add(1));
    assert!(app.type_manager.is_none());
    app.saved_analysis = true;
    app.begin_recovered_structure(0, revision);
    assert!(app.type_manager.is_none());
    app.saved_analysis = false;
    app.begin_recovered_structure(0, revision);
    settle(&ctx, &mut app);
    let manager = app.type_manager.as_ref().unwrap();
    let ready = manager
        .checks
        .ready
        .as_ref()
        .expect("valid candidate draft");
    assert_eq!(ready.preview.as_ref().unwrap().layout.layout.size, 16);
    assert!(app.types.pristine() && app.revision == original);
    assert!(app.code.is_some());
    click(&ctx, &mut app, "Apply");
    settle(&ctx, &mut app);
    assert_eq!(app.revision, original + 1);
    assert!(app.types.store().local_types().is_empty());
    assert!(
        app.types
            .store()
            .find(CategoryId::ROOT, "NewStructure")
            .is_some()
    );
    assert!(app.code.is_none());
    click(&ctx, &mut app, "Undo");
    settle(&ctx, &mut app);
    assert!(
        app.types
            .store()
            .find(CategoryId::ROOT, "NewStructure")
            .is_none()
    );
}

#[test]
fn prototype_dependencies_are_checked_before_type_history_or_callers_change() {
    use crate::signatures::{
        FunctionSignature, SIGNATURE_FINGERPRINT, SignatureBase, SignatureType,
    };
    use crate::type_store::{Ty, TypeRecord};
    let ctx = context();
    let mut app = semantic_app();
    let (id, _) = app
        .types
        .commit(Abi::X64Gcc, |tx| {
            tx.insert(TypeRecord::new(
                "Gain",
                Kind::typedef(Ty::builtin(BuiltinId::Float)),
            ))
        })
        .unwrap();
    let mut sig = FunctionSignature {
        function: 0x1000,
        abi: Abi::X64Gcc.language().into(),
        engine: SIGNATURE_FINGERPRINT.into(),
        return_type: SignatureType {
            base: SignatureBase::Project(id),
            pointer_depth: 0,
        },
        convention: Default::default(),
        arguments: Default::default(),
        type_context: String::new(),
        parameters: vec![],
    };
    sig.bind_types(&app.types).unwrap();
    let session = app.session.as_mut().unwrap();
    session.signatures = vec![sig.clone()];
    session.upgrade_version();
    app.results.signatures_committed(&session.signatures);
    app.select_instruction(0x1004);
    let before = app.types.clone();
    let revision = app.revision;
    app.begin_type_manager();
    app.type_manager
        .as_mut()
        .unwrap()
        .act(Action::Select(Item::Record(id)), true);
    settle(&ctx, &mut app);
    for action in [Action::Delete, Action::Undo] {
        app.type_manager.as_mut().unwrap().act(action, true);
        settle(&ctx, &mut app);
        let checks = &app.type_manager.as_ref().unwrap().checks;
        assert!(
            checks
                .error
                .as_deref()
                .is_some_and(|e| e.contains("before deleting"))
        );
        assert!(app.types.same_snapshot(&before));
        assert!(app.types.can_undo() && !app.types.can_redo());
        assert_eq!(app.revision, revision);
        assert!(app.view().is_some() && app.code.is_some());
    }
    let manager = app.type_manager.as_mut().unwrap();
    let Draft::Record(draft) = &mut manager.draft else {
        panic!()
    };
    draft.kind = Kind::typedef(Ty::builtin(BuiltinId::UInt64));
    manager.edited();
    manager.act(Action::Apply, true);
    settle(&ctx, &mut app);
    let changed = &app.session.as_ref().unwrap().signatures[0];
    changed.check_types(&app.types).unwrap();
    assert_ne!(changed.type_context, sig.type_context);
    assert_eq!(app.revision, revision + 1);
    assert!(app.view().is_none() && app.code.is_none());
    assert_eq!(app.signature_restore_pc, Some((0x1000, 0x1004)));
    assert!(
        app.queue
            .iter()
            .any(|q| matches!(q.request, Request::Graph { address: 0x1000 }))
    );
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
    )
    .unwrap();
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
        assert_eq!(app.undo.len(), 1 + usize::from(exists));
        assert_eq!(app.redo.len(), usize::from(!exists));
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
    assert_eq!(app.type_manager.as_ref().unwrap().abi, Abi::X64Darwin);
    let m = app.type_manager.as_mut().unwrap();
    m.act(Action::New(New::Structure), false);
    m.act(Action::Apply, false);
    settle(&ctx, &mut app);
    assert_eq!(app.types.store().len(), 1);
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
        assert!(app.manager_history_allowed(false));
    }
}

#[test]
fn pasting_an_overlong_enum_value_blocks_apply_until_corrected() {
    let ctx = context();
    let mut app = keyboard_app();
    app.begin_type_manager();
    app.type_manager
        .as_mut()
        .unwrap()
        .act(Action::New(New::Enum), false);
    settle(&ctx, &mut app);
    let revision = app.revision;
    // The first 64 characters spell 7, but the entire paste spells 73.
    let prefix = format!("{:064}", 7);
    click(&ctx, &mut app, "0");
    frame(
        &ctx,
        &mut app,
        vec![
            key_event(Key::A, Modifiers::COMMAND),
            Event::Paste(format!("{prefix}3")),
        ],
    );
    click(&ctx, &mut app, "Apply");
    settle(&ctx, &mut app);
    assert!(app.types.pristine() && !app.dirty());
    assert_eq!(app.revision, revision);
    let manager = app.type_manager.as_ref().unwrap();
    assert!(manager.checks.error.is_some());
    assert!(matches!(
        &manager.draft,
        Draft::Record(r) if matches!(&r.kind, Kind::Enum { values, .. } if values[0].value == 0)
    ));

    // A deliberate edit at the exact limit can still be applied.
    click(&ctx, &mut app, "Reset value");
    click(&ctx, &mut app, "0");
    frame(
        &ctx,
        &mut app,
        vec![key_event(Key::A, Modifiers::COMMAND), Event::Paste(prefix)],
    );
    click(&ctx, &mut app, "Apply");
    settle(&ctx, &mut app);
    assert_eq!(app.revision, revision + 1);
    assert!(matches!(
        &app.types.store().records().next().unwrap().kind,
        Kind::Enum { values, .. } if values[0].value == 7
    ));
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

fn variable_app() -> (DesktopApp, crate::semantic::LocalIdentity) {
    use crate::semantic::{
        LOCAL_FINGERPRINT, LocalIdentity, LocalStorage, LocalVariable, SemanticInfo, SemanticToken,
        TokenKind,
    };
    let mut app = semantic_app();
    let id = LocalIdentity {
        function: 0x1000,
        storage: LocalStorage::Stack,
        engine: LOCAL_FINGERPRINT.into(),
        offset: (-12i64) as u64,
        size: 4,
        verification: "2".repeat(64),
    };
    let text = "uint4 index;";
    crate::app::tests::show_code(
        &mut app,
        text,
        Vec::new(),
        SemanticInfo {
            locals: vec![LocalVariable {
                identity: id.clone(),
                name: "index".into(),
                signature_parameter: None,
            }],
            tokens: vec![SemanticToken {
                start: 6,
                end: 11,
                kind: TokenKind::Local { local: Some(0) },
            }],
            ..Default::default()
        },
    );
    app.select_decompiled_byte(7);
    (app, id)
}

fn data_app() -> DesktopApp {
    with_data_section(keyboard_app())
}

#[test]
fn immediate_manager_actions_follow_the_last_committed_type_step() {
    let ctx = context();
    let mut app = keyboard_app();
    let (id, _) = app
        .types
        .commit(Abi::X64Gcc, |edit| {
            edit.add_category(CategoryId::ROOT, "packet")
        })
        .unwrap();
    app.record_edit(crate::app::Edit {
        types: app.types.step(false).cloned(),
        ..Default::default()
    });
    app.begin_type_manager();
    for (action, present) in [(Action::Undo, false), (Action::Redo, true)] {
        let manager = app.type_manager.as_mut().unwrap();
        manager.act(action, false);
        let previous = app.revision;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while app.revision == previous {
            assert!(std::time::Instant::now() < deadline, "{}", app.status);
            frame(&ctx, &mut app, vec![]);
            std::thread::yield_now();
        }
        assert_eq!(app.types.store().category(id).is_some(), present);
        // No extra render between publication and the next action.
    }
}

#[test]
fn project_history_interleaves_annotations_and_types_without_crossing_a_new_branch() {
    use crate::session::Annotation;
    let ctx = context();
    let mut app = keyboard_app();
    let (id, _) = app
        .types
        .commit(Abi::X64Gcc, |edit| {
            edit.add_category(CategoryId::ROOT, "wire")
        })
        .unwrap();
    app.record_edit(crate::app::Edit {
        types: app.types.step(false).cloned(),
        ..Default::default()
    });
    let annotation = Annotation {
        comment: "keep me".into(),
        ..Default::default()
    };
    app.edit_annotation(0x1001, annotation.clone()).unwrap();
    assert!(!app.manager_history_allowed(false));
    app.begin_type_manager();
    frame(&ctx, &mut app, vec![]);
    let manager = app.type_manager.as_mut().unwrap();
    manager.act(Action::Undo, false);
    assert!(!manager.checks.applying);
    click(&ctx, &mut app, "Close");
    app.undo(&ctx);
    assert!(app.manager_history_allowed(false));
    assert!(app.session.as_ref().unwrap().annotations.is_empty());
    app.undo(&ctx);
    settle(&ctx, &mut app);
    assert!(app.type_manager.is_none());
    assert!(app.types.store().category(id).is_none());
    assert_eq!((app.undo.len(), app.redo.len()), (0, 2));
    frame(
        &ctx,
        &mut app,
        vec![key_event(Key::Z, Modifiers::COMMAND | Modifiers::SHIFT)],
    );
    settle(&ctx, &mut app);
    assert_eq!(app.types.store().category(id).unwrap().name, "wire");
    frame(&ctx, &mut app, vec![key_event(Key::Y, Modifiers::COMMAND)]);
    assert_eq!(
        app.session.as_ref().unwrap().annotations.get(&0x1001),
        Some(&annotation)
    );
    app.undo(&ctx);
    app.undo(&ctx);
    settle(&ctx, &mut app);
    assert!(app.types.can_redo());
    app.edit_annotation(0x1002, annotation.clone()).unwrap();
    assert!(!app.can_redo_edit() && !app.types.can_redo());
    app.redo(&ctx);
    assert!(app.types.store().category(id).is_none());
    app.edit_annotation(0x1003, annotation.clone()).unwrap();
    app.undo(&ctx);
    let rev = app.revision;
    app.edit_annotation(0x1002, annotation).unwrap();
    assert_eq!(app.revision, rev);
    assert!(app.can_redo_edit(), "no-op edits must preserve redo");
}

fn with_data_section(mut app: DesktopApp) -> DesktopApp {
    let info = app.info.as_mut().unwrap();
    info.sections.push(crate::model::SectionInfo {
        arm_mode: None,
        name: ".data".into(),
        address: 0x2000,
        file_offset: 256,
        size: 64,
        file_size: 32,
        executable: false,
    });
    info.file_len += 32;
    app
}

fn global_app() -> DesktopApp {
    use crate::semantic::{GlobalToken, SemanticInfo};
    let mut app = with_data_section(semantic_app());
    let text = "int entry() { return word.member + word; }";
    let start = text.find("word").unwrap();
    crate::app::tests::show_code(
        &mut app,
        text,
        vec![crate::model::CodeMapping {
            start,
            end: text.find(';').unwrap(),
            addresses: vec![0x1004, 0x1008],
        }],
        SemanticInfo {
            globals: vec![GlobalToken {
                start,
                end: start + 4,
                address: 0x2028,
            }],
            ..Default::default()
        },
    );
    app.select_decompiled_byte(start + 2);
    app
}

#[test]
fn type_key_on_a_global_retypes_data_but_keeps_the_displayed_instruction() {
    use crate::type_store::{Ty, TypeRecord};
    let ctx = context();
    let mut app = global_app();
    app.auto_decompile = false;
    app.set_listing_scope(crate::app::program_listing::ListingScope::Program);
    let (alias, _) = app
        .types
        .commit(Abi::X64Gcc, |edit| {
            edit.insert(TypeRecord::new(
                "GlobalWord",
                Kind::typedef(Ty::builtin(BuiltinId::UInt32)),
            ))
        })
        .unwrap();
    let history = app.history.clone();
    let generation = app.selection_generation;
    assert_eq!(app.selected, Some(0x1004));
    assert_eq!(app.semantic.addresses, [0x1004, 0x1008].into());
    frame(&ctx, &mut app, vec![key_event(Key::T, Modifiers::NONE)]);
    settle(&ctx, &mut app);
    assert!(app.type_manager.as_ref().unwrap().editing_displayed_code());
    click(&ctx, &mut app, "uint8_t");
    frame(&ctx, &mut app, vec![]);
    frame(&ctx, &mut app, vec![Event::Text("GlobalWord".into())]);
    frame(&ctx, &mut app, vec![key_event(Key::Enter, Modifiers::NONE)]);
    settle(&ctx, &mut app);
    click(&ctx, &mut app, "Apply");
    settle(&ctx, &mut app);
    assert_eq!(app.types.store().memory_types()[&0x2028], Ty::user(alias));
    assert!(app.types.store().local_types().is_empty());
    assert_eq!(app.history, history);
    assert_eq!(app.selection_generation, generation);
    assert_eq!(app.selected, Some(0x1004));
    assert!(app.selected_global.is_none() && app.code.is_none());
    assert_eq!(app.queue.len(), 1);
    assert!(matches!(
        app.queue[0].request,
        Request::Decompile { address: 0x1000 }
    ));
}

#[test]
fn global_selection_requires_the_verified_name_and_expires_with_the_render() {
    let ctx = context();
    let mut app = global_app();
    let global = app.selected_global.unwrap();
    // The member suffix and identical text elsewhere carry the same
    // instruction mapping, but neither is the verified global name.
    for byte in [
        global.end,
        global.end + 2,
        app.decompiled().rfind("word").unwrap(),
    ] {
        app.select_decompiled_byte(byte);
        app.apply_selected_type();
        assert!(app.selected_global.is_none() && app.type_manager.is_none());
    }
    app.select_decompiled_byte(global.start);
    app.select_instruction(0x1004);
    app.apply_selected_type();
    assert!(app.selected_global.is_none() && app.type_manager.is_none());

    app.select_decompiled_byte(global.start);
    app.apply_selected_type();
    settle(&ctx, &mut app);
    app.type_manager.as_mut().unwrap().checks.apply();
    let replacement = global_app().code.unwrap();
    app.adopt_decompilation(replacement, crate::result_store::ResultOrigin::Computed);
    frame(&ctx, &mut app, vec![]);
    assert!(app.selected_global.is_none() && app.type_manager.is_none());
    assert!(app.status.contains("decompilation changed"));
    assert!(!app.types.store().has_assignments());
}

#[test]
fn refreshing_a_global_does_not_retarget_shortcuts_to_an_old_hex_selection() {
    let ctx = context();
    let mut app = global_app();
    let start = app.selected_global.unwrap().start;
    app.tab = crate::app::Tab::Hex;
    app.hex
        .go_to_span(0x2004, 4, &app.info.as_ref().unwrap().sections);
    app.select_decompiled_byte(start);
    let replacement = global_app().code.unwrap();
    app.clear_decompilation();
    app.apply_selected_type();
    assert!(app.type_manager.is_none());
    app.adopt_decompilation(replacement, crate::result_store::ResultOrigin::Computed);
    frame(&ctx, &mut app, vec![key_event(Key::T, Modifiers::NONE)]);
    assert!(app.type_manager.is_none());
    assert!(app.status.contains("verified variable or global"));
    app.focus_hex();
    app.apply_selected_type();
    let editor = app.type_manager.as_ref().unwrap().editor.as_ref().unwrap();
    assert_eq!(editor.location, Some(0x2004));
}

#[test]
fn applied_stack_offsets_are_signed_at_the_programs_address_width() {
    use super::assignment::Target;
    let (_, mut id) = variable_app();
    let negative = "0x1000  ·  stack -0xc  ·  4 B";
    assert_eq!(
        Target::Variable(id.clone()).description(Abi::X64Gcc),
        negative
    );
    id.offset = u64::from((-12i32) as u32);
    assert_eq!(
        Target::Variable(id.clone()).description(Abi::X86Windows),
        negative
    );
    assert_eq!(
        Target::Variable(id).description(Abi::X64Gcc),
        "0x1000  ·  stack +0xfffffff4  ·  4 B"
    );
}

#[test]
fn apply_key_and_picker_retype_only_a_verified_variable_and_reject_width_changes() {
    use crate::type_store::{Kind, Ty, TypeRecord};
    let ctx = context();
    let (mut app, id) = variable_app();
    let (count, _) = app
        .types
        .commit(Abi::X64Gcc, |edit| {
            edit.insert(TypeRecord::new(
                "LoopIndex",
                Kind::typedef(Ty::builtin(BuiltinId::UInt32)),
            ))
        })
        .unwrap();
    frame(&ctx, &mut app, vec![key_event(Key::T, Modifiers::NONE)]);
    settle(&ctx, &mut app);
    click(&ctx, &mut app, "+ Pointer");
    settle(&ctx, &mut app);
    assert!(app.type_manager.as_ref().unwrap().checks.error.is_some());
    frame(
        &ctx,
        &mut app,
        vec![key_event(Key::Enter, Modifiers::COMMAND)],
    );
    assert!(app.types.store().local_types().is_empty() && app.code.is_some());
    click(&ctx, &mut app, "Remove layer");
    settle(&ctx, &mut app);
    click(&ctx, &mut app, "uint32_t");
    frame(&ctx, &mut app, vec![]);
    frame(&ctx, &mut app, vec![Event::Text("LoopIndex".into())]);
    frame(&ctx, &mut app, vec![key_event(Key::Enter, Modifiers::NONE)]);
    settle(&ctx, &mut app);
    assert_eq!(
        app.type_manager
            .as_ref()
            .unwrap()
            .checks
            .ready
            .as_ref()
            .unwrap()
            .types
            .store()
            .local_types()[&id],
        Ty::user(count)
    );
    click(&ctx, &mut app, "Apply");
    settle(&ctx, &mut app);
    assert!(app.type_manager.is_none() && app.code.is_none());
    assert_eq!(app.types.store().local_types()[&id], Ty::user(count));
    assert!(app.dirty());
    app.begin_type_manager();
    settle(&ctx, &mut app);
    for (command, exists) in [("Undo", false), ("Redo", true)] {
        click(&ctx, &mut app, command);
        settle(&ctx, &mut app);
        assert_eq!(app.types.store().local_types().contains_key(&id), exists);
    }
    // A stale local remains removable even when the new render omits it.
    click(&ctx, &mut app, "Applied types (1)");
    settle(&ctx, &mut app);
    let out = frame(&ctx, &mut app, vec![]);
    let row = rendered_text(&out)
        .into_iter()
        .find(|s| s.contains("/LoopIndex") && s.contains("stack"))
        .expect("assignment row");
    click(&ctx, &mut app, &row);
    settle(&ctx, &mut app);
    click(&ctx, &mut app, "Clear type");
    settle(&ctx, &mut app);
    assert!(app.types.store().local_types().is_empty());
    assert!(app.types.store().get(count).is_some());
}

#[test]
fn editing_a_displayed_local_requeues_a_stopped_worker_in_manual_mode() {
    let ctx = context();
    let (mut app, id) = variable_app();
    app.auto_decompile = false;
    app.stop_worker();
    assert!(app.code.is_some());
    app.apply_selected_type();
    settle(&ctx, &mut app);
    click(&ctx, &mut app, "Apply");
    settle(&ctx, &mut app);
    assert!(app.types.store().local_types().contains_key(&id));
    assert_eq!(app.queue.len(), 1);
    assert!(
        matches!(app.queue[0].request, Request::Decompile { address } if address == id.function)
    );
}

#[test]
fn new_inventory_waits_for_the_active_variable_draft_then_reloads() {
    let ctx = context();
    let (mut app, _) = variable_app();
    app.results.open(&"a".repeat(64), &[]);
    app.apply_selected_type();
    app.update_result_inputs(crate::function_results::Invalidation::Inventory);
    let selection = app.selection_generation;
    settle(&ctx, &mut app);
    app.poll_worker(&ctx);
    assert!(app.results.preparing());
    assert_eq!(selection, app.selection_generation);
    assert_eq!(app.decompiled(), "uint4 index;");
    click(&ctx, &mut app, "Cancel");
    assert!(app.type_manager.is_none());
    let until = Instant::now() + Duration::from_secs(5);
    while app.results.preparing() {
        assert!(Instant::now() < until);
        app.poll_worker(&ctx);
        std::thread::yield_now();
    }
    assert_ne!(selection, app.selection_generation);
}

#[test]
fn retyping_draft_expires_with_its_source_render() {
    let ctx = context();
    let (mut app, _) = variable_app();
    app.apply_selected_type();
    settle(&ctx, &mut app);
    app.type_manager.as_mut().unwrap().checks.apply();
    app.clear_decompilation();
    frame(&ctx, &mut app, vec![]);
    assert!(app.type_manager.is_none() && !app.types.store().has_assignments());
    assert!(app.status.contains("decompilation changed"));
}

#[test]
fn array_count_undo_history_does_not_cross_assignment_dialogs() {
    use crate::type_store::Ty;
    let ctx = context();
    let mut app = data_app();
    let array = |n| Ty::array(Ty::builtin(BuiltinId::UInt8), n);
    app.types
        .commit(Abi::X64Gcc, |edit| {
            edit.set_memory_type(0x2000, Some(array(4)))?;
            edit.set_memory_type(0x2010, Some(array(7)))
        })
        .unwrap();
    app.begin_memory_type(0x2000);
    settle(&ctx, &mut app);
    click(&ctx, &mut app, "4");
    frame(
        &ctx,
        &mut app,
        vec![
            key_event(Key::A, Modifiers::COMMAND),
            Event::Text("9".into()),
        ],
    );
    settle(&ctx, &mut app);
    let preview = |app: &DesktopApp, base| {
        app.type_manager
            .as_ref()
            .unwrap()
            .checks
            .ready
            .as_ref()
            .unwrap()
            .types
            .store()
            .memory_types()[&base]
            .clone()
    };
    assert_eq!(preview(&app, 0x2000), array(9));
    click(&ctx, &mut app, "Cancel");
    app.begin_memory_type(0x2010);
    settle(&ctx, &mut app);
    click(&ctx, &mut app, "7");
    frame(&ctx, &mut app, vec![key_event(Key::Z, Modifiers::COMMAND)]);
    settle(&ctx, &mut app);
    assert_eq!(preview(&app, 0x2010), array(7));
    assert_eq!(app.types.store().memory_types()[&0x2000], array(4));
}

#[test]
fn memory_editor_guards_code_section_ends_interior_edits_and_resized_definitions() {
    use crate::type_store::{Kind, Ty, TypeRecord};
    let ctx = context();
    let mut app = data_app();
    assert!(app.memory_type_available(0x1012).is_err());
    assert!(app.memory_type_available(0x1100).is_err());
    assert!(app.memory_type_available(0x2040).is_err());
    app.begin_memory_type(0x203f);
    settle(&ctx, &mut app);
    click(&ctx, &mut app, "+ Array");
    settle(&ctx, &mut app);
    assert!(app.type_manager.as_ref().unwrap().checks.error.is_some());
    click(&ctx, &mut app, "Cancel");
    assert!(!app.types.store().has_assignments());
    let (alias, _) = app
        .types
        .commit(Abi::X64Gcc, |edit| {
            let id = edit.insert(TypeRecord::new(
                "Word",
                Kind::typedef(Ty::builtin(BuiltinId::UInt32)),
            ))?;
            edit.set_memory_type(0x203c, Some(Ty::user(id)))?;
            Ok(id)
        })
        .unwrap();
    app.begin_type_manager();
    let manager = app.type_manager.as_mut().unwrap();
    manager.act(Action::Select(Item::Record(alias)), false);
    let Draft::Record(record) = &mut manager.draft else {
        panic!()
    };
    record.kind = Kind::typedef(Ty::builtin(BuiltinId::UInt64));
    manager.edited();
    settle(&ctx, &mut app);
    assert!(
        app.type_manager
            .as_ref()
            .unwrap()
            .checks
            .error
            .as_deref()
            .is_some_and(|message| message.contains("data section"))
    );
    assert_eq!(app.types.store().memory_at(0x203f).unwrap().2, 4);
    app.type_manager = None;
    app.begin_memory_type(0x203f);
    settle(&ctx, &mut app);
    click(&ctx, &mut app, "Clear type");
    settle(&ctx, &mut app);
    assert!(app.type_manager.is_none() && app.types.store().memory_types().is_empty());
}

#[test]
fn typing_a_hex_span_starts_at_the_first_selected_byte_and_preserves_the_span() {
    let ctx = context();
    let mut app = data_app();
    app.open_data(0x2005, 6, &ctx);
    let focus = app.hex.focused_span();
    assert_eq!(focus, Some((0x2005, 6)));
    app.apply_selected_type();
    settle(&ctx, &mut app);
    click(&ctx, &mut app, "+ Array");
    settle(&ctx, &mut app);
    click(&ctx, &mut app, "Apply");
    settle(&ctx, &mut app);
    let (base, _, size) = app.types.store().memory_at(0x2008).unwrap();
    assert_eq!((base, size), (0x2005, 4));
    assert_eq!(app.hex.focused_span(), focus);
    assert!(
        !app.queue
            .iter()
            .any(|q| matches!(q.request, Request::Decompile { .. }))
    );
}
