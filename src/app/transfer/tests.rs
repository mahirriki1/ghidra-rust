use super::*;
use crate::app::tests::keyboard_app;

fn add(proposals: &mut Candidates, address: u64, value: Field) {
    proposals.offer(None, Some(address), value).unwrap();
}

fn prepared(app: &DesktopApp, proposals: Vec<Proposal>) -> Batch {
    Batch::prepare(
        app.info.clone().unwrap(),
        app.session.clone().unwrap(),
        proposals,
    )
    .unwrap()
}

fn values(items: Candidates) -> Vec<Proposal> {
    items.entries.into_values().flatten().collect()
}

#[test]
fn note_color_conflicts_are_reviewed_with_their_text_and_function_notes_require_entries() {
    let mut app = keyboard_app();
    let ctx = egui::Context::default();
    let mut note = Annotation {
        plate_comment: "shared".into(),
        ..Default::default()
    };
    note.note_colors[CommentKind::Plate as usize] = Some([1, 2, 3]);
    app.edit_annotation(0x1000, note.clone()).unwrap();
    let mut proposals = Candidates::default();
    let mut origin = note.clone();
    origin.note_colors[CommentKind::Plate as usize] = Some([6, 7, 8]);
    origin.function_note = "entry only".into();
    origin.note_colors[CommentKind::Function as usize] = Some([45, 46, 47]);
    for (pc, kind) in [
        (0x1000, CommentKind::Plate),
        (0x1000, CommentKind::Function),
        (0x1007, CommentKind::Function),
    ] {
        add(
            &mut proposals,
            pc,
            Slot::Comment(kind).read(&origin).unwrap(),
        );
    }
    let binding = Binding::capture(&app, None).unwrap();
    let mut review = Review::new(
        &app,
        binding.clone(),
        Incoming {
            origin: "notes".into(),
            proposals,
        },
    )
    .unwrap();
    review.select_additions();
    let choices = review.proposals();
    assert_eq!(choices.len(), 1);
    let batch = prepared(&app, choices);
    app.finish_transfer(
        Reply {
            binding,
            result: Ok(Some(Stage::Apply(batch))),
        },
        &ctx,
    );
    assert_eq!(
        app.note_at(0x1000).unwrap().note_colors[3..],
        [Some([1, 2, 3]), Some([45, 46, 47])]
    );
    assert!(app.note_at(0x1007).is_none());
    app.undo(&ctx);
    assert_eq!(app.note_at(0x1000), Some(&note));
}

#[test]
fn additions_preserve_manual_values_and_one_undo_restores_all_affected_addresses() {
    let mut app = keyboard_app();
    let ctx = egui::Context::default();
    app.edit_annotation(
        0x1000,
        Annotation {
            label: "original".into(),
            comment: "keep".into(),
            ..Default::default()
        },
    )
    .unwrap();
    let before = app.session.as_ref().unwrap().annotations.clone();
    let mut proposals = Candidates::default();
    add(&mut proposals, 0x1000, Field::Label("new_name".into()));
    add(
        &mut proposals,
        0x1000,
        Field::Comment(CommentKind::EndOfLine, "replace".into()),
    );
    add(
        &mut proposals,
        0x1000,
        Field::Comment(CommentKind::Post, "new".into()),
    );
    add(&mut proposals, 0x1000, Field::Tags(vec!["triage".into()]));
    add(&mut proposals, 0x1007, Field::AddressColor([5, 55, 200]));
    add(
        &mut proposals,
        0x1040,
        Field::Label("overwrites_an_inventory_name".into()),
    );
    add(&mut proposals, 0x1008, Field::FunctionColor([1, 2, 3]));
    add(
        &mut proposals,
        0x3000,
        Field::Comment(CommentKind::Pre, "unmapped".into()),
    );
    let binding = Binding::capture(&app, None).unwrap();
    let input = Incoming {
        origin: "original input".into(),
        proposals,
    };
    let mut review = Review::new(&app, binding.clone(), input).unwrap();
    review.select_additions();
    assert_eq!(app.session.as_ref().unwrap().annotations, before);
    let choices = review.proposals();
    assert_eq!(choices.len(), 3);
    let batch = prepared(&app, choices);
    app.finish_transfer(
        Reply {
            binding,
            result: Ok(Some(Stage::Apply(batch))),
        },
        &ctx,
    );
    let after = app.session.as_ref().unwrap().annotations.clone();
    assert_eq!(after[&0x1000].label, "original");
    assert_eq!(after[&0x1000].comment, "keep");
    assert_eq!(after[&0x1000].post_comment, "new");
    assert_eq!(after[&0x1000].marks.tags, ["triage"]);
    assert_eq!(after[&0x1007].marks.address_color, Some([5, 55, 200]));
    assert_eq!(after.len(), 2);
    app.undo(&ctx);
    assert_eq!(app.session.as_ref().unwrap().annotations, before);
    app.redo(&ctx);
    assert_eq!(app.session.as_ref().unwrap().annotations, after);
    assert_eq!(app.session.as_ref().unwrap().version, 5);
}

#[test]
fn rename_batch_restores_exact_inventory_and_sidecar_replacement_retires_stale_steps() {
    let mut app = keyboard_app();
    let ctx = egui::Context::default();
    let mut proposals = Candidates::default();
    for (pc, name) in [(0x1000, "first"), (0x1040, "second")] {
        add(&mut proposals, pc, Field::Label(name.into()));
    }
    let batch = prepared(&app, values(proposals));
    let inverse = app.swap_annotations(batch, &ctx);
    app.record_edit(inverse);
    assert_eq!(app.info.as_ref().unwrap().functions[1].name, "second");
    app.undo(&ctx);
    assert_eq!(app.info.as_ref().unwrap().functions[0].name, "entry");
    assert_eq!(app.info.as_ref().unwrap().functions[1].name, "next");
    assert!(app.session.as_ref().unwrap().annotations.is_empty());
    app.redo(&ctx);
    let mut next = app.session.clone().unwrap();
    next.annotations.get_mut(&0x1000).unwrap().label = "other".into();
    app.reconcile_sidecar_history(&next, false, false);
    assert!(!app.can_undo_edit());
}

#[test]
fn a_late_discovery_cannot_reverse_transferred_names_or_their_undo_and_redo() {
    let ctx = egui::Context::default();
    let mut app = keyboard_app();
    let mut proposals = Candidates::default();
    for (pc, name) in [(0x1040, "other"), (0x1000, "start")] {
        add(&mut proposals, pc, Field::Label(name.into()));
    }
    let batch = prepared(&app, values(proposals));
    let mut first = Some(batch);
    // The annotation editor belongs to an unrelated instruction.
    app.comment_draft_address = Some(0x1010);
    app.comment_edit = "local draft".into();
    for (step, names) in [["start", "other"], ["entry", "next"], ["start", "other"]]
        .into_iter()
        .enumerate()
    {
        crate::app::tests::defer_current_inventory(&mut app);
        for address in [0x1000, 0x1040] {
            app.queue.push_back(
                Request::Rename {
                    address,
                    name: "stale".into(),
                }
                .into(),
            );
        }
        match step {
            0 => {
                let inverse = app.swap_annotations(first.take().unwrap(), &ctx);
                app.record_edit(inverse);
            }
            1 => app.undo(&ctx),
            _ => app.redo(&ctx),
        }
        assert!(
            app.queue
                .iter()
                .all(|q| !matches!(q.request, Request::Rename { .. }))
        );
        app.stop_worker();
        app.poll_discovery(&ctx);
        assert_eq!(app.status, "Discovery batch committed");
        assert_eq!(app.inventory_base(), None);
        for (function, name) in app.info.as_ref().unwrap().functions.iter().zip(names) {
            assert_eq!(function.name, name);
        }
        assert_eq!(app.comment_draft_address, Some(0x1010));
        assert_eq!(app.comment_edit, "local draft");
    }
}

#[test]
fn changes_at_the_same_address_refresh_clean_fields_and_preserve_independent_drafts() {
    let mut app = keyboard_app();
    let ctx = egui::Context::default();
    let pc = 0x1000;
    app.comment_draft_address = Some(pc);
    app.comment_edit = "in progress".into();
    app.switch_comment_kind(CommentKind::Pre);
    app.comment_edit = "pending pre".into();
    let mut proposals = Candidates::default();
    for kind in [CommentKind::Post, CommentKind::Pre] {
        add(
            &mut proposals,
            pc,
            Field::Comment(kind, "transferred".into()),
        );
    }
    let batch = prepared(&app, values(proposals));
    let inverse = app.swap_annotations(batch, &ctx);
    app.record_edit(inverse);
    let verify = |app: &mut DesktopApp, expected: &str| {
        assert_eq!(app.comment_draft_address, Some(pc));
        app.switch_comment_kind(CommentKind::Pre);
        assert_eq!(app.comment_edit, "pending pre");
        app.switch_comment_kind(CommentKind::EndOfLine);
        assert_eq!(app.comment_edit, "in progress");
        app.switch_comment_kind(CommentKind::Post);
        assert_eq!(app.comment_edit, expected);
        assert_eq!(
            app.note_at(pc).map_or("", |a| a.pre_comment.as_str()),
            expected
        );
    };
    verify(&mut app, "transferred");
    app.undo(&ctx);
    verify(&mut app, "");
    app.redo(&ctx);
    verify(&mut app, "transferred");
}

#[test]
fn a_changed_line_or_byte_span_expires_the_review_without_moving_the_listing() {
    let mut app = crate::app::tests::semantic_app();
    let selected = app.selected;
    let before = Binding::capture(&app, None).unwrap();
    app.select_decompiled_line(0, None);
    assert_eq!(app.selected, selected);
    assert!(!before.current(&app));

    let sections = &app.info.as_ref().unwrap().sections;
    let _ = app.hex.go_to_span(0x1004, 2, sections);
    app.comment_origin = CommentOrigin::HexSelection;
    let before = Binding::capture(&app, None).unwrap();
    assert!(before.current(&app));
    let _ = app
        .hex
        .go_to_span(0x1004, 3, &app.info.as_ref().unwrap().sections);
    assert_eq!(app.selected, selected);
    assert_eq!(app.current_comment_address(), Some(0x1004));
    assert!(!before.current(&app));
}

#[test]
fn a_stale_or_oversized_batch_never_partially_changes_the_program() {
    let mut app = keyboard_app();
    let mut proposals = Candidates::default();
    add(
        &mut proposals,
        0x1000,
        Field::Comment(CommentKind::Plate, "header".into()),
    );
    let binding = Binding::capture(&app, None).unwrap();
    let batch = prepared(&app, values(proposals));
    app.selected = Some(0x1040);
    app.finish_transfer(
        Reply {
            binding,
            result: Ok(Some(Stage::Apply(batch))),
        },
        &egui::Context::default(),
    );
    assert_eq!(app.status, STALE);
    assert!(app.session.as_ref().unwrap().annotations.is_empty());
    assert!(!app.can_undo_edit());
    let mut proposals = Candidates::default();
    for index in 0..16 {
        add(
            &mut proposals,
            0x1000 + index,
            Field::Comment(CommentKind::Post, "x".repeat(65536)),
        );
    }
    assert!(
        proposals
            .offer(
                None,
                Some(0x1020),
                Field::Comment(CommentKind::Pre, "a".into())
            )
            .is_err()
    );
    let mut items = Candidates::default();
    add(
        &mut items,
        0x1000,
        Field::Comment(CommentKind::Post, "ok".into()),
    );
    add(&mut items, 0x2000, Field::AddressColor([0, 1, 2]));
    assert!(
        Batch::prepare(
            app.info.clone().unwrap(),
            app.session.clone().unwrap(),
            values(items)
        )
        .is_err()
    );
    assert!(!app.dirty());
}

#[test]
fn sidecar_retires_overlapping_steps_but_preserves_unrelated_undo() {
    let mut app = keyboard_app();
    let ctx = egui::Context::default();
    for pc in [0x1005, 0x1010] {
        app.edit_annotation(
            pc,
            Annotation {
                comment: "older".into(),
                ..Default::default()
            },
        )
        .unwrap();
    }
    for addresses in [[0x1010, 0x1020], [0x1020, 0x1030]] {
        let mut proposals = Candidates::default();
        for address in addresses {
            add(
                &mut proposals,
                address,
                Field::Comment(CommentKind::Pre, format!("from {:#x}", addresses[0])),
            );
        }
        let batch = prepared(&app, values(proposals));
        let inverse = app.swap_annotations(batch, &ctx);
        app.record_edit(inverse);
    }
    let mut next = app.session.clone().unwrap();
    next.annotations.remove(&0x1030);
    app.reconcile_sidecar_history(&next, false, false);
    app.session = Some(next);
    assert!(app.can_undo_edit());
    app.undo(&ctx);
    assert!(!app.can_undo_edit());
    assert!(
        app.note_at(0x1005)
            .is_none_or(|note| note.comment.is_empty())
    );
    assert_eq!(app.note_at(0x1010).unwrap().comment, "older");
    assert_eq!(app.note_at(0x1020).unwrap().pre_comment, "from 0x1020");
    assert!(app.note_at(0x1030).is_none());
}

#[test]
fn review_preflight_keeps_entry_checks_and_projects_only_required_names() {
    let app = keyboard_app();
    let info = app.info.as_ref().unwrap();
    let check = |proposals: Candidates, expected: usize| {
        let records = values(proposals);
        let metadata = Batch::inventory(info, &records);
        assert_eq!(metadata.functions.len(), expected);
        Batch::prepare(metadata, app.session.clone().unwrap(), records)
    };
    let mut sites = Candidates::default();
    add(
        &mut sites,
        0x1008,
        Field::Comment(CommentKind::Post, "after".into()),
    );
    assert!(check(sites, 0).is_ok());
    let mut marks = Candidates::default();
    add(&mut marks, 0x1000, Field::FunctionColor([1, 2, 3]));
    add(&mut marks, 0x1000, Field::Tags(vec!["triage".into()]));
    assert!(check(marks, 1).is_ok());
    let mut invalid = Candidates::default();
    add(&mut invalid, 0x1008, Field::FunctionColor([1, 2, 3]));
    assert!(check(invalid, 0).is_err());
    let mut renamed = Candidates::default();
    add(&mut renamed, 0x1040, Field::Label("second".into()));
    assert!(check(renamed, info.functions.len()).is_ok());
}
