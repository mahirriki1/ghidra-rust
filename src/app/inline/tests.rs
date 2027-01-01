use super::*;
use crate::app::{
    Intent,
    tests::{DesktopFrames, exact_text, key_event, multiline_comment_app, text_rect},
};
use egui::{Key as K, Modifiers};

#[test]
fn clicked_line_hosts_editor_and_keyboard_never_saves_on_navigation() {
    let mut app = multiline_comment_app(true);
    let mut frames = DesktopFrames::new();
    let layout = frames.run(&mut app, vec![]);
    let source = text_rect(&layout, "    café = café");
    frames.click(&mut app, source.left_center() + egui::vec2(1., 0.));
    frames.key(&mut app, K::Semicolon);
    frames.type_draft(&mut app, "**unapplied** text");
    let output = frames.run(&mut app, vec![]);
    let header = text_rect(&output, "Comment at 0x1008");
    assert!(
        app.notes.hosted && header.top() > source.bottom() && header.left() >= source.left() - 24.
    );
    assert!(app.needs_confirmation(&Intent::Close));
    assert!(!app.dirty());
    app.select_instruction(0x1004);
    frames.run(&mut app, vec![]);
    assert!(app.notes.has_drafts() && !app.notes.editing());
    assert!(app.note_at(0x1008).is_none());
    app.select_instruction(0x1008);
    app.begin_comment_kind(CommentKind::Pre);
    frames.type_draft(&mut app, "different kind");
    frames.key(&mut app, K::Escape);
    assert!(!app.notes.editing());
    app.begin_comment_edit();
    frames.run(&mut app, vec![]);
    assert_eq!(app.comment_edit, "**unapplied** text");
    frames.run(&mut app, vec![key_event(K::Enter, Modifiers::CTRL)]);
    assert_eq!(app.note_at(0x1008).unwrap().comment, "**unapplied** text");
    assert!(!app.notes.has_drafts());
}

#[test]
fn function_and_plate_keep_distinct_styles_bookmarks_and_undo() {
    let mut app = multiline_comment_app(true);
    let ctx = egui::Context::default();
    let pc = 0x1000;
    for (kind, text, color) in [
        (CommentKind::Plate, "header", [1, 2, 3]),
        (CommentKind::Function, "details", [4, 5, 6]),
    ] {
        app.begin_comment_kind(kind);
        let d = &mut app.notes.active.as_mut().unwrap().1;
        d.text = text.into();
        d.color = Some(color);
        d.toggle = kind == CommentKind::Plate;
        app.commit_inline(false).unwrap();
    }
    assert_eq!(app.analyst.kind, CommentKind::EndOfLine);
    let saved = app.note_at(pc).unwrap().clone();
    assert_eq!(saved.plate_comment, "header");
    assert_eq!(saved.function_note, "details");
    assert_eq!(saved.note_colors[3..], [Some([1, 2, 3]), Some([4, 5, 6])]);
    assert!(saved.marks.bookmark.is_some());
    app.begin_comment_kind(CommentKind::Plate);
    app.commit_inline(true).unwrap();
    let removed = app.note_at(pc).unwrap();
    assert!(removed.plate_comment.is_empty() && removed.note_colors[3].is_none());
    assert_eq!(removed.function_note, "details");
    app.undo(&ctx);
    assert_eq!(app.note_at(pc), Some(&saved));
    app.undo(&ctx);
    assert!(app.note_at(pc).unwrap().function_note.is_empty());
    app.redo(&ctx);
    assert_eq!(app.note_at(pc), Some(&saved));
}

#[test]
fn stale_draft_cannot_erase_concurrent_fields_or_overwrite_changed_text() {
    let mut app = multiline_comment_app(true);
    app.begin_comment_edit();
    app.notes.active.as_mut().unwrap().1.text = "pending".into();
    app.park_inline();
    app.edit_annotation(
        0x1000,
        Annotation {
            comment: "external".into(),
            pre_comment: "before".into(),
            ..Default::default()
        },
    )
    .unwrap();
    app.begin_comment_edit();
    assert_eq!(app.comment_edit, "pending");
    for delete in [true, false] {
        assert!(app.commit_inline(delete).unwrap_err().contains("changed"));
    }
    assert_eq!(app.note_at(0x1000).unwrap().comment, "external");
    assert!(app.notes.has_drafts());
    app.begin_comment_kind(CommentKind::Post);
    app.notes.active.as_mut().unwrap().1.text = "after".into();
    app.commit_inline(false).unwrap();
    assert_eq!(app.note_at(0x1000).unwrap().pre_comment, "before");
    assert!(app.notes.has_drafts());
}

#[test]
fn draft_limit_never_evicts_and_sidebar_search_only_shows_matches() {
    let mut app = multiline_comment_app(true);
    let mut frames = DesktopFrames::new();
    for i in 0..MAX_DRAFTS {
        let pc = 0x1000 + i as u64;
        app.start_inline(pc, CommentKind::Pre);
        app.notes.active.as_mut().unwrap().1.text = format!("draft number {i}");
        app.park_inline();
    }
    app.start_inline(0x1100, CommentKind::Pre);
    assert!(app.notes.sidebar && !app.notes.editing());
    app.notes.query = "number 23".into();
    let output = frames.run(&mut app, vec![]);
    assert_eq!(exact_text(&output, "draft number 23").len(), 1);
    assert!(exact_text(&output, "draft number 2").is_empty());
    app.start_inline(0x1000, CommentKind::Pre);
    assert_eq!(app.comment_edit, "draft number 0");
}

#[test]
fn narrow_editor_reaches_actions_and_preview_links_do_not_apply() {
    let mut app = multiline_comment_app(true);
    let mut frames = DesktopFrames::new();
    app.begin_comment_edit();
    frames.type_draft(&mut app, "Go to 0x1004 **here** or 0xffffffffffffffff");
    let layout = frames.run(&mut app, vec![]);
    frames.click(&mut app, exact_text(&layout, "Preview")[0]);
    let output = frames.run(&mut app, vec![]);
    assert_eq!(exact_text(&output, "here").len(), 1);
    frames.click(&mut app, exact_text(&output, "0x1004")[0]);
    assert_eq!(app.current_comment_address(), Some(0x1004));
    assert!(app.notes.has_drafts());
    assert!(!app.dirty());

    app.begin_comment_kind(CommentKind::Plate);
    let ctx = egui::Context::default();
    crate::theme::install(&ctx);
    for width in [225., 290., 420.] {
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(width, 300.),
                )),
                ..Default::default()
            },
            |ui| {
                let rect = ui.available_rect_before_wrap();
                app.insert_editor(ui, rect, rect);
            },
        );
        output.textures_delta.clear();
        for label in ["Preview", "Cancel", "Apply comment"] {
            let button = text_rect(&output, label);
            assert!(
                button.left() >= 0. && button.right() <= width && button.bottom() < 300.,
                "{width} {label} {button:?}"
            );
        }
    }
}

#[test]
fn preview_recognizes_only_complete_mapped_hex_tokens() {
    let app = multiline_comment_app(true);
    let info = app.info.as_ref().unwrap();
    assert_eq!(preview::verified("0x1000", info), Some(0x1000));
    for s in [
        "0x1000x",
        "0x+1000",
        "0x10000000000000000",
        "0xFFFFFFFFFFFFFFFF",
        "word0x1000",
        "0x",
        "0x1_000",
    ] {
        assert_eq!(preview::verified(s, info), None);
    }
}
