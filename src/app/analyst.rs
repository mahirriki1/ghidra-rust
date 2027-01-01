//! Per-program annotation drafts. Only Apply changes the project or history.
use super::{Annotation, CommentKind, DesktopApp, function_at};
use crate::session::{Bookmark, MAX_MARK_NAME, MAX_TAGS, Markings};
use eframe::egui;

const CATEGORY: &str = "annotation-bookmark-category";
const DESCRIPTION: &str = "annotation-bookmark-description";
const TAGS: &str = "annotation-function-tags";

pub(super) fn comment_id(kind: CommentKind) -> egui::Id {
    egui::Id::unique(("annotation-comment", kind as usize))
}

pub(super) fn name_id() -> egui::Id {
    egui::Id::unique("annotation-function-name")
}

pub(super) fn clear_input(ctx: &egui::Context, id: egui::Id) {
    ctx.memory_mut(|m| m.surrender_focus(id));
    egui::TextEdit::store_state(ctx, id, Default::default());
}

/// Reuse a fixed set of widgets per program. Field-local Undo can revisit a
/// draft of this kind, but must never reinsert text from a different address.
pub(super) fn clear_address_inputs(ctx: &egui::Context) {
    for id in CommentKind::EDITABLE
        .into_iter()
        .map(comment_id)
        .chain([CATEGORY, DESCRIPTION, TAGS].map(egui::Id::unique))
    {
        clear_input(ctx, id);
    }
}

pub(super) struct Editor {
    pub kind: CommentKind,
    drafts: [String; 5],
    marks: Markings,
    tags: String,
    focus_marks: Option<u64>,
}

impl Default for Editor {
    fn default() -> Self {
        Self {
            kind: CommentKind::EndOfLine,
            drafts: Default::default(),
            marks: Default::default(),
            tags: String::new(),
            focus_marks: None,
        }
    }
}

impl Editor {
    pub fn load(&mut self, note: Option<&Annotation>, active: &mut String) {
        self.drafts =
            CommentKind::EDITABLE.map(|k| note.map_or_else(String::new, |a| k.field(a).to_owned()));
        *active = std::mem::take(&mut self.drafts[self.kind as usize]);
        self.marks = note.map_or_else(Markings::default, |a| a.marks.clone());
        self.tags = self.marks.tags.join(", ");
    }

    /// During transfer, Undo and Redo only refresh fields the editor
    /// still shows as they were in the project. Drafts stay local.
    pub(super) fn refresh_after_transfer(
        &mut self,
        ctx: &egui::Context,
        active: &mut String,
        before: Option<&Annotation>,
        after: Option<&Annotation>,
    ) {
        let empty = Annotation::default();
        let old = before.unwrap_or(&empty);
        let new = after.unwrap_or(&empty);
        for kind in CommentKind::EDITABLE {
            if kind.field(old) == kind.field(new) {
                continue;
            }
            let draft = if self.kind == kind {
                &mut *active
            } else {
                &mut self.drafts[kind as usize]
            };
            if draft.as_str() == kind.field(old) {
                kind.field(new).clone_into(draft);
                clear_input(ctx, comment_id(kind));
            }
        }
        let old = &old.marks;
        let new = &new.marks;
        if old.bookmark != new.bookmark && self.marks.bookmark == old.bookmark {
            self.marks.bookmark.clone_from(&new.bookmark);
            clear_input(ctx, egui::Id::unique(CATEGORY));
            clear_input(ctx, egui::Id::unique(DESCRIPTION));
        }
        if self.marks.address_color == old.address_color {
            self.marks.address_color = new.address_color;
        }
        if self.marks.function_color == old.function_color {
            self.marks.function_color = new.function_color;
        }
        if old.tags != new.tags {
            self.marks.tags.clone_from(&new.tags);
            if self.tag_list() == old.tags {
                self.tags = new.tags.join(", ");
                clear_input(ctx, egui::Id::unique(TAGS));
            }
        }
    }

    pub(super) fn restore_text(&mut self, kind: CommentKind, active: &mut String, text: &str) {
        text.clone_into(if self.kind == kind {
            active
        } else {
            &mut self.drafts[kind as usize]
        });
    }
    fn change(&mut self, kind: CommentKind, active: &mut String) {
        if kind != self.kind {
            self.drafts[self.kind as usize] = std::mem::take(active);
            *active = std::mem::take(&mut self.drafts[kind as usize]);
            self.kind = kind;
        }
    }

    fn tag_list(&self) -> Vec<String> {
        if self.tags.trim().is_empty() {
            return Vec::new();
        }
        self.tags
            .split(',')
            .take(MAX_TAGS + 1)
            .map(|t| t.trim().to_owned())
            .collect()
    }

    fn collect_marks(&self, function: bool) -> Result<Markings, String> {
        let mut marks = self.marks.clone();
        if function {
            marks.tags = self.tag_list();
        }
        marks.validate()?;
        Ok(marks)
    }
}

impl DesktopApp {
    pub(super) fn switch_comment_kind(&mut self, kind: CommentKind) {
        self.analyst.focus_marks = None;
        self.analyst.change(kind, &mut self.comment_edit);
    }

    pub(super) fn begin_markings_edit(&mut self) {
        self.park_inline();
        if let Some(pc) = self.current_comment_address() {
            self.annotations_open = true;
            self.focus_comment = false;
            self.analyst.focus_marks = Some(pc);
        }
    }

    pub(super) fn annotation_contents(&mut self, ui: &mut egui::Ui) {
        self.annotation_browser(ui);
        ui.separator();
        if self.selected.is_none() && self.current_comment_address().is_none() {
            ui.weak("Select an address.");
        } else {
            self.annotation_editor(ui);
        }
    }

    pub(super) fn annotations_panel(&mut self, ui: &mut egui::Ui) {
        use crate::theme;
        let pane = self.draggable_pane(ui.ctx(), theme::DockPane::Annotations);
        let hide = theme::DockAction {
            id: (),
            label: "Hide",
            tooltip: "Hide annotations and keep their dock position",
            enabled: true,
            priority: 0,
            kind: theme::DockActionKind::Button,
        };
        if theme::pane_header(ui, "Annotations", None, &[hide], pane).is_some() {
            self.annotations_open = false;
            self.focus_comment = false;
            self.analyst.focus_marks = None;
            return;
        }
        // Bring the detached editor forward only for an explicit edit command.
        if ui.is_enabled()
            && ui.ctx().viewport_id() != egui::ViewportId::ROOT
            && (self.focus_comment || self.analyst.focus_marks.is_some())
        {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Focus);
        }
        egui::ScrollArea::vertical()
            .id_salt("docked-annotations")
            .auto_shrink([false; 2])
            .show(ui, |ui| self.annotation_contents(ui));
    }

    pub(super) fn comment_kind_picker(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            for kind in CommentKind::ALL {
                if ui
                    .selectable_label(self.analyst.kind == kind, kind.title())
                    .clicked()
                {
                    self.switch_comment_kind(kind);
                    self.focus_comment = true;
                }
            }
        });
    }

    pub(super) fn note_at(&self, address: u64) -> Option<&Annotation> {
        self.session.as_ref()?.annotations.get(&address)
    }

    /// Applying a blank draft to an untouched address must neither occupy
    /// a slot nor disturb the user's undo history or recovery schedule.
    pub(super) fn apply_note(&mut self, address: u64, note: Annotation) -> Result<(), String> {
        if note.empty() && self.note_at(address).is_none() {
            return Ok(());
        }
        self.edit_annotation(address, note)
    }

    pub(super) fn marking_editor(&mut self, ui: &mut egui::Ui, address: u64) {
        let Some(info) = &self.info else { return };
        let function = function_at(&info.functions, address).is_some();
        let mapped = info
            .sections
            .partition_point(|s| s.address <= address)
            .checked_sub(1)
            .and_then(|i| info.sections.get(i))
            .is_some_and(|s| address - s.address < s.size);
        ui.separator();
        ui.label(format!("Bookmarks and colors · {address:#x}"));
        if !mapped {
            ui.weak("This address is outside mapped memory.");
            return;
        }
        let focus = self.analyst.focus_marks.take() == Some(address);
        let marks = &mut self.analyst.marks;
        ui.horizontal_wrapped(|ui| {
            let mut bookmarked = marks.bookmark.is_some();
            let bookmark = ui.checkbox(&mut bookmarked, "Bookmark");
            if focus {
                bookmark.request_focus();
                bookmark.scroll_to_me(Some(egui::Align::Center));
            }
            if bookmark.changed() {
                marks.bookmark = bookmarked.then(|| Bookmark {
                    category: "Review".into(),
                    text: String::new(),
                });
            }
            if let Some(bookmark) = &mut marks.bookmark {
                ui.label("Category");
                ui.add(
                    egui::TextEdit::singleline(&mut bookmark.category)
                        .id(egui::Id::unique(CATEGORY))
                        .desired_width(125.)
                        .char_limit(MAX_MARK_NAME),
                );
            }
            color(ui, "Address color", &mut marks.address_color);
        });
        if let Some(bookmark) = &mut marks.bookmark {
            ui.add(
                egui::TextEdit::singleline(&mut bookmark.text)
                    .id(egui::Id::unique(DESCRIPTION))
                    .hint_text("Bookmark description")
                    .char_limit(1024)
                    .desired_width(f32::INFINITY),
            );
        }
        if function {
            ui.horizontal_wrapped(|ui| {
                color(ui, "Function color", &mut marks.function_color);
                ui.label("Tags");
                ui.add(
                    egui::TextEdit::singleline(&mut self.analyst.tags)
                        .id(egui::Id::unique(TAGS))
                        .hint_text("reviewed, parser")
                        .char_limit((MAX_MARK_NAME + 2) * MAX_TAGS),
                );
            });
        } else {
            ui.weak("Select a function entry to edit its tags and color.");
        }
        if ui.button("Apply markings").clicked() {
            self.status = match self.analyst.collect_marks(function).and_then(|marks| {
                let mut note = self.note_at(address).cloned().unwrap_or_default();
                note.marks = marks;
                self.apply_note(address, note)
            }) {
                Ok(()) => format!("Updated markings at {address:#x}"),
                Err(error) => error,
            };
        }
    }

    /// A narrow marker leaves the original syntax, selection and debug PC
    /// visible. Address color takes priority over a function-wide marker.
    pub(super) fn paint_mark(
        &self,
        ui: &egui::Ui,
        rect: egui::Rect,
        address: u64,
        owner: Option<u64>,
    ) {
        let function = owner.and_then(|pc| self.note_at(pc)?.marks.function_color);
        let marker = crate::annotation_display::Marker::at(self.note_at(address), function);
        if marker.color.is_some() || marker.bookmark || marker.note {
            let visible = rect.intersect(ui.clip_rect());
            if visible.is_positive() {
                marker.paint(&ui.painter_at(visible), visible);
            }
        }
    }

    pub(super) fn paint_code_mark(&self, ui: &egui::Ui, rect: egui::Rect, entry: u64, line: usize) {
        let marks = self.comment_rows.marks.get(&line);
        let colors = marks.map_or(&[][..], |m| m.colors.as_slice());
        let function = self.note_at(entry).and_then(|n| n.marks.function_color);
        let colors = if colors.is_empty() {
            function.as_slice()
        } else {
            colors
        };
        let bookmark = marks.is_some_and(|m| m.bookmark);
        if marks.is_some_and(|m| m.note) {
            ui.painter_at(rect).circle_filled(
                rect.left_top() + egui::vec2(3., 3.),
                2.5,
                egui::Color32::from_rgb(240, 136, 62),
            );
        }
        if colors.is_empty() && !bookmark {
            return;
        }
        let painter = ui.painter_at(rect);
        let top = rect.top() + 1.;
        let height = (rect.height() - 2.) / colors.len().max(1) as f32;
        for (i, &[r, g, b]) in colors.iter().enumerate() {
            painter.rect_filled(
                egui::Rect::from_min_size(
                    egui::pos2(rect.left(), top + height * i as f32),
                    egui::vec2(4., height),
                ),
                0.,
                egui::Color32::from_rgb(r, g, b),
            );
        }
        if bookmark {
            painter.circle_filled(
                rect.left_center() + egui::vec2(2.5, 0.),
                2.5,
                egui::Color32::GOLD,
            );
        }
    }
}

fn color(ui: &mut egui::Ui, label: &str, value: &mut Option<[u8; 3]>) {
    let mut enabled = value.is_some();
    if ui.checkbox(&mut enabled, label).changed() {
        *value = enabled.then_some([77, 183, 201]);
    }
    if let Some(rgb) = value {
        ui.color_edit_button_srgb(rgb).on_hover_text(format!(
            "{label} · #{:02X}{:02X}{:02X}",
            rgb[0], rgb[1], rgb[2]
        ));
    }
}

impl DesktopApp {
    pub(super) fn listing_comment(
        &self,
        ui: &mut egui::Ui,
        rect: egui::Rect,
        address: u64,
        kind: CommentKind,
    ) -> egui::Response {
        let text = self.note_at(address).map_or("", |note| kind.field(note));
        let preview = crate::annotation_display::preview(text, 240);
        let label = match kind {
            CommentKind::Plate => format!("══ {preview} ══"),
            CommentKind::Pre => format!("↑ {preview}"),
            CommentKind::Post => format!("↓ {preview}"),
            CommentKind::EndOfLine | CommentKind::Function => preview,
        };
        let response = crate::theme::row_response(
            ui,
            ui.scope_id()
                .with(("listing-comment", address, kind as usize)),
            rect,
            false,
            self.selected == Some(address),
        );
        response.widget_info(|| {
            egui::WidgetInfo::labeled(
                egui::Role::Button,
                true,
                format!("{} comment at {address:#x} · {label}", kind.title()),
            )
        });
        crate::theme::cell_text(
            ui,
            rect.with_min_x(rect.left() + 6.),
            egui::RichText::new(label).monospace(),
            self.note_color(address, kind),
        );
        response.on_hover_ui(|ui| {
            ui.set_max_width(450.);
            ui.strong(format!(
                "{} · {address:#x} · Double-click to edit",
                kind.title()
            ));
            ui.monospace(crate::annotation_display::hover_text(text));
        })
    }

    pub(super) fn show_comment(
        &self,
        ui: &mut egui::Ui,
        address: u64,
        kind: CommentKind,
        select: &mut Option<u64>,
        edit: &mut Option<(u64, CommentKind)>,
    ) {
        let Some(note) = self.note_at(address) else {
            return;
        };
        let preview = crate::annotation_display::preview(kind.field(note), 160);
        let text = match kind {
            CommentKind::EndOfLine => format!("// {address:08x}: {preview}"),
            CommentKind::Pre => format!("// ↑ {address:08x}: {preview}"),
            CommentKind::Post => format!("// ↓ {address:08x}: {preview}"),
            CommentKind::Plate | CommentKind::Function => {
                format!("══ {address:08x} · {preview} ══")
            }
        };
        let response = ui
            .add(
                egui::Label::new(
                    egui::RichText::new(text)
                        .monospace()
                        .color(self.note_color(address, kind)),
                )
                .sense(egui::Sense::click())
                .wrap_mode(egui::TextWrapMode::Extend),
            )
            .on_hover_text(format!("{} · Double-click to edit", kind.title()));
        if response.clicked() {
            *select = Some(address);
        }
        if response.double_clicked() {
            *edit = Some((address, kind));
        }
        response.context_menu(|ui| {
            if ui.button("Edit comment…").clicked() {
                *edit = Some((address, kind));
                ui.close();
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::annotation_display::{CodeRow, CommentRows};
    use crate::app::tests::semantic_app;
    use crate::model::CodeMapping;
    use std::collections::BTreeMap;

    #[test]
    fn comments_wrap_their_genuine_line_and_independent_drafts_survive_switches() {
        let pc = 0x1004;
        let note = Annotation {
            pre_comment: "before".into(),
            comment: "beside".into(),
            post_comment: "after".into(),
            plate_comment: "header".into(),
            ..Default::default()
        };
        let rows = CommentRows::new(
            None,
            &[(0, 3), (3, 9)],
            &[CodeMapping {
                start: 4,
                end: 7,
                addresses: vec![pc],
            }],
            std::iter::empty(),
            &BTreeMap::from([(pc, note.clone())]),
        );
        assert_eq!(
            rows.rows,
            [
                CodeRow::Source(0),
                CodeRow::Note(pc, CommentKind::Plate),
                CodeRow::Note(pc, CommentKind::Pre),
                CodeRow::Source(1),
                CodeRow::Note(pc, CommentKind::Post)
            ]
        );
        assert_eq!(rows.inline.get(&1), Some(&pc));
        assert_eq!(rows.comment_rows[&pc], 1);
        let mut app = semantic_app();
        app.analyst.load(Some(&note), &mut app.comment_edit);
        app.comment_edit.push_str(" draft");
        app.switch_comment_kind(CommentKind::Post);
        assert_eq!(app.comment_edit, "after");
        app.switch_comment_kind(CommentKind::EndOfLine);
        assert_eq!(app.comment_edit, "beside draft");
    }

    #[test]
    fn edit_commands_use_the_clicked_line_and_never_create_an_implicit_mark() {
        use crate::app::commands::Action;
        let mut app = semantic_app();
        let ctx = egui::Context::default();
        let entry = app.selected;
        app.select_decompiled_line(0, None);
        assert_eq!(app.current_comment_address(), Some(0x1004));
        for (action, kind) in [
            (Action::PostComment, CommentKind::Post),
            (Action::PlateComment, CommentKind::Plate),
            (Action::PreComment, CommentKind::Pre),
            (Action::Comment, CommentKind::EndOfLine),
        ] {
            app.run_action(action, &ctx);
            assert!(app.focus_comment);
            assert_eq!(app.analyst.kind, kind);
            assert_eq!(app.current_comment_address(), Some(0x1004));
        }
        app.run_action(Action::EditMarks, &ctx);
        assert_eq!(app.analyst.focus_marks, Some(0x1004));
        assert!(!app.focus_comment);
        assert_eq!(app.selected, entry);
        assert!(!app.dirty());
        app.select_decompiled_line(1, None);
        app.run_action(Action::PostComment, &ctx);
        assert!(!app.focus_comment);
        assert!(app.current_comment_address().is_none());
        assert_eq!(app.analyst.focus_marks, None);
    }

    #[test]
    fn an_explicit_hex_click_reclaims_the_same_byte_from_a_pseudocode_line() {
        use crate::app::Tab;
        use crate::app::commands::Action;
        use crate::app::tests::{pointer_events, test_ui};
        use crate::hex_ui::HexAction;
        use crate::theme;
        let mut app = semantic_app();
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let frame = |app: &mut DesktopApp, mut events: Vec<egui::Event>, modifiers| {
            for event in &mut events {
                if let egui::Event::PointerButton {
                    modifiers: keys, ..
                } = event
                {
                    *keys = modifiers;
                }
            }
            events.insert(0, egui::Event::ModifiersChanged(modifiers));
            test_ui(
                &ctx,
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1260., 760.),
                    )),
                    events,
                    ..Default::default()
                },
                |ui| app.main_panel(ui),
            )
        };
        app.tab = Tab::Hex;
        app.select_decompiled_line(0, None);
        let entry = app.selected;
        let sections = &app.info.as_ref().unwrap().sections;
        let Some(HexAction::Read {
            token,
            address,
            length,
        }) = app.hex.go_to(0x1008, sections)
        else {
            panic!("Expected a fresh byte page");
        };
        let mut bytes = vec![0; length];
        bytes[8] = 0x7e;
        bytes[3] = 0x41;
        app.hex.accept(token, address, bytes).unwrap();
        for _ in 0..2 {
            frame(&mut app, Vec::new(), egui::Modifiers::NONE);
        }
        let output = frame(&mut app, Vec::new(), egui::Modifiers::NONE);
        assert_eq!(app.current_comment_address(), Some(0x1004));
        let cell = |value: &str| {
            output
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::epaint::Shape::Text(text) if text.galley.text() == value => {
                        Some(text.pos + text.galley.size() * 0.5)
                    }
                    _ => None,
                })
                .expect("visible hex or ASCII cell")
        };
        for value in ["7e", "~"] {
            app.select_decompiled_line(0, None);
            frame(&mut app, Vec::new(), egui::Modifiers::NONE);
            assert_eq!(app.current_comment_address(), Some(0x1004));
            frame(&mut app, pointer_events(cell(value)), egui::Modifiers::NONE);
            assert_eq!(app.current_comment_address(), Some(0x1008));
            assert_eq!(app.selected, entry);
        }
        frame(&mut app, pointer_events(cell("41")), egui::Modifiers::SHIFT);
        assert_eq!(app.hex.focused_span(), Some((0x1003, 6)));
        app.run_action(Action::EditMarks, &ctx);
        assert_eq!(app.analyst.focus_marks, Some(0x1003));
        app.run_action(Action::PreComment, &ctx);
        assert_eq!(app.current_comment_address(), Some(0x1003));
        assert!(app.focus_comment);
        assert!(!app.dirty());
        app.select_instruction(0x1000);
        assert_eq!(app.current_comment_address(), Some(0x1000));
    }

    #[test]
    fn transferred_colors_and_tags_do_not_discard_a_pending_bookmark() {
        let ctx = egui::Context::default();
        let mut editor = Editor::default();
        let mut text = String::new();
        let before = Annotation {
            marks: Markings {
                tags: vec!["left".into(), "center".into()],
                ..Default::default()
            },
            ..Default::default()
        };
        editor.load(Some(&before), &mut text);
        editor.tags = "left,center".into();
        editor.marks.bookmark = Some(Bookmark {
            category: "Local".into(),
            text: "draft".into(),
        });
        editor.marks.address_color = Some([5, 4, 3]);
        let incoming = Annotation {
            marks: Markings {
                tags: vec!["right".into()],
                function_color: Some([60, 70, 80]),
                address_color: Some([1, 2, 3]),
                ..Default::default()
            },
            ..Default::default()
        };
        editor.refresh_after_transfer(&ctx, &mut text, Some(&before), Some(&incoming));
        let draft = editor.collect_marks(true).unwrap();
        assert_eq!(draft.bookmark.unwrap().text, "draft");
        assert_eq!(draft.function_color, incoming.marks.function_color);
        assert_eq!(draft.address_color, Some([5, 4, 3]));
        assert_eq!(draft.tags, incoming.marks.tags);
        editor.tags = "pending".into();
        editor.refresh_after_transfer(&ctx, &mut text, Some(&incoming), Some(&before));
        assert_eq!(editor.collect_marks(true).unwrap().tags, ["pending"]);
        // Losing an inventory entry temporarily hides the tag input.
        assert_eq!(editor.collect_marks(false).unwrap().tags, before.marks.tags);
    }

    #[test]
    fn text_undo_is_local_to_the_comment_kind_and_address() {
        use crate::app::tests::{key_event, keyboard_app, test_ui};
        use egui::{Event, Key, Modifiers};
        let mut app = keyboard_app();
        app.session.as_mut().unwrap().annotations.insert(
            0x1040,
            Annotation {
                comment: "second note".into(),
                ..Default::default()
            },
        );
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut time = 0.;
        let mut frame = |app: &mut DesktopApp, events| {
            time += 1.;
            test_ui(
                &ctx,
                egui::RawInput {
                    time: Some(time),
                    events,
                    ..Default::default()
                },
                |ui| {
                    egui::CentralPanel::default().show(ui, |ui| app.annotation_editor(ui));
                },
            );
        };
        let undo = || vec![key_event(Key::Z, Modifiers::COMMAND)];
        app.open_comment(0x1000);
        frame(&mut app, vec![]);
        frame(&mut app, vec![Event::Text("first draft".into())]);
        frame(&mut app, vec![]);
        assert_eq!(app.comment_edit, "first draft");
        app.switch_comment_kind(CommentKind::Pre);
        app.focus_comment = true;
        frame(&mut app, vec![]);
        frame(&mut app, undo());
        assert_eq!(app.comment_edit, "");
        app.open_comment(0x1000);
        frame(&mut app, vec![]);
        assert_eq!(app.comment_edit, "first draft");
        frame(&mut app, undo());
        assert_eq!(app.comment_edit, "");
        frame(&mut app, vec![Event::Text("another draft".into())]);
        frame(&mut app, vec![]);
        app.open_comment(0x1040);
        frame(&mut app, vec![]);
        frame(&mut app, undo());
        assert_eq!(app.comment_edit, "second note");
        assert!(!app.dirty());
    }

    #[test]
    fn category_tags_and_color_follow_their_programs_edit_history() {
        let mut app = semantic_app();
        let context = egui::Context::default();
        let address = 0x1000;
        let mut note = Annotation::default();
        note.marks.tags = vec!["parser".into()];
        note.marks.address_color = Some([1, 120, 200]);
        note.marks.bookmark = Some(Bookmark {
            category: "Index".into(),
            text: "Candidate".into(),
        });
        app.edit_annotation(address, note.clone()).unwrap();
        app.annotation_browser.bookmarks_only = true;
        app.annotation_browser.tagged_only = true;
        app.annotation_browser.query = "index".into();
        app.update_comment_rows();
        assert_eq!(app.annotation_browser.filtered.len(), 1);
        app.undo(&context);
        assert!(app.note_at(address).is_none());
        app.redo(&context);
        assert_eq!(app.note_at(address), Some(&note));
        let revision = app.revision;
        note.marks.tags.push("parser".into());
        assert!(app.edit_annotation(address, note).is_err());
        assert_eq!(app.revision, revision);
        assert_eq!(app.note_at(address).unwrap().marks.tags, ["parser"]);
    }

    #[test]
    fn clearing_the_last_field_releases_a_slot_and_undo_restores_it() {
        let mut app = crate::app::tests::keyboard_app();
        let ctx = egui::Context::default();
        let initial = app.revision;
        for kind in CommentKind::ALL {
            app.switch_comment_kind(kind);
            app.apply_comment(0x1000);
        }
        app.apply_note(0x1000, Annotation::default()).unwrap();
        assert_eq!(app.revision, initial);
        assert!(!app.can_undo_edit());
        assert!(app.note_at(0x1000).is_none());
        let mut note = Annotation::default();
        note.marks.bookmark = Some(Bookmark {
            category: "Review".into(),
            text: String::new(),
        });
        app.edit_annotation(0x1000, note.clone()).unwrap();
        app.apply_note(0x1000, Annotation::default()).unwrap();
        assert!(app.note_at(0x1000).is_none());
        app.undo(&ctx);
        assert_eq!(app.note_at(0x1000), Some(&note));
        app.redo(&ctx);
        assert!(app.note_at(0x1000).is_none());
    }

    #[test]
    fn independently_valid_comments_cannot_multiply_the_live_text_limit() {
        use crate::session::{MAX_COMMENT_BYTES, MAX_SESSION_BYTES};
        let mut app = crate::app::tests::keyboard_app();
        let session = app.session.as_mut().unwrap();
        for address in 0..MAX_SESSION_BYTES / MAX_COMMENT_BYTES as u64 {
            session.annotations.insert(
                address,
                Annotation {
                    post_comment: "x".repeat(MAX_COMMENT_BYTES),
                    ..Default::default()
                },
            );
        }
        let revision = app.revision;
        let extra = Annotation {
            plate_comment: "header".into(),
            ..Default::default()
        };
        assert!(app.edit_annotation(0x1000, extra.clone()).is_err());
        assert_eq!(revision, app.revision);
        assert!(app.note_at(0x1000).is_none());
        app.edit_annotation(0, Annotation::default()).unwrap();
        app.edit_annotation(0x1000, extra).unwrap();
    }
}
