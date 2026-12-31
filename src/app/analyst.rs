//! Per-program annotation drafts. Only Apply changes the project or history.
use super::{Annotation, CommentKind, DesktopApp, function_at};
use crate::session::{Bookmark, MAX_MARK_NAME, MAX_TAGS, Markings};
use eframe::egui;

pub(super) struct Editor {
    pub kind: CommentKind,
    drafts: [String; 4],
    marks: Markings,
    tags: String,
}

impl Default for Editor {
    fn default() -> Self {
        Self {
            kind: CommentKind::EndOfLine,
            drafts: Default::default(),
            marks: Default::default(),
            tags: String::new(),
        }
    }
}

impl Editor {
    pub fn load(&mut self, note: Option<&Annotation>, active: &mut String) {
        self.drafts =
            CommentKind::ALL.map(|k| note.map_or_else(String::new, |a| k.field(a).to_owned()));
        *active = std::mem::take(&mut self.drafts[self.kind as usize]);
        self.marks = note.map_or_else(Markings::default, |a| a.marks.clone());
        self.tags = self.marks.tags.join(", ");
    }

    fn change(&mut self, kind: CommentKind, active: &mut String) {
        if kind != self.kind {
            self.drafts[self.kind as usize] = std::mem::take(active);
            *active = std::mem::take(&mut self.drafts[kind as usize]);
            self.kind = kind;
        }
    }

    fn collect_marks(&self, function: bool) -> Result<Markings, String> {
        let mut marks = self.marks.clone();
        if function {
            marks.tags = if self.tags.trim().is_empty() {
                Vec::new()
            } else {
                self.tags.split(',').map(|t| t.trim().to_owned()).collect()
            };
        }
        marks.validate()?;
        Ok(marks)
    }
}

impl DesktopApp {
    pub(super) fn switch_comment_kind(&mut self, kind: CommentKind) {
        self.analyst.change(kind, &mut self.comment_edit);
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
        let marks = &mut self.analyst.marks;
        ui.horizontal_wrapped(|ui| {
            let mut bookmarked = marks.bookmark.is_some();
            if ui.checkbox(&mut bookmarked, "Bookmark").changed() {
                marks.bookmark = bookmarked.then(|| Bookmark {
                    category: "Review".into(),
                    text: String::new(),
                });
            }
            if let Some(bookmark) = &mut marks.bookmark {
                ui.label("Category");
                ui.add(
                    egui::TextEdit::singleline(&mut bookmark.category)
                        .desired_width(125.)
                        .char_limit(MAX_MARK_NAME),
                );
            }
            color(ui, "Address color", &mut marks.address_color);
        });
        if let Some(bookmark) = &mut marks.bookmark {
            ui.add(
                egui::TextEdit::singleline(&mut bookmark.text)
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
                self.edit_annotation(address, note)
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
        let note = self.note_at(address);
        let color = note
            .and_then(|n| n.marks.address_color)
            .or_else(|| owner.and_then(|pc| self.note_at(pc)?.marks.function_color));
        let painter = ui.painter_at(rect);
        if let Some([r, g, b]) = color {
            painter.rect_filled(
                rect.with_min_x(rect.right() - 5.)
                    .shrink2(egui::vec2(0., 1.)),
                1.,
                egui::Color32::from_rgb(r, g, b),
            );
        }
        if note.is_some_and(|n| n.marks.bookmark.is_some()) {
            painter.circle_filled(
                rect.right_center() - egui::vec2(11., 0.),
                3.5,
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
            CommentKind::Plate => format!("══ {address:08x} · {preview} ══"),
        };
        let response = ui
            .add(
                egui::Label::new(
                    egui::RichText::new(text).monospace().color(
                        self.preferences
                            .appearance()
                            .color(crate::theme::SYNTAX_COMMENT),
                    ),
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
}
