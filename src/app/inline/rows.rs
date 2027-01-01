use super::{CommentKind, CommentOrigin, DesktopApp, Ui, WARM, egui};
use crate::{annotation_display::CodeRow, theme};

/// Reserve virtual rows only for the active editor. Never mutate addresses,
/// fold indices or the source-to-instruction mapping to make room.
pub(in crate::app) struct Gap {
    after: Option<usize>,
    extra: usize,
    height: f32,
    rect: Option<egui::Rect>,
}
impl Gap {
    pub(in crate::app) fn new(ui: &Ui, after: Option<usize>, height: f32) -> Self {
        let points = if ui.available_width() < 310. {
            222.
        } else {
            168.
        };
        Self {
            after,
            extra: if after.is_some() {
                (points / height).ceil() as usize
            } else {
                0
            },
            height,
            rect: None,
        }
    }
    pub(in crate::app) fn count(&self, n: usize) -> usize {
        n + self.extra
    }
    pub(in crate::app) fn reveal(&self, reveal: Option<usize>, focus: bool) -> Option<usize> {
        let Some(after) = self.after else {
            return reveal;
        };
        if focus {
            Some(after + self.extra)
        } else {
            reveal.map(|i| if i > after { i + self.extra } else { i })
        }
    }
    pub(in crate::app) fn row(&mut self, ui: &Ui, i: usize, rect: egui::Rect) -> Option<usize> {
        let Some(after) = self.after else {
            return Some(i);
        };
        if i <= after {
            if i == after {
                accent(ui, rect);
            }
            return Some(i);
        }
        if i > after + self.extra {
            return Some(i - self.extra);
        }
        let top = rect.top() - (i - after - 1) as f32 * self.height;
        self.rect = Some(egui::Rect::from_min_size(
            egui::pos2(ui.clip_rect().left(), top),
            egui::vec2(ui.clip_rect().width(), self.height * self.extra as f32),
        ));
        None
    }
}

pub(in crate::app) fn accent(ui: &Ui, rect: egui::Rect) {
    ui.painter()
        .rect_filled(rect, 0., WARM.gamma_multiply(0.12));
    ui.painter()
        .rect_filled(rect.with_max_x(rect.left() + 3.), 0., WARM);
}

impl DesktopApp {
    pub(in crate::app) fn listing_editor(&self) -> Option<u64> {
        if self.comment_origin != CommentOrigin::AddressSelection {
            return None;
        }
        self.notes.target().map(|(pc, _)| pc)
    }

    pub(in crate::app) fn code_editor(&self) -> Option<usize> {
        if !matches!(self.comment_origin, CommentOrigin::CodeLine(Some(_))) || !self.notes.editing()
        {
            return None;
        }
        let (pc, _) = self.notes.target()?;
        let line = self.comment_rows.first_line(pc)?;
        let start = *self.comment_rows.source_rows.get(line)?;
        let end = self
            .comment_rows
            .source_rows
            .get(line + 1)
            .copied()
            .unwrap_or(self.comment_rows.rows.len());
        let rows = &self.comment_rows.rows[start..end];
        let offset = rows.partition_point(|r| {
            matches!(
                r,
                CodeRow::Comment(_) | CodeRow::Note(_, CommentKind::Pre | CommentKind::Plate)
            )
        });
        matches!(rows.get(offset),Some(CodeRow::Source(index)) if *index==line)
            .then_some(start + offset)
    }

    pub(in crate::app) fn finish_gap(&mut self, ui: &mut Ui, gap: Gap, clip: egui::Rect) {
        if gap.after.is_some() {
            self.notes.hosted = true;
            if let Some(rect) = gap.rect {
                self.insert_editor(ui, rect, clip);
            }
        }
    }

    pub(in crate::app) fn insert_editor(
        &mut self,
        ui: &mut Ui,
        rect: egui::Rect,
        clip: egui::Rect,
    ) {
        self.notes.hosted = true;
        let rect = rect
            .with_min_x(clip.left() + 3.)
            .with_max_x(clip.right() - 3.)
            .shrink(2.);
        if !rect.is_positive() || !clip.intersects(rect) {
            return;
        }
        let mut child = ui.new_child(
            egui::UiBuilder::new()
                .id_salt("inline-editor")
                .max_rect(rect)
                .layout(egui::Layout::top_down(egui::Align::Min)),
        );
        child.set_clip_rect(clip.intersect(ui.clip_rect()).intersect(rect));
        child
            .painter()
            .rect_filled(rect, 4., ui.visuals().panel_fill);
        child
            .painter()
            .rect_filled(rect.with_max_x(rect.left() + 3.), 2., WARM);
        egui::Frame::new().inner_margin(7.).show(&mut child, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("note-overflow")
                .max_height((rect.height() - 14.).max(20.))
                .show(ui, |ui| self.inline_controls(ui));
        });
    }

    pub(in crate::app) fn function_notes(&mut self, ui: &mut Ui) {
        let Some(entry) = self
            .view()
            .map(|v| v.address)
            .filter(|pc| self.is_entry(*pc))
        else {
            return;
        };
        let mut edit = false;
        let mut jump = None;
        let text = self.note_at(entry).map_or("", |a| a.function_note.as_str());
        if text.is_empty() {
            edit = ui.small_button("+ Function note").clicked();
        } else {
            egui::CollapsingHeader::new(
                egui::RichText::new(format!("Function note · {entry:#x}"))
                    .color(self.note_color(entry, CommentKind::Function)),
            )
            .id_salt(("function-note", entry))
            .default_open(true)
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .max_height(theme::ROW_HEIGHT * 4.)
                    .show(ui, |ui| {
                        jump = super::preview::show(
                            ui,
                            text,
                            self.info.as_ref(),
                            self.note_at(entry)
                                .and_then(|a| a.note_colors[CommentKind::Function as usize]),
                        );
                    });
                edit = ui.small_button("Edit function note").clicked();
            });
        }
        if !self.navigation_commands_blocked() {
            if edit {
                self.select_instruction(entry);
                self.start_inline(entry, CommentKind::Function);
            } else if let Some(target) = jump {
                self.navigate_annotation(target, true, ui.ctx());
            }
        }
    }
}
