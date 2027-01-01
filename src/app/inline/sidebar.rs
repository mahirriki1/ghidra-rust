use super::{CommentKind, DesktopApp, RichText, Ui, WARM, egui};
use crate::annotation_display::preview;

#[derive(Default, PartialEq, Eq)]
pub(super) enum Filter {
    #[default]
    All,
    Drafts,
    Bookmarks,
}

#[derive(Default)]
pub(super) struct Index {
    key: Option<(u64, u64, bool, String)>,
    filtered: Vec<(usize, Option<CommentKind>)>,
}

impl DesktopApp {
    pub(super) fn notes_sidebar(&mut self, ui: &mut Ui) {
        if ui.available_width() < 980. {
            let mut open = true;
            egui::Window::new("Annotations")
                .id(egui::Id::unique("notes-window"))
                .open(&mut open)
                .default_size([300., 420.])
                .show(ui.ctx(), |ui| self.notes_index(ui));
            self.notes.sidebar &= open;
        } else {
            egui::Panel::right("notes-index")
                .resizable(true)
                .default_size(290.)
                .min_size(210.)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.strong("Annotations");
                        if ui.small_button("Hide").clicked() {
                            self.notes.sidebar = false;
                        }
                    });
                    self.notes_index(ui);
                });
        }
    }

    fn notes_index(&mut self, ui: &mut Ui) {
        ui.add(
            egui::TextEdit::singleline(&mut self.notes.query)
                .hint_text("Search notes or address")
                .char_limit(256),
        );
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.notes.filter, Filter::All, "All");
            ui.selectable_value(&mut self.notes.filter, Filter::Drafts, "Drafts");
            ui.selectable_value(&mut self.notes.filter, Filter::Bookmarks, "Bookmarks");
            if ui
                .button("Manage…")
                .on_hover_text("Edit labels, bookmarks, colors and function tags")
                .clicked()
            {
                self.park_inline();
                self.annotations_open = true;
                self.notes.sidebar = false;
            }
        });
        ui.separator();
        let mut jump = None;
        let mut resume = None;
        let enabled = !self.navigation_commands_blocked();
        if let Some(pc) = self.current_comment_address()
            && let Some(note) = self.session.as_ref().and_then(|s| s.annotations.get(&pc))
            && note.has_evidence()
        {
            ui.collapsing(format!("Analyst evidence at {pc:#x}"), |ui| {
                if let Some(r) = &note.region {
                    ui.label(format!(
                        "{} · {:#x} bytes · {}",
                        r.name, r.length, r.permissions
                    ));
                }
                for r in &note.analyst_refs {
                    if ui
                        .add_enabled(
                            enabled,
                            egui::Link::new(format!(
                                "{} → {:#x} · operand {}",
                                r.kind, r.to, r.operand
                            )),
                        )
                        .clicked()
                    {
                        jump = Some(r.to);
                    }
                }
            });
        }
        let q = self.notes.query.trim().to_lowercase();
        let drafts = self
            .notes
            .pending
            .iter()
            .chain(
                self.notes
                    .active
                    .as_ref()
                    .filter(|(_, d)| d.changed())
                    .map(|(k, d)| (k, d)),
            )
            .filter(|(key, d)| d.matches(**key, &q))
            .collect::<Vec<_>>();
        let n = if self.notes.filter == Filter::Bookmarks {
            0
        } else {
            drafts.len()
        };
        let browser = &mut self.annotation_browser;
        let index = &mut self.notes.index;
        let bookmarks = self.notes.filter == Filter::Bookmarks;
        let key = (self.generation, self.revision, bookmarks, q);
        if self.notes.filter != Filter::Drafts
            && index.key.as_ref() != Some(&key)
            && let Some(session) = &self.session
        {
            browser.update(self.generation, self.revision, &session.annotations);
            index.filtered.clear();
            for (i, entry) in browser.entries.iter().enumerate() {
                let Some(note) = session.annotations.get(&entry.address) else {
                    continue;
                };
                if (bookmarks && note.marks.bookmark.is_none()) || !entry.matches(note, &key.3) {
                    continue;
                }
                if bookmarks
                    || !note.has_comment()
                    || !note.marks.is_empty()
                    || note.has_evidence()
                    || !note.label.is_empty()
                {
                    index.filtered.push((i, None));
                }
                if !bookmarks {
                    for kind in CommentKind::EDITABLE {
                        if !kind.field(note).is_empty() {
                            index.filtered.push((i, Some(kind)));
                        }
                    }
                }
            }
            index.key = Some(key);
        }
        let count = n + if self.notes.filter == Filter::Drafts {
            0
        } else {
            index.filtered.len()
        };
        if count == 0 {
            ui.weak("No matching annotations");
        }
        ui.add_enabled_ui(enabled, |ui| {
            let height = ui.text_style_height(&egui::TextStyle::Body) * 2. + 12.;
            egui::ScrollArea::vertical().show_rows(ui, height, count, |ui, rows| {
                for i in rows {
                    let (pc, kind, snippet) = if i < n {
                        let (&(pc, kind), draft) = drafts[i];
                        (pc, Some(kind), preview(&draft.text, 160))
                    } else {
                        let (j, kind) = index.filtered[i - n];
                        let entry = &browser.entries[j];
                        let note = self
                            .session
                            .as_ref()
                            .and_then(|s| s.annotations.get(&entry.address));
                        let snippet = match (kind, note) {
                            (Some(k), Some(note)) => preview(k.field(note), 160),
                            (None, Some(note)) if !note.marks.is_empty() || note.has_evidence() => {
                                crate::annotation_display::mark_summary(note)
                            }
                            _ => entry.text(),
                        };
                        (entry.address, kind, snippet)
                    };
                    ui.allocate_ui_with_layout(
                        egui::vec2(ui.available_width(), height),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            let heading = if let Some(k) = kind {
                                if i < n {
                                    RichText::new(format!("{pc:#x}  ·  {} draft", k.title()))
                                        .color(WARM)
                                } else {
                                    let color = self
                                        .session
                                        .as_ref()
                                        .and_then(|s| s.annotations.get(&pc))
                                        .and_then(|note| note.note_colors[k as usize]);
                                    RichText::new(format!("{pc:#x}  ·  {}", k.title())).color(
                                        color.map_or(ui.visuals().hyperlink_color, super::rgb),
                                    )
                                }
                            } else {
                                RichText::new(format!("{pc:#x}")).monospace()
                            };
                            if ui.link(heading).clicked()
                                || ui
                                    .add(
                                        egui::Label::new(&snippet)
                                            .truncate()
                                            .sense(egui::Sense::click()),
                                    )
                                    .on_hover_text(&snippet)
                                    .clicked()
                            {
                                jump = Some(pc);
                                resume = kind;
                            }
                        },
                    );
                }
            });
        });
        if let Some(pc) = jump {
            self.park_inline();
            self.navigate_annotation(pc, true, ui.ctx());
            if let Some(kind) = resume {
                if self.current_comment_address() == Some(pc) {
                    self.start_inline(pc, kind);
                } else {
                    self.status = "Draft retained. Return to this exact address to edit.".into();
                }
            }
        }
    }
}
