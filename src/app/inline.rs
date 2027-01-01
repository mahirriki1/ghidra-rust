//! Per-program, transient drafts. Only an explicit commit enters project history.
use super::{Annotation, CommentKind, CommentOrigin, DesktopApp, analyst, function_at};
use crate::{
    session::{Bookmark, MAX_COMMENT_BYTES},
    theme,
};
use eframe::egui::{self, Color32, RichText, Ui};
use std::collections::BTreeMap;

mod preview;
pub(super) mod rows;
mod sidebar;
#[cfg(test)]
mod tests;

type Key = (u64, CommentKind);
type Color = Option<[u8; 3]>;
const WARM: Color32 = Color32::from_rgb(240, 136, 62);
const MAX_DRAFTS: usize = 32;

#[derive(Default, PartialEq)]
struct Original {
    text: String,
    color: Color,
    bookmark: Option<Bookmark>,
}
impl Original {
    fn at(note: Option<&Annotation>, kind: CommentKind) -> Self {
        let Some(note) = note else {
            return Self::default();
        };
        Self {
            text: kind.field(note).to_owned(),
            color: note.note_colors[kind as usize],
            bookmark: note.marks.bookmark.clone(),
        }
    }
}
struct Draft {
    base: Original,
    search: std::cell::OnceCell<String>,
    text: String,
    color: Color,
    toggle: bool,
}
impl Draft {
    fn new(base: Original) -> Self {
        Self {
            text: base.text.clone(),
            search: Default::default(),
            color: base.color,
            base,
            toggle: false,
        }
    }
    fn matches(&self, (pc, kind): Key, q: &str) -> bool {
        q.is_empty()
            || self
                .search
                .get_or_init(|| format!("{pc:#x} {} {}", kind.title(), self.text).to_lowercase())
                .contains(q)
    }

    fn changed(&self) -> bool {
        self.toggle || self.text != self.base.text || self.color != self.base.color
    }
    fn conflicts(&self, n: Option<&Annotation>, kind: CommentKind) -> bool {
        let text = n.map_or("", |a| kind.field(a));
        text != self.base.text
            || n.and_then(|a| a.note_colors[kind as usize]) != self.base.color
            || (self.toggle
                && n.and_then(|a| a.marks.bookmark.as_ref()) != self.base.bookmark.as_ref())
    }
}
#[derive(Default)]
pub(super) struct Notes {
    active: Option<(Key, Draft)>,
    pending: BTreeMap<Key, Draft>,
    pub(super) sidebar: bool,
    filter: sidebar::Filter,
    index: sidebar::Index,
    query: String,
    preview: bool,
    hosted: bool,
}
impl Notes {
    pub(super) fn editing(&self) -> bool {
        self.active.is_some()
    }
    pub(super) fn has_drafts(&self) -> bool {
        !self.pending.is_empty() || self.active.as_ref().is_some_and(|(_, d)| d.changed())
    }
    fn target(&self) -> Option<Key> {
        self.active.as_ref().map(|(key, _)| *key)
    }
}
impl DesktopApp {
    pub(super) fn note_color(&self, pc: u64, kind: CommentKind) -> Color32 {
        self.note_at(pc)
            .and_then(|n| n.note_colors[kind as usize])
            .map_or_else(
                || self.preferences.appearance().color(theme::SYNTAX_COMMENT),
                rgb,
            )
    }

    pub(super) fn park_inline(&mut self) {
        if let Some((key, draft)) = self.notes.active.take() {
            if draft.changed() {
                self.notes.pending.insert(key, draft);
            }
            self.close_inline();
        }
    }

    fn close_inline(&mut self) {
        self.notes.active = None;
        self.comment_edit.clear();
        self.comment_draft_address = None;
        self.focus_comment = false;
        self.annotations_open = false;
        // Manage exposes only address comments. Never let a hidden function
        // kind follow the cursor to a non-entry address.
        if self.analyst.kind == CommentKind::Function {
            self.analyst.kind = CommentKind::EndOfLine;
        }
    }

    fn is_entry(&self, pc: u64) -> bool {
        self.info
            .as_ref()
            .is_some_and(|info| function_at(&info.functions, pc).is_some())
    }

    pub(super) fn restore_note_drafts(&mut self, pc: u64) {
        for kind in CommentKind::ALL {
            if let Some(draft) = self.notes.pending.get(&(pc, kind)) {
                self.analyst
                    .restore_text(kind, &mut self.comment_edit, &draft.text);
            }
        }
    }

    // The dockable Manage dialog edits the same annotation as the inline form.
    // Keep a single original for conflict detection across both views.
    pub(super) fn remember_note_draft(&mut self, pc: u64) {
        let kind = self.analyst.kind;
        let key = (pc, kind);
        let base = Original::at(self.note_at(pc), kind);
        if self.comment_edit.len() > MAX_COMMENT_BYTES
            || (self.notes.pending.len() >= MAX_DRAFTS && !self.notes.pending.contains_key(&key))
        {
            self.comment_edit = self
                .notes
                .pending
                .get(&key)
                .map_or(base.text, |d| d.text.clone());
            self.status = "Draft limit reached (32 drafts, up to 64 KiB each).".into();
            return;
        }
        let draft = self
            .notes
            .pending
            .entry(key)
            .or_insert_with(|| Draft::new(base));
        draft.search.take();
        draft.text.clone_from(&self.comment_edit);
        if !draft.changed() {
            self.notes.pending.remove(&key);
        }
    }

    pub(super) fn managed_draft_blocked(&mut self, pc: u64) -> bool {
        let key = (pc, self.analyst.kind);
        let Some(draft) = self.notes.pending.get(&key) else {
            return false;
        };
        if draft.conflicts(self.note_at(pc), key.1)
            || draft.toggle
            || draft.base.color != draft.color
        {
            self.status = "Review this draft and its changes in Annotations → Drafts first.".into();
            self.notes.sidebar = true;
            self.notes.filter = sidebar::Filter::Drafts;
            return true;
        }
        false
    }
    pub(super) fn forget_managed_draft(&mut self, pc: u64) {
        self.notes.pending.remove(&(pc, self.analyst.kind));
    }

    pub(super) fn start_inline(&mut self, pc: u64, kind: CommentKind) {
        let key = (pc, kind);
        if kind == CommentKind::Function && !self.is_entry(pc) {
            self.status = "Select a function entry to edit its note.".into();
            return;
        }
        self.park_inline();
        if self.notes.pending.len() >= MAX_DRAFTS && !self.notes.pending.contains_key(&key) {
            self.notes.sidebar = true;
            self.notes.filter = sidebar::Filter::Drafts;
            self.status = "32 drafts open. Apply or cancel a draft first.".into();
            return;
        }
        let draft = self
            .notes
            .pending
            .remove(&key)
            .unwrap_or_else(|| Draft::new(Original::at(self.note_at(pc), kind)));
        self.switch_comment_kind(kind);
        self.comment_edit.clone_from(&draft.text);
        self.comment_draft_address = None;
        self.notes.active = Some((key, draft));
        self.notes.preview = false;
        self.annotations_open = true;
        self.focus_comment = true;
    }

    fn commit_inline(&mut self, delete: bool) -> Result<(), String> {
        let Some(&((pc, kind), ref draft)) = self.notes.active.as_ref() else {
            return Ok(());
        };
        if self.current_comment_address() != Some(pc) || self.navigation_commands_blocked() {
            return Err("Return to this address to edit the draft.".into());
        }
        if draft.conflicts(self.note_at(pc), kind) {
            return Err("Saved annotation changed. Copy your draft and cancel to reload.".into());
        }
        let mut note = self.note_at(pc).cloned().unwrap_or_default();
        let text = if delete { "" } else { draft.text.as_str() };
        if text.len() > MAX_COMMENT_BYTES {
            return Err("Comment exceeds the 64 KiB limit".into());
        }
        text.clone_into(kind.field_mut(&mut note));
        note.note_colors[kind as usize] = if text.is_empty() { None } else { draft.color };
        if !delete && draft.toggle {
            note.marks.bookmark = if note.marks.bookmark.is_some() {
                None
            } else {
                Some(Bookmark {
                    category: "Note".into(),
                    text: String::new(),
                })
            };
        }
        self.apply_note(pc, note)?;
        self.close_inline();
        self.status = format!("{} at {pc:#x} applied · Ctrl+Z to undo", kind.title());
        Ok(())
    }

    pub(super) fn prepare_inline(&mut self, ui: &mut Ui) {
        self.notes.hosted = false;
        if let Some((pc, _)) = self.notes.target()
            && (!self.annotations_open || self.current_comment_address() != Some(pc))
        {
            let miss = self.annotations_open && self.current_comment_address().is_none();
            self.park_inline();
            self.annotations_open = miss;
        }
        if self.notes.sidebar {
            self.notes_sidebar(ui);
        }
    }

    pub(super) fn inline_fallback(&mut self, ctx: &egui::Context) {
        if !self.notes.hosted && self.notes.editing() {
            egui::Window::new("Edit annotation")
                .default_width(440.)
                .collapsible(false)
                .show(ctx, |ui| self.inline_controls(ui));
        }
    }

    fn inline_controls(&mut self, ui: &mut Ui) {
        let Some((pc, kind)) = self.notes.target() else {
            return;
        };
        if self.current_comment_address() != Some(pc) {
            return;
        }
        let enabled = !self.navigation_commands_blocked();
        let entry = self.is_entry(pc);
        let conflict = self
            .notes
            .active
            .as_ref()
            .unwrap()
            .1
            .conflicts(self.note_at(pc), kind);
        // One field per program, even when the same draft moves between
        // Listing, Decompiler and the floating editor.
        let id = egui::Id::unique("inline-note-text");
        let mut action = None;
        let mut selected = kind;
        let mut jump = None;
        let mut undo = false;
        let can_undo = self.can_undo_edit();
        let narrow = ui.available_width() < 320.;
        let ctx = ui.ctx().clone();
        // Request focus even on the floating window's sizing pass so that
        // immediate typing on the next frame reaches this exact field.
        let focus = enabled && std::mem::take(&mut self.focus_comment);
        if focus {
            analyst::clear_input(&ctx, id);
        }
        let keyboard = enabled
            && !egui::Popup::is_any_open(&ctx)
            && ctx.memory(|m| {
                m.top_modal_layer().is_none()
                    && (m.has_focus(id)
                        || (m.focused().is_none()
                            && (m.had_focus_last_frame(id) || self.notes.preview)))
            });
        if keyboard {
            action = ctx.input_mut(|input| {
                let (i, command) = input.events.iter().enumerate().find_map(|(i, event)| {
                    let egui::Event::Key {
                        key,
                        pressed: true,
                        repeat: false,
                        modifiers,
                        ..
                    } = event
                    else {
                        return None;
                    };
                    if *key == egui::Key::Escape && !modifiers.any() {
                        Some((i, Action::Cancel))
                    } else if !conflict
                        && *key == egui::Key::Enter
                        && modifiers.ctrl
                        && !modifiers.shift
                        && !modifiers.alt
                        && !modifiers.mac_cmd
                    {
                        Some((i, Action::Apply))
                    } else {
                        None
                    }
                })?;
                input.events.remove(i);
                Some(command)
            });
        }
        let draft = &mut self.notes.active.as_mut().unwrap().1;
        ui.spacing_mut().item_spacing = egui::vec2(5., 4.);
        ui.add_enabled_ui(enabled, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!("Comment at {pc:#x}"))
                        .monospace()
                        .color(WARM),
                );
                egui::ComboBox::from_id_salt("note-kind")
                    .width(90.)
                    .selected_text(kind.title())
                    .show_ui(ui, |ui| {
                        for k in CommentKind::EDITABLE {
                            if k != CommentKind::Function || entry {
                                ui.selectable_value(&mut selected, k, k.title());
                            }
                        }
                    });
                if draft.changed() {
                    ui.label(RichText::new("Draft").small().color(WARM));
                }
                let star = draft.base.bookmark.is_some() ^ draft.toggle;
                let bookmark = ui
                    .selectable_label(star, if star { "★" } else { "☆" })
                    .on_hover_text("Toggle bookmark on Apply");
                bookmark.widget_info(|| {
                    egui::WidgetInfo::selected(
                        egui::Role::Button,
                        enabled,
                        star,
                        "Bookmark this address",
                    )
                });
                if bookmark.clicked() {
                    draft.toggle = !draft.toggle;
                }
            });
            egui::ScrollArea::vertical()
                .id_salt("inline-body")
                .max_height(54.)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if self.notes.preview {
                        jump = preview::show(ui, &draft.text, self.info.as_ref(), draft.color);
                    } else {
                        let response = ui.add(
                            egui::TextEdit::multiline(&mut self.comment_edit)
                                .id(id)
                                .hint_text("Write a note…  **bold**, `code`, 0x…")
                                .desired_width(f32::INFINITY)
                                .desired_rows(2)
                                .char_limit(MAX_COMMENT_BYTES),
                        );
                        if focus {
                            response.request_focus();
                        }
                        if response.changed() {
                            if self.comment_edit.len() > MAX_COMMENT_BYTES {
                                self.comment_edit.clone_from(&draft.text);
                                self.status = "Edit exceeds 64 KiB. Paste a smaller note.".into();
                            } else {
                                draft.search.take();
                                draft.text.clone_from(&self.comment_edit);
                            }
                        }
                    }
                });
            ui.horizontal_wrapped(|ui| {
                ui.menu_button(
                    RichText::new("● Color")
                        .color(draft.color.map_or(ui.visuals().text_color(), rgb)),
                    |ui| {
                        for (name, color) in [
                            ("Theme default", None),
                            ("Blue", Some([97, 175, 239])),
                            ("Green", Some([86, 182, 159])),
                            ("Gold", Some([229, 192, 123])),
                            ("Purple", Some([198, 120, 221])),
                            ("Red", Some([224, 108, 117])),
                        ] {
                            if ui
                                .selectable_value(
                                    &mut draft.color,
                                    color,
                                    RichText::new(name)
                                        .color(color.map_or(ui.visuals().text_color(), rgb)),
                                )
                                .clicked()
                            {
                                ui.close();
                            }
                        }
                    },
                );
                let mode = if self.notes.preview {
                    "Write"
                } else {
                    "Preview"
                };
                if ui.toggle_value(&mut self.notes.preview, mode).changed() {
                    self.focus_comment = !self.notes.preview;
                }
                if !draft.base.text.is_empty()
                    && ui
                        .add_enabled(
                            !conflict,
                            egui::Button::new(RichText::new("Delete").color(theme::ERROR)),
                        )
                        .clicked()
                {
                    action = Some(Action::Delete);
                }
                undo = ui
                    .add_enabled(can_undo, egui::Button::new("Undo"))
                    .clicked();
                if ui.button("Cancel").clicked() {
                    action = Some(Action::Cancel);
                }
                let label = if draft.base.text.is_empty() {
                    "Apply comment"
                } else {
                    "Update"
                };
                if ui
                    .add_enabled(
                        !conflict,
                        egui::Button::new(label).fill(ui.visuals().selection.bg_fill),
                    )
                    .clicked()
                {
                    action = Some(Action::Apply);
                }
                if !narrow && !conflict {
                    ui.weak("Ctrl+Enter · Esc");
                }
                if conflict {
                    ui.colored_label(WARM, "Saved note changed. Copy draft and cancel to reload.");
                }
            });
        });
        if let Some(action) = action {
            analyst::clear_input(&ctx, id);
            if matches!(action, Action::Cancel) {
                self.close_inline();
            } else if let Err(error) = self.commit_inline(matches!(action, Action::Delete)) {
                self.status = error;
            }
        } else if selected != kind {
            self.start_inline(pc, selected);
        } else if undo {
            self.undo(&ctx);
        } else if let Some(target) = jump {
            self.park_inline();
            self.navigate_annotation(target, true, &ctx);
        }
    }
}
enum Action {
    Apply,
    Delete,
    Cancel,
}
fn rgb([r, g, b]: [u8; 3]) -> Color32 {
    Color32::from_rgb(r, g, b)
}
