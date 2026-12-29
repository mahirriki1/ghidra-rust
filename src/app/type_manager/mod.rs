//! A modal editor for the active program's type store. Applied changes use
//! their own bounded history. The file and worker lifecycles stay with DesktopApp.
mod assignment;
mod browser;
mod checks;
mod composite;
mod desktop;
mod draft;
mod inspector;
mod layout_view;
mod links;
mod number;
mod other;
pub(super) mod picker;
mod transfer;

pub(super) use picker::choose_base;
pub(super) use transfer::TransferReply;

use crate::theme;
use crate::type_store::{Abi, BuiltinId, CategoryId, Kind, TypeId, history::ProjectTypes};
use browser::Browser;
use checks::{Checks, Operation};
use draft::{Draft, New, Prepared};
use eframe::egui::{self, Align, Button, Layout, RichText, Ui, vec2};
use std::time::Duration;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Item {
    Folder(CategoryId),
    Record(TypeId),
    Builtin(BuiltinId),
}

impl Item {
    const ROOT: Self = Self::Folder(CategoryId::ROOT);
}

fn kind_label(kind: &Kind) -> &'static str {
    match kind {
        Kind::Struct(_) => "Structure",
        Kind::Union(_) => "Union",
        Kind::Enum { .. } => "Enum",
        Kind::Typedef(_) => "Typedef",
        Kind::FunctionDef(_) => "Function",
        Kind::Opaque(_) => "Opaque",
    }
}

#[derive(Clone, Copy)]
enum Action {
    Select(Item),
    Assign(usize),
    New(New),
    Revert,
    Apply,
    Delete,
    Undo,
    Redo,
    Import,
    Export,
    Close,
}

pub(super) struct Manager {
    generation: u64,
    abi: Abi,
    types: ProjectTypes,
    history_allowed: [bool; 2],
    history_only: bool,
    browser: Browser,
    draft: Draft,
    composite: composite::State,
    other: other::State,
    draft_id: u64,
    focus_name: bool,
    dirty: bool,
    confirm: Option<Action>,
    checks: Checks,
    editor: Option<Box<assignment::Editor>>,
    transfer: Option<Box<transfer::Transfer>>,
    applied: Option<Vec<assignment::Target>>,
    pub(super) warnings: Vec<String>,
}

/// TextEdit retains undo history by widget ID, even across visits to the
/// same record or assignment. Scope every independent draft separately.
pub(crate) fn next_draft_id() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT_DRAFT: AtomicU64 = AtomicU64::new(1);
    NEXT_DRAFT.fetch_add(1, Ordering::Relaxed)
}

impl Manager {
    /// Local and global types opened from pseudocode depend on its render.
    /// Edits from the listing, Hex and saved assignments stand alone.
    pub(super) fn editing_displayed_code(&self) -> bool {
        self.editor
            .as_deref()
            .is_some_and(assignment::Editor::depends_on_render)
    }

    fn new(generation: u64, abi: Abi, types: ProjectTypes) -> Self {
        let mut browser = Browser::default();
        browser.rebuild(types.store());
        Self {
            generation,
            abi,
            types,
            history_allowed: [false; 2],
            history_only: false,
            browser,
            draft: Draft::Home,
            composite: Default::default(),
            other: Default::default(),
            draft_id: 0,
            focus_name: false,
            dirty: false,
            confirm: None,
            checks: Checks::default(),
            editor: None,
            transfer: None,
            applied: None,
            warnings: Vec::new(),
        }
    }

    fn set_draft(&mut self, draft: Draft, dirty: bool) {
        self.draft = draft;
        self.dirty = dirty;
        self.composite = Default::default();
        self.other = Default::default();
        self.draft_id = next_draft_id();
        self.focus_name = dirty;
        self.checks.reset();
        if dirty || matches!(self.draft, Draft::Record(_)) {
            self.checks.schedule(Operation::Edit, Duration::ZERO);
        }
    }

    fn edited(&mut self) {
        self.dirty = true;
        if let Some(error) = self.other.error().or_else(|| self.composite.error()) {
            self.checks.reset();
            self.checks.error = Some(error.into());
        } else {
            self.checks
                .schedule(Operation::Edit, Duration::from_millis(90));
        }
    }

    fn finish(&mut self, mut prepared: Prepared) {
        let selected = prepared.selected;
        let keep_inspector = self.dirty && self.draft.item() == Some(selected);
        self.types = prepared.types.clone();
        self.applied = None;
        if let Some(index) = prepared.index.take() {
            self.browser.install(index);
        }
        self.browser.reveal(self.types.store(), selected);
        let draft = Draft::load(self.types.store(), selected);
        if keep_inspector {
            self.draft = draft;
            self.dirty = false;
        } else {
            self.set_draft(draft, false);
        }
        self.checks.reset();
        self.checks.ready = Some(prepared);
    }

    fn can_delete(&self) -> bool {
        !self.dirty
            && !self.checks.pending()
            && matches!(
                self.draft,
                Draft::Record(_) | Draft::Category { id: Some(_), .. }
            )
    }

    /// Returns true when the window should close.
    fn act(&mut self, action: Action, confirmed: bool) -> bool {
        if self.checks.applying {
            return false;
        }
        let current = self.draft.item();
        if matches!(action, Action::Select(item) if current == Some(item)) {
            return false;
        }
        if !confirmed
            && (matches!(action, Action::Delete)
                || (self.dirty
                    && matches!(
                        action,
                        Action::New(_) | Action::Select(_) | Action::Close | Action::Revert
                    )))
        {
            self.confirm = Some(action);
            return false;
        }
        let selected = current.unwrap_or(Item::ROOT);
        match action {
            Action::Assign(index) => {
                if let Some(target) = self.applied.as_ref().and_then(|rows| rows.get(index)) {
                    self.start_assignment(assignment::Editor::saved(
                        target.clone(),
                        self.types.store(),
                    ));
                }
            }
            Action::Select(item) => {
                self.browser.reveal(self.types.store(), item);
                self.set_draft(Draft::load(self.types.store(), item), false);
            }
            Action::New(kind) => {
                let mut draft = kind.create(self.types.store(), self.draft.category());
                if let (Draft::Builtin(id), New::Typedef, Draft::Record(record)) =
                    (&self.draft, kind, &mut draft)
                {
                    record.kind = Kind::typedef(crate::type_store::Ty::builtin(*id));
                }
                self.set_draft(draft, true);
            }
            Action::Revert => {
                let item = match self.draft {
                    Draft::Record(ref r) if self.types.store().get(r.id).is_none() => {
                        Item::Folder(r.category)
                    }
                    Draft::Category {
                        id: None, parent, ..
                    } => Item::Folder(parent),
                    _ => selected,
                };
                self.set_draft(Draft::load(self.types.store(), item), false);
            }
            Action::Apply if self.dirty && self.checks.error.is_none() => self.checks.apply(),
            Action::Delete if self.can_delete() => self
                .checks
                .schedule(Operation::Delete(selected), Duration::ZERO),
            Action::Undo if !self.dirty && self.history_allowed[0] => self
                .checks
                .schedule(Operation::Undo(selected), Duration::ZERO),
            Action::Redo if !self.dirty && self.history_allowed[1] => self
                .checks
                .schedule(Operation::Redo(selected), Duration::ZERO),
            Action::Import | Action::Export if !self.dirty => {
                self.transfer = Some(Box::new(transfer::Transfer::new(
                    self.draft.category(),
                    selected,
                    matches!(action, Action::Export),
                )));
            }
            Action::Close => return true,
            _ => {}
        }
        false
    }

    fn show(&mut self, ctx: &egui::Context, can_publish: bool) -> bool {
        self.checks.poll(ctx, &self.types, self.abi, &self.draft);
        if self.history_only {
            let modal = egui::Modal::new(egui::Id::unique("type-history")).show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Checking project types…");
                    ui.button("Cancel").clicked()
                })
                .inner
            });
            if modal.inner || modal.should_close() || self.checks.error.is_some() {
                return true;
            }
            if can_publish
                && !self.checks.pending()
                && let Some(prepared) = self.checks.ready.take()
            {
                self.finish(prepared);
                return true;
            }
            return false;
        }
        if self.editor.is_some() {
            return self.edit_assignment(ctx, can_publish);
        }
        if self.transfer.is_some() {
            self.show_transfer(ctx, can_publish);
            return false;
        }
        if self.checks.applying
            && !self.checks.pending()
            && can_publish
            && let Some(prepared) = self.checks.ready.take()
        {
            self.finish(prepared);
        } else if self.dirty
            && self
                .checks
                .ready
                .as_ref()
                .is_some_and(|p| p.types.same_snapshot(&self.types))
        {
            self.dirty = false;
        }
        let mut action = None;
        // egui puts both modals and popups in Foreground by default. After
        // clicking Apply, reopening a combo in one frame can then put it
        // *behind* the modal and route the choice to an underlying field action.
        // Keep the modal input barrier and reserve Foreground for its children.
        let id = egui::Id::unique("data-type-manager");
        let area = egui::Modal::default_area(id).order(egui::Order::Middle);
        let modal = egui::Modal::new(id).area(area).show(ctx, |ui| {
            let size = (ctx.content_rect().size() - vec2(48., 54.)).min(vec2(1190., 785.));
            ui.set_width(size.x);
            ui.set_height(size.y);
            if self.confirm.is_some() || self.checks.applying {
                ui.disable();
            }
            self.header(ui, &mut action);
            ui.separator();
            let height = ui.available_height() - 38.;
            ui.allocate_ui_with_layout(
                vec2(ui.available_width(), height),
                Layout::left_to_right(Align::TOP),
                |ui| {
                    let left = (ui.available_width() * 0.245).clamp(225., 285.);
                    let down = Layout::top_down(Align::Min);
                    ui.allocate_ui_with_layout(vec2(left, height), down, |ui| {
                        ui.set_width(left);
                        ui.set_height(height);
                        self.sidebar(ui, &mut action);
                    });
                    ui.separator();
                    ui.allocate_ui_with_layout(vec2(ui.available_width(), height), down, |ui| {
                        ui.set_height(height);
                        ui.push_id((self.generation, self.draft_id), |ui| {
                            if self.inspector(ui, &mut action) {
                                self.edited();
                                ctx.request_repaint();
                            }
                        });
                    });
                },
            );
            ui.separator();
            self.footer(ui, &mut action);
        });
        if self.checks.applying {
            return false;
        }
        if let Some(command) = self.confirm {
            return self.confirmation(ctx, command);
        }
        if modal.should_close() || ctx.input(|i| i.viewport().close_requested()) {
            action = Some(Action::Close);
        } else if modal.is_top_modal && !modal.any_popup_open {
            if ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::Enter)) {
                action = Some(Action::Apply);
            } else if !ctx.egui_wants_keyboard_input() {
                if let Some(command) = ctx.input_mut(|i| {
                    let (index, command) =
                        i.events.iter().enumerate().find_map(|(index, event)| {
                            match super::shortcut(event)? {
                                super::Shortcut::Undo => Some((index, Action::Undo)),
                                super::Shortcut::Redo => Some((index, Action::Redo)),
                                _ => None,
                            }
                        })?;
                    i.events.remove(index);
                    Some(command)
                }) {
                    action = Some(command);
                }
            }
        }
        if action.is_some() {
            ctx.request_repaint();
        }
        action.is_some_and(|a| self.act(a, false))
    }

    fn header(&self, ui: &mut Ui, action: &mut Option<Action>) {
        ui.horizontal(|ui| {
            ui.heading("Data Type Manager");
            ui.separator();
            ui.colored_label(theme::DATA_POINTER, self.abi.language());
            ui.weak(format!(
                "{}-bit pointers",
                self.abi.organization().pointer_size() * 8
            ));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button("Close").clicked() {
                    *action = Some(Action::Close);
                }
                ui.separator();
                for (label, enabled, command) in [
                    ("Redo", self.history_allowed[1], Action::Redo),
                    ("Undo", self.history_allowed[0], Action::Undo),
                ] {
                    if ui
                        .add_enabled(enabled && !self.dirty, Button::new(label))
                        .on_hover_text(format!("{label} the last project type change"))
                        .on_disabled_hover_text(
                            "Finish the draft first. Use the Edit menu for intervening project edits.",
                        )
                        .clicked()
                    {
                        *action = Some(command);
                    }
                }
                ui.separator();
                if ui
                    .add_enabled(
                        !self.dirty && !self.types.store().is_empty(),
                        Button::new("Export…"),
                    )
                    .on_hover_text("Export project definitions to a reusable type library")
                    .on_disabled_hover_text(
                        "Apply or revert drafts and select a project with definitions.",
                    )
                    .clicked()
                {
                    *action = Some(Action::Export);
                }
                if ui
                    .add_enabled(!self.dirty, Button::new("Import…"))
                    .on_hover_text("Preview C headers, type libraries or standard types")
                    .on_disabled_hover_text("Apply or revert the current draft first.")
                    .clicked()
                {
                    *action = Some(Action::Import);
                }
            });
        });
    }

    fn sidebar(&mut self, ui: &mut Ui, action: &mut Option<Action>) {
        ui.horizontal(|ui| {
            if ui.button("+ Structure").clicked() {
                *action = Some(Action::New(New::Structure));
            }
            ui.menu_button("New ▾", |ui| {
                for kind in New::ALL {
                    if ui.button(kind.label()).clicked() {
                        *action = Some(Action::New(kind));
                        ui.close();
                    }
                }
            });
            if ui
                .button("+ Folder")
                .on_hover_text("Create a category")
                .clicked()
            {
                *action = Some(Action::New(New::Category));
            }
        });
        if let Some(item) = self.browser.show(ui, self.types.store(), self.draft.item()) {
            *action = Some(Action::Select(item));
        }
    }

    fn footer(&self, ui: &mut Ui, action: &mut Option<Action>) {
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    self.can_delete(),
                    Button::new(RichText::new("Delete…").color(theme::ERROR)),
                )
                .clicked()
            {
                *action = Some(Action::Delete);
            }
            ui.separator();
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .add_enabled(
                        self.dirty && self.checks.error.is_none(),
                        Button::new("Apply")
                            .fill(theme::NODE_SELECTED)
                            .min_size(vec2(80., 24.)),
                    )
                    .on_hover_text("Apply this draft to the project (Ctrl/Cmd+Enter)")
                    .clicked()
                {
                    *action = Some(Action::Apply);
                }
                if ui.add_enabled(self.dirty, Button::new("Revert")).clicked() {
                    *action = Some(Action::Revert);
                }
                let (color, text) = if let Some(error) = &self.checks.error {
                    (theme::ERROR, error.clone())
                } else if self.checks.applying {
                    (theme::BLUE, "Applying project change…".into())
                } else if self.checks.pending() {
                    (theme::MUTED, "Checking layout and references…".into())
                } else if self.dirty {
                    (
                        theme::EDGE_TRUE,
                        "Valid draft. Apply to update the project.".into(),
                    )
                } else {
                    (
                        theme::MUTED,
                        format!(
                            "Save the project with {} after closing to keep type changes.",
                            crate::help::SAVE_KEYS
                        ),
                    )
                };
                ui.add(egui::Label::new(RichText::new(&text).color(color)).truncate())
                    .on_hover_text(text);
            });
        });
    }

    fn confirmation(&mut self, ctx: &egui::Context, command: Action) -> bool {
        let deleting = matches!(command, Action::Delete);
        let mut proceed = false;
        let mut cancel = false;
        let modal = egui::Modal::new(egui::Id::unique("type-confirmation")).show(ctx, |ui| {
            ui.set_width(365.);
            ui.heading(if deleting {
                "Delete from project?"
            } else {
                "Discard draft?"
            });
            ui.add(
                egui::Label::new(RichText::new(self.draft.name()).color(theme::SYNTAX_TYPE))
                    .truncate(),
            );
            ui.label(if deleting {
                "Only unreferenced types and empty categories can be deleted."
            } else {
                "Your unapplied changes will be lost."
            });
            ui.horizontal(|ui| {
                cancel = ui.button("Cancel").clicked();
                proceed = ui
                    .button(if deleting {
                        "Delete"
                    } else {
                        "Discard changes"
                    })
                    .clicked();
            });
        });
        if proceed || cancel || modal.should_close() {
            self.confirm = None;
            ctx.request_repaint();
        }
        proceed && self.act(command, true)
    }
}

#[cfg(test)]
mod lifecycle_tests;
#[cfg(test)]
mod tests;
