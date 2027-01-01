//! One editor for a verified decompiler symbol or an exact data address.
//! The project-wide list also keeps stale assignments reachable and removable.
use super::{
    Abi, Action, Manager,
    checks::{Checks, Operation},
    picker,
};
use crate::{
    function_presentation::PreparedDecompilation,
    result_store::{Shared, Stored},
    semantic::{LocalIdentity, LocalVariable},
    theme,
    type_store::{BuiltinId, Ty, TypeStore, history::TypeEdit},
};
use eframe::egui::{self, Button, RichText, Ui};
use std::{
    sync::{Arc, Weak},
    time::Duration,
};

#[derive(Clone)]
pub(super) enum Target {
    Variable(LocalIdentity),
    Memory(u64),
}

impl Target {
    pub(super) fn description(&self, abi: Abi) -> String {
        match self {
            Self::Memory(address) => format!("Data at {address:#x}"),
            Self::Variable(id) => {
                let storage = id.storage_description(abi.organization().pointer_size());
                format!("{:#x}  ·  {storage}  ·  {} B", id.function, id.size)
            }
        }
    }

    fn get<'a>(&self, store: &'a TypeStore) -> Option<&'a Ty> {
        match self {
            Self::Memory(base) => store.memory_types().get(base),
            Self::Variable(key) => store.local_types().get(key),
        }
    }
}

pub(super) struct Change {
    target: Target,
    ty: Option<Ty>,
}

impl Change {
    pub(super) fn apply(self, edit: &mut TypeEdit<'_>) -> Result<(), String> {
        match self.target {
            Target::Memory(base) => edit.set_memory_type(base, self.ty),
            Target::Variable(key) => edit.set_local_type(key, self.ty),
        }
    }
}

pub(super) struct Editor {
    draft_id: u64,
    target: Target,
    name: String,
    pub(super) ty: Ty,
    picker: picker::State,
    from_manager: bool,
    source: Option<Weak<Stored<PreparedDecompilation>>>,
    pub(super) location: Option<u64>,
}

impl Editor {
    fn new(target: Target, store: &TypeStore) -> Self {
        let ty = target.get(store).cloned().unwrap_or_else(|| match &target {
            Target::Memory(_) => Ty::builtin(BuiltinId::UInt8),
            Target::Variable(id) => match id.size {
                1 => Ty::builtin(BuiltinId::UInt8),
                2 => Ty::builtin(BuiltinId::UInt16),
                4 => Ty::builtin(BuiltinId::UInt32),
                8 => Ty::builtin(BuiltinId::UInt64),
                size => Ty::array(Ty::builtin(BuiltinId::UInt8), size),
            },
        });
        Self {
            draft_id: super::next_draft_id(),
            target,
            name: String::new(),
            ty,
            picker: Default::default(),
            from_manager: false,
            source: None,
            location: None,
        }
    }

    pub(super) fn variable(
        local: &LocalVariable,
        code: &Shared<PreparedDecompilation>,
        store: &TypeStore,
    ) -> Self {
        let mut editor = Self::new(Target::Variable(local.identity.clone()), store);
        editor.name.clone_from(&local.name);
        editor.source = Some(Arc::downgrade(code));
        editor
    }

    pub(super) fn memory(
        address: u64,
        store: &TypeStore,
        source: Option<&Shared<PreparedDecompilation>>,
    ) -> Self {
        let base = store.memory_at(address).map_or(address, |(base, ..)| base);
        let mut editor = Self::new(Target::Memory(base), store);
        editor.location = Some(address);
        editor.source = source.map(Arc::downgrade);
        editor
    }

    pub(super) fn saved(target: Target, store: &TypeStore) -> Self {
        Self {
            from_manager: true,
            ..Self::new(target, store)
        }
    }

    pub(super) fn current(&self, code: Option<&Shared<PreparedDecompilation>>) -> bool {
        self.source.as_ref().is_none_or(|source| {
            code.is_some_and(|current| source.ptr_eq(&Arc::downgrade(current)))
        })
    }

    pub(super) fn depends_on_render(&self) -> bool {
        self.source.is_some()
    }

    fn preview(&self, checks: &mut Checks, clear: bool, delay: Duration) {
        if !clear && let Some(error) = self.picker.error() {
            checks.reset();
            checks.error = Some(error.to_owned());
            return;
        }
        let change = Change {
            target: self.target.clone(),
            ty: (!clear).then(|| self.ty.clone()),
        };
        checks.schedule(Operation::Assign(Box::new(change)), delay);
    }

    fn show(
        &mut self,
        ctx: &egui::Context,
        store: &TypeStore,
        abi: Abi,
        checks: &mut Checks,
    ) -> bool {
        let mut cancel = false;
        let mut clear = false;
        let mut apply = false;
        let assigned = self.target.get(store);
        let id = egui::Id::unique("apply-project-type");
        let area = egui::Modal::default_area(id).order(egui::Order::Middle);
        let response = egui::Modal::new(id).area(area).show(ctx, |ui| {
            ui.set_width((ctx.content_rect().width() - 56.).clamp(375., 586.));
            if checks.applying {
                ui.disable();
            }
            ui.heading(match &self.target {
                Target::Memory(_) => "Set memory type",
                Target::Variable(_) => "Set variable type",
            });
            ui.horizontal(|ui| {
                if !self.name.is_empty() {
                    ui.add(egui::Label::new(RichText::new(&self.name).color(theme::SYNTAX_TYPE))
                        .truncate()).on_hover_text(&self.name);
                }
                ui.monospace(self.target.description(abi));
            });
            match self.target {
                Target::Variable(_) => {
                    ui.weak("Match the variable's storage size. This applies only within this function.");
                }
                Target::Memory(base) => {
                    if let Some(address) = self.location.filter(|&a| a != base) {
                        ui.weak(format!("Selection at {address:#x} is inside this object. Changes affect the whole object."));
                    } else {
                        ui.weak("The object must fit in one data section. File bytes stay unchanged.");
                    }
                }
            }
            if let Some(ty) = assigned {
                let name = store.describe_type(ty);
                ui.add(egui::Label::new(format!("Current type   {name}")).truncate()).on_hover_text(name);
            }
            ui.separator();
            if ui.push_id(self.draft_id, |ui| {
                picker::edit(ui, &mut self.ty, store, None, &mut self.picker)
            }).inner {
                self.preview(checks, false, Duration::from_millis(80));
                ctx.request_repaint();
            }
            ui.add_space(6.);
            if let Some(error) = &checks.error {
                ui.add(egui::Label::new(RichText::new(error).color(theme::ERROR)).truncate())
                    .on_hover_text(error);
            } else if checks.pending() || checks.applying {
                ui.weak("Checking type and dependent layouts…");
            } else if let Some(ready) = &checks.ready {
                let text = match &self.target {
                    Target::Variable(id) => format!("{} B   ·   Matches storage", id.size),
                    Target::Memory(address) => ready.types.store().memory_at(*address)
                        .map(|(start, _, size)| format!("{size} B   ·   {start:#x} through {:#x}", start + u64::from(size) - 1))
                        .unwrap_or_default(),
                };
                ui.colored_label(theme::EDGE_TRUE, text);
            }
            ui.separator();
            ui.horizontal(|ui| {
                if assigned.is_some() {
                    clear = ui.button(RichText::new("Clear type").color(theme::ERROR))
                        .on_hover_text("Remove this assignment and keep the definition").clicked();
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    apply = ui.add_enabled(checks.error.is_none() && assigned != Some(&self.ty),
                        Button::new("Apply").fill(theme::NODE_SELECTED).min_size(egui::vec2(80., 24.)))
                        .on_hover_text("Apply to the project (Ctrl/Cmd+Enter)").clicked();
                    cancel = ui.button("Cancel").clicked();
                });
            });
        });
        if !checks.applying {
            if cancel || response.should_close() || ctx.input(|i| i.viewport().close_requested()) {
                return true;
            }
            let shortcut = response.is_top_modal
                && !response.any_popup_open
                && ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::Enter));
            if clear {
                self.preview(checks, true, Duration::ZERO);
                checks.apply();
            } else if (apply || shortcut) && assigned != Some(&self.ty) && checks.error.is_none() {
                checks.apply();
            }
        }
        if checks.applying {
            ctx.request_repaint();
        }
        false
    }
}

impl Manager {
    pub(super) fn start_assignment(&mut self, editor: Editor) {
        editor.preview(&mut self.checks, false, Duration::ZERO);
        self.editor = Some(Box::new(editor));
    }

    pub(super) fn edit_assignment(&mut self, ctx: &egui::Context, can_publish: bool) -> bool {
        let editor = self.editor.as_mut().expect("editing assignment");
        let finished = self.checks.applying && !self.checks.pending() && can_publish;
        if finished && let Some(ready) = self.checks.ready.take() {
            self.types = ready.types;
            self.applied = None;
        } else if !editor.show(ctx, self.types.store(), self.abi, &mut self.checks) {
            return false;
        }
        self.checks.reset();
        ctx.request_repaint();
        !self.editor.take().unwrap().from_manager
    }
}

pub(super) fn overview(
    ui: &mut Ui,
    store: &TypeStore,
    abi: Abi,
    rows: &mut Option<Vec<Target>>,
    warnings: &[String],
    action: &mut Option<Action>,
) {
    let count = store.memory_types().len() + store.local_types().len();
    if !warnings.is_empty() {
        ui.colored_label(
            theme::ERROR,
            "The decompiler skipped some memory types. Hover for details.",
        )
        .on_hover_text(warnings.join("\n"));
    }
    egui::CollapsingHeader::new(format!("Applied types ({count})"))
        .id_salt("applied-types-list")
        .show(ui, |ui| {
            let rows = rows.get_or_insert_with(|| {
                store
                    .memory_types()
                    .keys()
                    .copied()
                    .map(Target::Memory)
                    .chain(store.local_types().keys().cloned().map(Target::Variable))
                    .collect()
            });
            ui.weak(
                "Select an assignment to edit or clear it. Entries remain here if storage changes.",
            );
            egui::ScrollArea::vertical()
                .id_salt("applied-types")
                .max_height(126.)
                .auto_shrink([false, true])
                .show_rows(ui, theme::ROW_HEIGHT, rows.len(), |ui, visible| {
                    for index in visible {
                        let target = &rows[index];
                        let Some(ty) = target.get(store) else {
                            continue;
                        };
                        let text =
                            format!("{}    {}", target.description(abi), store.describe_type(ty));
                        let item = ui.add_sized(
                            [ui.available_width(), theme::ROW_HEIGHT],
                            Button::selectable(false, RichText::new(&text).monospace()).truncate(),
                        );
                        let hint = match target {
                            Target::Variable(id) => {
                                format!("{text}\nStorage verification   {}", id.verification)
                            }
                            Target::Memory(_) => text,
                        };
                        if item.on_hover_text(hint).clicked() {
                            *action = Some(Action::Assign(index));
                        }
                    }
                });
        });
}
