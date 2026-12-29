//! Review the complete staged snapshot. Selection and policy changes
//! invalidate Apply until the user reviews a newly validated result.
use super::{
    super::{Prepared, kind_label},
    Action, Item, details, message,
};
use crate::{
    model::SectionInfo,
    theme,
    type_library::{Catalog, Decision, ImportOptions, ImportRow},
    type_store::{
        CategoryId, TypeId, conflict::ConflictPolicy, display::path, history::ProjectTypes,
    },
};
use eframe::egui::{self, Align, Button, Layout, RichText, Ui, vec2};
use std::collections::BTreeMap;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum View {
    Source,
    Current,
    Result,
}

struct Checked {
    prepared: Prepared,
    rows: BTreeMap<TypeId, ImportRow>,
    original: details::Index,
    result: details::Index,
    summary: String,
    changes: usize,
    replacements: usize,
}

pub(super) struct Review {
    catalog: Catalog,
    layouts: details::Index,
    options: ImportOptions,
    filter: String,
    conflicts_only: bool,
    entries: Vec<(TypeId, String)>,
    visible: Vec<TypeId>,
    focus: TypeId,
    member: Option<usize>,
    view: View,
    checked: Option<Checked>,
    stale: bool,
    error: Option<String>,
}

fn policy_label(p: ConflictPolicy) -> &'static str {
    match p {
        ConflictPolicy::ReplaceEmptyOrRenameAndAdd => "Complete forwards or rename",
        ConflictPolicy::RenameAndAdd => "Rename incoming",
        ConflictPolicy::UseExisting => "Keep project",
        ConflictPolicy::ReplaceExisting => "Replace project",
    }
}

fn policy(ui: &mut Ui, id: &str, value: &mut ConflictPolicy) -> bool {
    let before = *value;
    egui::ComboBox::from_id_salt(id)
        .width(202.)
        .selected_text(policy_label(*value))
        .show_ui(ui, |ui| {
            for p in [
                ConflictPolicy::ReplaceEmptyOrRenameAndAdd,
                ConflictPolicy::RenameAndAdd,
                ConflictPolicy::UseExisting,
                ConflictPolicy::ReplaceExisting,
            ] {
                ui.selectable_value(value, p, policy_label(p));
            }
        });
    *value != before
}

fn decision_label(d: Decision) -> (&'static str, egui::Color32) {
    match d {
        Decision::Add => ("Add", theme::EDGE_TRUE),
        Decision::Rename => ("Rename", theme::WARNING),
        Decision::Complete => ("Complete", theme::BLUE),
        Decision::Replace => ("Replace", theme::ERROR),
        Decision::Reuse => ("Reuse", theme::MUTED),
        Decision::Keep => ("Keep local", theme::WARNING),
        Decision::ProjectDependency => ("Project", theme::MUTED),
    }
}

fn conflict(row: &ImportRow) -> bool {
    matches!(
        row.decision,
        Decision::Rename | Decision::Keep | Decision::Replace | Decision::Complete
    )
}

impl Review {
    pub(super) fn new(catalog: Catalog, destination: CategoryId) -> Self {
        let options = catalog.all(destination);
        let mut entries: Vec<_> = catalog
            .store()
            .records()
            .map(|r| {
                (
                    r.id,
                    format!("{} {}", r.name, kind_label(&r.kind)).to_ascii_lowercase(),
                )
            })
            .collect();
        entries.sort_by(|a, b| a.1.cmp(&b.1));
        let visible = entries.iter().map(|(id, _)| *id).collect();
        let focus = catalog.ids().next().expect("nonempty library");
        let layouts = details::index(catalog.store(), catalog.abi(), catalog.ids());
        Self {
            catalog,
            layouts,
            options,
            entries,
            visible,
            focus,
            view: View::Source,
            member: None,
            filter: String::new(),
            conflicts_only: false,
            checked: None,
            stale: true,
            error: None,
        }
    }

    pub(super) fn validate(
        &mut self,
        project: &ProjectTypes,
        image: Option<&(String, Vec<SectionInfo>)>,
    ) {
        // Free any previous large staged result on this worker.
        self.checked = None;
        self.error = None;
        match self.prepare(project, image) {
            Ok(checked) => self.checked = Some(checked),
            Err(error) => {
                self.error = Some(error);
                self.conflicts_only = false;
            }
        }
        self.stale = false;
        self.view = View::Source;
        self.member = None;
        self.filter_rows();
    }

    fn prepare(
        &self,
        project: &ProjectTypes,
        image: Option<&(String, Vec<SectionInfo>)>,
    ) -> Result<Checked, String> {
        let abi = self.catalog.abi();
        let plan = self.catalog.preview(project, abi, &self.options)?;
        let store = plan.result().store();
        if store.has_assignments() {
            let (architecture, sections) =
                image.ok_or("Open a binary before importing applied types")?;
            store.validate_assignments(architecture, sections)?;
        }
        let changes = plan.changes();
        let count = |d| plan.rows.iter().filter(|r| r.decision == d).count();
        let replacements = count(Decision::Replace);
        let summary = format!(
            "{} new   ·   {} renamed   ·   {} completed   ·   {} replaced   ·   {} kept   ·   {} dependencies",
            count(Decision::Add),
            count(Decision::Rename),
            count(Decision::Complete),
            replacements,
            plan.rows.len() - changes,
            plan.rows.iter().filter(|r| r.dependency).count(),
        );
        let selected = plan
            .rows
            .iter()
            .filter(|r| r.decision.changes_project())
            .min_by_key(|r| (r.dependency, r.incoming != self.focus))
            .or_else(|| plan.rows.first())
            .ok_or("Empty type import")?
            .local;
        let original = details::index(
            project.store(),
            abi,
            plan.rows.iter().filter_map(|r| r.existing),
        );
        let result = details::index(store, abi, plan.rows.iter().map(|r| r.local));
        let rows = plan.rows.into_iter().map(|r| (r.incoming, r)).collect();
        let prepared = Prepared::new(plan.after, Item::Record(selected), abi, changes > 0)?;
        Ok(Checked {
            prepared,
            rows,
            original,
            result,
            summary,
            changes,
            replacements,
        })
    }

    pub(super) fn take_prepared(&mut self) -> Option<Prepared> {
        if self.stale {
            return None;
        }
        self.checked
            .take()
            .filter(|state| state.changes > 0)
            .map(|c| c.prepared)
    }

    fn filter_rows(&mut self) {
        let query = self.filter.trim().to_ascii_lowercase();
        self.visible.clear();
        for (id, key) in &self.entries {
            let row = self.checked.as_ref().and_then(|c| c.rows.get(id));
            if key.contains(&query)
                && (!self.conflicts_only || row.is_some_and(conflict))
                && (self.catalog.provenance(*id).is_some() || row.is_some())
            {
                self.visible.push(*id);
            }
        }
        if !self.visible.contains(&self.focus)
            && let Some(id) = self.visible.first()
        {
            self.focus = *id;
            self.view = View::Source;
            self.member = None;
        }
    }

    pub(super) fn show(
        &mut self,
        ui: &mut Ui,
        project: &ProjectTypes,
        can_publish: bool,
    ) -> Option<Action> {
        let mut action = None;
        ui.horizontal(|ui| {
            let source = self.catalog.label();
            ui.add_sized(
                [ui.available_width() * 0.30, 22.],
                egui::Label::new(RichText::new(source).strong()).truncate(),
            )
            .on_hover_text(source);
            ui.label("Conflicts");
            if policy(ui, "batch-conflicts", &mut self.options.policy) {
                self.options.overrides.clear();
                self.stale = true;
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if self.stale || self.checked.is_none() {
                    if ui
                        .add_enabled(
                            !self.options.selected.is_empty(),
                            Button::new("Update preview").fill(theme::NODE_SELECTED),
                        )
                        .clicked()
                    {
                        action = Some(Action::Recheck);
                    }
                } else if let Some(checked) = &self.checked {
                    let label = if checked.changes == 0 {
                        "Up to date"
                    } else if checked.replacements > 0 {
                        "Apply and replace"
                    } else {
                        "Apply import"
                    };
                    if ui
                        .add_enabled(
                            can_publish && checked.changes > 0,
                            Button::new(label).fill(theme::NODE_SELECTED),
                        )
                        .on_hover_text("Apply the reviewed batch as one undoable project change")
                        .clicked()
                    {
                        action = Some(Action::Apply);
                    }
                }
            });
        });
        ui.horizontal(|ui| {
            let warnings = self.catalog.diagnostics();
            if !warnings.is_empty() {
                let noun = if warnings.len() == 1 { "notice" } else { "notices" };
                let button = ui.button(RichText::new(format!("{} {noun} ▾", warnings.len())).color(theme::WARNING));
                egui::Popup::from_toggle_button_response(&button).width(520.).show(|ui| {
                    egui::ScrollArea::vertical().max_height(230.).show(ui, |ui| {
                        for warning in warnings {
                            ui.label(warning);
                        }
                    });
                });
            }
            let destination = path(project.store(), self.options.destination);
            if self.stale {
                message(ui, "Selection or policy changed. Update the preview to check dependencies and layouts.", theme::WARNING);
            } else if let Some(error) = &self.error {
                message(ui, error, theme::ERROR);
            } else if let Some(checked) = &self.checked {
                message(ui, &format!("Into {destination}   ·   {}", checked.summary), theme::TEXT);
            }
        });
        if let Some(checked) = &self.checked
            && !self.stale
            && checked.replacements > 0
        {
            message(
                ui,
                "Replacement updates existing IDs. All project references and assignments will use the new definitions.",
                theme::WARNING,
            );
        }
        ui.separator();
        let height = (ui.available_height() - 4.).max(200.);
        let width = ui.available_width();
        ui.allocate_ui_with_layout(
            vec2(width, height),
            Layout::left_to_right(Align::TOP),
            |ui| {
                let down = Layout::top_down(Align::Min);
                let left = (width * 0.46).min(530.);
                ui.allocate_ui_with_layout(vec2(left, height), down, |ui| {
                    ui.set_width(left);
                    ui.set_height(height);
                    self.list(ui);
                });
                ui.separator();
                ui.allocate_ui_with_layout(vec2(ui.available_width(), height), down, |ui| {
                    ui.set_height(height);
                    self.detail(ui, project);
                });
            },
        );
        action
    }

    fn list(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            let filter = ui.add(
                egui::TextEdit::singleline(&mut self.filter)
                    .hint_text("Filter name or kind")
                    .char_limit(128)
                    .desired_width((ui.available_width() - 140.).max(80.)),
            );
            let toggle = ui.add_enabled(
                self.checked.is_some(),
                egui::Checkbox::new(&mut self.conflicts_only, "Conflicts only"),
            );
            if filter.changed() || toggle.changed() {
                self.filter_rows();
            }
        });
        ui.horizontal(|ui| {
            if ui
                .button("All")
                .on_hover_text("Select all source definitions")
                .clicked()
            {
                self.options.selected = self.catalog.ids().collect();
                self.stale = true;
            }
            if ui.button("None").clicked() {
                self.options.selected.clear();
                self.stale = true;
            }
            if ui
                .button("Select visible")
                .on_hover_text("Add all filtered definitions to the selection")
                .clicked()
            {
                self.options.selected.extend(
                    self.visible
                        .iter()
                        .filter(|id| self.catalog.provenance(**id).is_some()),
                );
                self.stale = true;
            }
            ui.weak(format!(
                "{} / {} selected",
                self.options.selected.len(),
                self.catalog.ids().len()
            ));
        });
        ui.weak("Referenced types are included automatically.");
        let width = ui.available_width() - 12.;
        let cols = [
            ("Source", 26.),
            ("Action", width * 0.48),
            ("Result", width * 0.73),
        ];
        theme::column_header(ui, &cols, 0.);
        if self.visible.is_empty() {
            ui.weak("No matching definitions");
            return;
        }
        theme::rows(
            ui,
            "import-list",
            self.visible.len(),
            theme::ROW_HEIGHT,
            0.,
            None,
            |ui, i, rect| {
                let id = self.visible[i];
                let record = self.catalog.store().get(id)?;
                let checked = self.checked.as_ref().filter(|_| !self.stale);
                let row = checked.and_then(|c| c.rows.get(&id));
                let mut selected = self.options.selected.contains(&id);
                let start = rect.left() + cols[0].1;
                let split = rect.left() + cols[1].1;
                let end = rect.left() + cols[2].1;
                if self.catalog.provenance(id).is_some() {
                    let mut cell = ui.new_child(
                        egui::UiBuilder::new()
                            .id_salt(("select", id))
                            .max_rect(rect.with_max_x(start))
                            .layout(Layout::left_to_right(Align::Center)),
                    );
                    if cell
                        .add(egui::Checkbox::without_text(&mut selected))
                        .changed()
                    {
                        if selected {
                            self.options.selected.insert(id);
                        } else {
                            self.options.selected.remove(&id);
                        }
                        self.stale = true;
                    }
                }
                let response = theme::row_response(
                    ui,
                    ui.scope_id().with(("import-row", id)),
                    rect.with_min_x(start),
                    self.focus == id,
                    false,
                );
                if response.clicked() {
                    self.focus = id;
                    self.member = None;
                    self.view = View::Source;
                }
                let (label, color) = row
                    .map(|r| decision_label(r.decision))
                    .unwrap_or((if self.stale { "Pending" } else { "Skipped" }, theme::MUTED));
                let name = row
                    .and_then(|r| checked?.prepared.types.store().get(r.local))
                    .map_or("", |r| r.name.as_str());
                let dependency = row.is_some_and(|r| r.dependency);
                theme::cell_text(
                    ui,
                    rect.with_min_x(start).with_max_x(split),
                    &record.name,
                    if row.is_some() || selected {
                        theme::SYNTAX_TYPE
                    } else {
                        theme::MUTED
                    },
                );
                theme::cell_text(
                    ui,
                    rect.with_min_x(split).with_max_x(end),
                    if dependency {
                        format!("↳ {label}")
                    } else {
                        label.to_owned()
                    },
                    color,
                );
                theme::cell_text(ui, rect.with_min_x(end), name, theme::TEXT);
                let note = if row.is_some_and(|r| r.decision == Decision::Reuse) {
                    "\nEquivalent definition. Keep the project's comments and source history."
                } else {
                    ""
                };
                response.on_hover_text(format!(
                    "{}   ·   {}{}\n{}  →  {name}{note}",
                    kind_label(&record.kind),
                    label,
                    if dependency { " (dependency)" } else { "" },
                    record.name
                ));
                None::<()>
            },
        );
    }

    fn detail(&mut self, ui: &mut Ui, project: &ProjectTypes) {
        if self.visible.is_empty() {
            return;
        }
        let id = self.focus;
        let incoming = self.catalog.store().get(id).expect("visible record");
        let checked = self.checked.as_ref();
        let row = checked.and_then(|c| c.rows.get(&id));
        let mut choices = vec![(View::Source, "Incoming")];
        if row.is_some_and(|r| r.existing.is_some()) {
            choices.push((View::Current, "Project"));
        }
        if row.is_some() && !self.stale {
            choices.push((View::Result, "Result"));
        }
        if !choices.iter().any(|(v, _)| *v == self.view) {
            self.view = View::Source;
        }
        ui.horizontal(|ui| {
            if theme::segmented(ui, &mut self.view, &choices) {
                self.member = None;
            }
            if let Some(row) = row
                && !self.stale
            {
                let (text, color) = decision_label(row.decision);
                ui.colored_label(color, text);
                if row.dependency {
                    ui.weak("Dependency");
                }
            }
        });
        if row.is_some_and(conflict)
            || self.options.overrides.contains_key(&id)
            || (self.error.is_some() && self.catalog.provenance(id).is_some())
        {
            ui.horizontal(|ui| {
                ui.label("This type");
                let mut value = self
                    .options
                    .overrides
                    .get(&id)
                    .copied()
                    .unwrap_or(self.options.policy);
                if policy(ui, "individual-conflict", &mut value) {
                    self.options.overrides.insert(id, value);
                    self.stale = true;
                }
                if self.options.overrides.contains_key(&id) && ui.button("Use group").clicked() {
                    self.options.overrides.remove(&id);
                    self.stale = true;
                }
            });
        }
        ui.separator();
        let (store, record, index, origin) = if self.view == View::Result
            && let (Some(c), Some(row)) = (checked, row)
        {
            let types = &c.prepared.types;
            (
                types.store(),
                types.store().get(row.local).expect("checked result"),
                &c.result,
                types.provenance(row.local),
            )
        } else if (self.view == View::Current || self.catalog.provenance(id).is_none())
            && let (Some(c), Some(local)) = (checked, row.and_then(|r| r.existing))
        {
            (
                project.store(),
                project.store().get(local).expect("checked project record"),
                &c.original,
                project.provenance(local),
            )
        } else {
            (
                self.catalog.store(),
                incoming,
                &self.layouts,
                self.catalog.provenance(id),
            )
        };
        ui.push_id((id, self.view as u8), |ui| {
            details::show(
                ui,
                store,
                record,
                index.get(&record.id),
                origin,
                &mut self.member,
            );
        });
    }
}
