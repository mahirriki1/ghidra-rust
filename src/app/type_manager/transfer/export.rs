use super::{Item, Job, message};
use crate::{
    theme,
    type_library::Export,
    type_store::{CategoryId, MAX_CATEGORY_DEPTH, MAX_TYPE_NAME, TypeId, TypeStore, display::path},
};
use eframe::egui::{self, Align, Button, Layout, TextEdit, Ui};
use std::{collections::BTreeSet, path::PathBuf, sync::Arc};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Scope {
    Project,
    Category(CategoryId),
    Type(TypeId),
}

impl Scope {
    pub(super) fn roots(self, store: &TypeStore) -> BTreeSet<TypeId> {
        store
            .records()
            .filter_map(|r| {
                let include = match self {
                    Self::Project => true,
                    Self::Type(id) => id == r.id,
                    Self::Category(id) => {
                        let mut category = r.category;
                        for _ in 0..MAX_CATEGORY_DEPTH {
                            if category == id {
                                break;
                            }
                            let Some(c) = store.category(category) else {
                                break;
                            };
                            category = c.parent;
                        }
                        category == id
                    }
                };
                include.then_some(r.id)
            })
            .collect()
    }
}

pub(super) struct ExportForm {
    name: String,
    version: String,
    scope: Scope,
    selected: Option<TypeId>,
    folder: CategoryId,
    pub ready: Option<Arc<Export>>,
    pub saved: Option<PathBuf>,
}

impl ExportForm {
    pub(super) fn new(item: Item, folder: CategoryId) -> Self {
        let selected = if let Item::Record(id) = item {
            Some(id)
        } else {
            None
        };
        let mut scope = if folder == CategoryId::ROOT {
            Scope::Project
        } else {
            Scope::Category(folder)
        };
        if let Some(id) = selected {
            scope = Scope::Type(id);
        }
        Self {
            name: "Project types".into(),
            version: "1.0.0".into(),
            scope,
            selected,
            folder,
            ready: None,
            saved: None,
        }
    }

    pub(super) fn show(&mut self, ui: &mut Ui, store: &TypeStore) -> Option<Job> {
        let mut changed = false;
        let mut job = None;
        ui.horizontal(|ui| {
            ui.label("Library name");
            changed |= ui
                .add(
                    TextEdit::singleline(&mut self.name)
                        .char_limit(MAX_TYPE_NAME + 1)
                        .desired_width(240.),
                )
                .changed();
            ui.label("Version");
            changed |= ui
                .add(
                    TextEdit::singleline(&mut self.version)
                        .char_limit(65)
                        .desired_width(115.),
                )
                .changed();
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button("Preview export").clicked() {
                    job = Some(Job::Export(
                        self.scope,
                        self.name.clone(),
                        self.version.clone(),
                    ));
                    self.saved = None;
                }
            });
        });
        ui.horizontal(|ui| {
            ui.label("Include");
            changed |= ui
                .radio_value(&mut self.scope, Scope::Project, "Project")
                .changed();
            if self.folder != CategoryId::ROOT {
                changed |= ui
                    .radio_value(
                        &mut self.scope,
                        Scope::Category(self.folder),
                        "Current category and children",
                    )
                    .on_hover_text(path(store, self.folder))
                    .changed();
            }
            if let Some(id) = self.selected {
                changed |= ui
                    .radio_value(&mut self.scope, Scope::Type(id), "Selected type")
                    .on_hover_text(&store.get(id).expect("current type").name)
                    .changed();
            }
        });
        if changed {
            self.ready = None;
            self.saved = None;
        }
        ui.weak("Includes referenced definitions, categories, comments and source history. Excludes binary data and project assignments.");
        ui.separator();
        if let Some(saved) = &self.saved {
            message(ui, &format!("Saved {}", saved.display()), theme::EDGE_TRUE);
        }
        let Some(export) = &self.ready else {
            ui.label("Preview the export to check the full list of definitions before saving.");
            return job;
        };
        ui.horizontal(|ui| {
            ui.strong(format!(
                "{} definitions   ·   {} added dependencies   ·   {} bytes",
                export.definitions,
                export.dependencies,
                export.bytes().len()
            ));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .add(Button::new("Save library…").fill(theme::NODE_SELECTED))
                    .on_hover_text("Save the reviewed library to a new .grtypes file")
                    .clicked()
                {
                    job = Some(Job::Save(export.clone()));
                }
            });
        });
        let width = ui.available_width() - 12.;
        let cols = [
            ("Type", 0.),
            ("Category", width * 0.36),
            ("Reason", width * 0.8),
        ];
        theme::column_header(ui, &cols, 0.);
        theme::rows(
            ui,
            "export-types",
            export.included.len(),
            theme::ROW_HEIGHT,
            0.,
            None,
            |ui, i, rect| {
                let (id, dependency) = export.included[i];
                let record = store.get(id)?;
                let folder = path(store, record.category);
                let split = rect.left() + cols[1].1;
                let last = rect.left() + cols[2].1;
                theme::cell_text(ui, rect.with_max_x(split), &record.name, theme::SYNTAX_TYPE);
                theme::cell_text(
                    ui,
                    rect.with_min_x(split).with_max_x(last),
                    &folder,
                    theme::TEXT,
                );
                theme::cell_text(
                    ui,
                    rect.with_min_x(last),
                    if dependency { "Dependency" } else { "Selected" },
                    theme::MUTED,
                );
                ui.interact(rect, ui.scope_id().with(id), egui::Sense::hover())
                    .on_hover_text(format!("{}/{}", folder.trim_end_matches('/'), record.name));
                None::<()>
            },
        );
        job
    }
}
