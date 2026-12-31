//! Desktop review, installation and explicit invocation of search packages.
use super::*;
pub(super) use crate::extensions::Manifest;
use crate::extensions::{Search, Validated};
use crate::search::MemoryPattern;
use serde::{Deserialize, Serialize};

const MAX_INSTALLED: usize = 8;
const MAX_TOTAL: usize = 64;
const MAX_CATALOG_BYTES: usize = 40 * 1024;

fn show_commands(manifest: &Manifest, ui: &mut egui::Ui) {
    for command in &manifest.commands {
        ui.horizontal_wrapped(|ui| {
            ui.strong(&command.title);
            ui.weak(format!("{}/{}", manifest.id, command.id));
        });
        let parameters = egui::RichText::new(command.search.review()).monospace();
        ui.add(egui::Label::new(parameters).wrap());
        ui.add_space(4.);
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    enabled: bool,
    manifest: Manifest,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Catalog {
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_INSTALLED>")]
    entries: Vec<Entry>,
}

impl Catalog {
    pub fn validate(&self) -> Result<(), String> {
        let mut count = 0;
        if self.entries.len() > MAX_INSTALLED {
            return Err("At most eight extensions can be installed".into());
        }
        for (i, entry) in self.entries.iter().enumerate() {
            entry.manifest.validate()?;
            if self.entries[..i]
                .iter()
                .any(|old| old.manifest.id == entry.manifest.id)
            {
                return Err("Duplicate extension ID".into());
            }
            count += entry.manifest.commands.len();
        }
        if count > MAX_TOTAL
            || serde_json::to_vec_pretty(self)
                .map_err(|e| e.to_string())?
                .len()
                > MAX_CATALOG_BYTES
        {
            return Err("Extensions exceed the 64-command or 40 KiB catalog limit".into());
        }
        Ok(())
    }

    fn with(&self, manifest: Manifest) -> Result<Self, String> {
        let mut next = self.clone();
        next.entries.retain(|old| old.manifest.id != manifest.id);
        next.entries.push(Entry {
            enabled: true,
            manifest,
        });
        next.validate()?;
        Ok(next)
    }

    pub fn actions(&self) -> impl Iterator<Item = (String, String)> + '_ {
        self.entries.iter().filter(|e| e.enabled).flat_map(|entry| {
            let manifest = &entry.manifest;
            manifest.commands.iter().map(move |cmd| {
                (
                    format!("{}/{}", manifest.id, cmd.id),
                    format!(
                        "Extension · {} · {} [{}]",
                        manifest.name, cmd.title, manifest.id
                    ),
                )
            })
        })
    }

    fn resolve(&self, key: &str) -> Option<&Search> {
        let (package, id) = key.split_once('/')?;
        self.entries
            .iter()
            .find(|entry| entry.enabled && entry.manifest.id == package)?
            .manifest
            .commands
            .iter()
            .find(|cmd| cmd.id == id)
            .map(|cmd| &cmd.search)
    }
}

#[derive(Default)]
pub(super) struct Manager {
    pub open: bool,
    preview: Option<Manifest>,
    error: Option<String>,
}

enum Decision {
    Close,
    Load,
    Update(Catalog),
}

impl Manager {
    fn show(&mut self, ui: &mut egui::Ui, catalog: &Catalog) -> Option<Decision> {
        let mut decision = None;
        ui.set_width((ui.ctx().content_rect().width() - 48.).clamp(310., 565.));
        ui.heading("Search extensions");
        ui.weak("API v1 · Run enabled commands from the palette to replace the current search.");
        ui.separator();
        let scroll = ScrollArea::vertical().max_height(ui.ctx().content_rect().height() * 0.45);
        if let Some(manifest) = &self.preview {
            let replaces = catalog.entries.iter().any(|e| e.manifest.id == manifest.id);
            ui.strong(format!("{}  ({})", manifest.name, manifest.id));
            scroll
                .id_salt("preview")
                .show(ui, |ui| show_commands(manifest, ui));
            ui.horizontal(|ui| {
                let action = if replaces {
                    "Replace and enable"
                } else {
                    "Install and enable"
                };
                if ui.button(action).clicked() {
                    match catalog.with(manifest.clone()) {
                        Ok(updated) => decision = Some(Decision::Update(updated)),
                        Err(error) => self.error = Some(error),
                    }
                }
                if ui.button("Cancel").clicked() {
                    decision = Some(Decision::Close);
                }
            });
        } else {
            if catalog.entries.is_empty() {
                ui.label("No search extensions installed.");
            }
            scroll.id_salt("installed").show(ui, |ui| {
                for (i, entry) in catalog.entries.iter().enumerate() {
                    let manifest = &entry.manifest;
                    ui.push_id(&manifest.id, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            let mut enabled = entry.enabled;
                            if ui.checkbox(&mut enabled, &manifest.name).changed() {
                                let mut updated = catalog.clone();
                                updated.entries[i].enabled = enabled;
                                decision = Some(Decision::Update(updated));
                            }
                            if ui.small_button("Remove").clicked() {
                                let mut updated = catalog.clone();
                                updated.entries.remove(i);
                                decision = Some(Decision::Update(updated));
                            }
                        });
                        let caption =
                            format!("{} · {} commands", manifest.id, manifest.commands.len());
                        ui.collapsing(caption, |ui| show_commands(manifest, ui));
                    });
                }
            });
            ui.horizontal(|ui| {
                if ui.button("Load extension…").clicked() {
                    decision = Some(Decision::Load);
                }
                if ui.button("Close").clicked() {
                    decision = Some(Decision::Close);
                }
            });
        }
        if let Some(error) = &self.error {
            ui.colored_label(theme::WARNING, error);
        }
        decision
    }
}

impl DesktopApp {
    pub(super) fn choose_extension(&mut self, ctx: &egui::Context) {
        let sender = self.file_dialogs.sender();
        let initial = self.dialog_directory();
        self.extensions.open = false;
        self.file_task(ctx, move || {
            let result = request_file(&sender, FileDialogKind::OpenExtension, initial)
                .map(|path| Manifest::load(&path))
                .transpose();
            FileEvent::Extension(result)
        });
    }

    pub(super) fn review_extension(&mut self, result: Result<Option<Manifest>, String>) {
        self.extensions = Manager {
            open: true,
            ..Default::default()
        };
        match result {
            Ok(preview) => self.extensions.preview = preview,
            Err(error) => self.extensions.error = Some(error),
        }
    }

    pub(super) fn execute_extension(&mut self, key: &str, context: &egui::Context) {
        if self.navigation_commands_blocked() || !self.search_available() {
            self.status = "Open a program and finish the current operation first".into();
            return;
        }
        let Some(search) = self.preferences.catalog().and_then(|c| c.resolve(key)) else {
            self.status = "Extension command is unavailable".into();
            return;
        };
        match search.prepare() {
            Ok(Validated::Memory(spec)) => {
                let mode = match &spec.pattern {
                    MemoryPattern::Hex { .. } => MemoryMode::Hex,
                    MemoryPattern::Ascii { .. } => MemoryMode::Ascii,
                    MemoryPattern::Utf16Le { .. } => MemoryMode::Utf16Le,
                    MemoryPattern::Utf16Be { .. } => MemoryMode::Utf16Be,
                };
                self.start_memory_search(spec, mode, context);
            }
            Ok(Validated::Text(spec, _)) => self.start_text_search(spec),
            Err(error) => self.status = error,
        }
        context.request_repaint();
    }

    pub(super) fn extension_dialog(&mut self, context: &egui::Context) {
        if !self.extensions.open {
            return;
        }
        let Some(catalog) = self.preferences.catalog() else {
            return;
        };
        let modal = egui::Modal::new(egui::Id::unique("desktop-extensions"))
            .show(context, |ui| self.extensions.show(ui, catalog));
        if modal.should_close() {
            self.extensions = Default::default();
        } else if let Some(decision) = modal.inner {
            self.extensions = Default::default();
            match decision {
                Decision::Update(next) => self.save_extensions(next, context),
                Decision::Load => self.choose_extension(context),
                Decision::Close => {}
            }
        }
    }
}

#[cfg(test)]
mod tests;
