//! Declarative extension API v1. Manifests contribute named searches only.
//! No command strings, callbacks, host paths or automatic invocation.
use super::*;
use crate::search::{MemoryPattern, MemorySearchSpec};
use crate::search_text::{TextSearchSpec, TextSources};
use serde::{Deserialize, Serialize};
use std::io::Read;

const API: u16 = 1;
const MAX_MANIFEST: u64 = 16 * 1024;
const MAX_INSTALLED: usize = 8;
const MAX_COMMANDS: usize = 16;
const MAX_TOTAL: usize = 64;
const MAX_CATALOG_BYTES: usize = 40 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Manifest {
    api_version: u16,
    id: String,
    name: String,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_COMMANDS>")]
    commands: Vec<Contribution>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Contribution {
    id: String,
    title: String,
    search: Search,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Search {
    Hex {
        pattern: String,
    },
    Ascii {
        text: String,
        match_case: bool,
    },
    Utf16Le {
        text: String,
        match_case: bool,
    },
    Text {
        query: String,
        match_case: bool,
        source: Source,
    },
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Source {
    All,
    Names,
    Imports,
    Exports,
    Labels,
    Comments,
    Strings,
}

enum Validated {
    Memory(MemorySearchSpec, MemoryMode),
    Text(TextSearchSpec),
}

impl Search {
    /// JSON already quotes newlines and backslashes. Also make directional
    /// controls visible, using JSON escapes so the review still round-trips.
    fn review(&self) -> String {
        use std::fmt::Write as _;
        let json = serde_json::to_string(self).expect("search contains only JSON primitives");
        if !json.chars().any(theme::label_control) {
            return json;
        }
        let mut preview = String::with_capacity(json.len());
        for ch in json.chars() {
            if theme::label_control(ch) {
                let _ = write!(preview, "\\u{:04x}", u32::from(ch));
            } else {
                preview.push(ch);
            }
        }
        preview
    }

    fn prepare(&self) -> Result<Validated, String> {
        let (spec, mode) = match self {
            Self::Hex { pattern } => (MemorySearchSpec::hex(pattern)?, MemoryMode::Hex),
            Self::Ascii { text, match_case } => (
                MemorySearchSpec {
                    pattern: MemoryPattern::Ascii { text: text.clone() },
                    match_case: *match_case,
                },
                MemoryMode::Ascii,
            ),
            Self::Utf16Le { text, match_case } => (
                MemorySearchSpec {
                    pattern: MemoryPattern::Utf16Le { text: text.clone() },
                    match_case: *match_case,
                },
                MemoryMode::Utf16Le,
            ),
            Self::Text {
                query,
                match_case,
                source,
            } => {
                let spec = TextSearchSpec {
                    query: query.clone(),
                    match_case: *match_case,
                    sources: match source {
                        Source::All => TextSources::ALL,
                        Source::Names => TextSources::NAMES,
                        Source::Imports => TextSources::IMPORTS,
                        Source::Exports => TextSources::EXPORTS,
                        Source::Labels => TextSources::LABELS,
                        Source::Comments => TextSources::COMMENTS,
                        Source::Strings => TextSources::STRINGS,
                    },
                };
                spec.validate()?;
                return Ok(Validated::Text(spec));
            }
        };
        spec.compile()?;
        Ok(Validated::Memory(spec, mode))
    }
}

fn valid_id(s: &str) -> bool {
    (1..=48).contains(&s.len())
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'.' | b'-')
        })
}

fn valid_label(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.trim() == s
        && s.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
}

impl Manifest {
    fn load(path: &Path) -> Result<Self, String> {
        let mut bytes = Vec::new();
        crate::session::open_regular_file(path, MAX_MANIFEST)?
            .take(MAX_MANIFEST + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if bytes.len() as u64 > MAX_MANIFEST {
            return Err("Extension exceeds 16 KiB".into());
        }
        let manifest: Self =
            serde_json::from_slice(&bytes).map_err(|e| format!("Invalid extension: {e}"))?;
        manifest.validate()?;
        Ok(manifest)
    }

    fn validate(&self) -> Result<(), String> {
        if self.api_version != API {
            return Err(format!(
                "Unsupported extension API version {}",
                self.api_version
            ));
        }
        if !valid_id(&self.id)
            || !valid_label(&self.name)
            || !(1..=MAX_COMMANDS).contains(&self.commands.len())
        {
            return Err("Invalid extension identifier, name or command count".into());
        }
        for (i, command) in self.commands.iter().enumerate() {
            if !valid_id(&command.id)
                || !valid_label(&command.title)
                || self.commands[..i]
                    .iter()
                    .any(|other| other.id == command.id || other.title == command.title)
            {
                return Err("Invalid or duplicate extension command".into());
            }
            command
                .search
                .prepare()
                .map_err(|e| format!("Invalid search in {}: {e}", command.id))?;
        }
        Ok(())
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
            Ok(Validated::Memory(spec, mode)) => self.start_memory_search(spec, mode, context),
            Ok(Validated::Text(spec)) => self.start_text_search(spec),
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
        let mut load = false;
        let mut close = false;
        let mut next = None;
        let modal = egui::Modal::new(egui::Id::unique("desktop-extensions")).show(context, |ui| {
            ui.set_width((context.content_rect().width() - 48.).clamp(310., 565.));
            ui.heading("Search extensions");
            ui.weak("API v1 · Enabled commands run from the command palette and replace the current search.");
            ui.separator();
            if let Some(manifest) = &self.extensions.preview {
                let replaces = catalog.entries.iter().any(|e| e.manifest.id == manifest.id);
                ui.strong(format!("{}  ({})", manifest.name, manifest.id));
                ScrollArea::vertical().max_height(context.content_rect().height() * 0.45).show(ui, |ui| {
                    for command in &manifest.commands {
                        ui.label(&command.title);
                        ui.add(egui::Label::new(egui::RichText::new(command.search.review()).monospace()).wrap());
                    }
                });
                ui.horizontal(|ui| {
                    if ui.button(if replaces { "Replace and enable" } else { "Install and enable" }).clicked() {
                        match catalog.with(manifest.clone()) {
                            Ok(updated) => next = Some(updated),
                            Err(error) => self.extensions.error = Some(error),
                        }
                    }
                    close = ui.button("Cancel").clicked();
                });
            } else {
                if catalog.entries.is_empty() { ui.label("No search extensions installed."); }
                ScrollArea::vertical().max_height(context.content_rect().height() * 0.45).show(ui, |ui| {
                    for (i, entry) in catalog.entries.iter().enumerate() {
                        ui.push_id(i, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                let mut enabled = entry.enabled;
                                if ui.checkbox(&mut enabled, &entry.manifest.name).changed() {
                                    let mut changed = catalog.clone();
                                    changed.entries[i].enabled = enabled;
                                    next = Some(changed);
                                }
                                if ui.small_button("Remove").clicked() {
                                    let mut changed = catalog.clone();
                                    changed.entries.remove(i);
                                    next = Some(changed);
                                }
                            });
                            ui.weak(format!("{} · {} commands", entry.manifest.id, entry.manifest.commands.len()));
                        });
                    }
                });
                ui.horizontal(|ui| {
                    load = ui.button("Load extension…").clicked();
                    close = ui.button("Close").clicked();
                });
            }
            if let Some(error) = &self.extensions.error { ui.colored_label(theme::WARNING, error); }
        });
        if close || modal.should_close() {
            self.extensions = Default::default();
        } else if let Some(catalog) = next {
            self.extensions = Default::default();
            self.save_extensions(catalog, context);
        } else if load {
            self.choose_extension(context);
        }
    }
}

#[cfg(test)]
mod tests;
