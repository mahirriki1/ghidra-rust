//! Explicit installation and invocation. The catalog never contains a launch path.
use super::*;
pub(super) use crate::extensions::Manifest;
use crate::extensions::{Search, Validated};
use crate::search::MemoryPattern;
use serde::{Deserialize, Serialize};

const MAX_INSTALLED: usize = 8;
const MAX_TOTAL: usize = 64;
const MAX_CATALOG_BYTES: usize = 40 * 1024;

use crate::extensions::sdk::{self, Scope};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};

mod catalog;
mod desktop;
pub(super) use desktop::ToolTabs;
mod run;
pub(super) mod runner;
pub(super) use run::Binding;
mod ui;
use catalog::*;
pub(super) use catalog::{Catalog, Tool};
pub(super) use run::Reply;
use run::*;
use ui::Decision;

#[derive(Default)]
pub(super) struct Manager {
    pub open: bool,
    preview: Option<Manifest>,
    tool: Option<Tool>,
    error: Option<String>,
    selected: String,
    query: String,
    filter: usize,
    tab: usize,
    browse: bool,
    activity: VecDeque<String>,
    pub(super) events: VecDeque<(String, bool)>,
    page: ui::Page,
    output: Option<Run>,
    undo: Option<Binding>,
    trust: Option<Trust>,
    stop: Option<Arc<AtomicBool>>,
    pending: Option<String>,
}

impl Manager {
    fn record(&mut self, text: String) {
        self.events.push_back((text.clone(), false));
        if self.events.len() > 25 {
            self.events.pop_front();
        }
        self.activity.push_front(text);
        self.activity.truncate(25);
    }
    fn fail(&mut self, error: String) {
        let error = theme::display_label(&crop(&error, 512));
        self.record(error.clone());
        if let Some(event) = self.events.back_mut() {
            event.1 = true;
        }
        self.error = Some(error);
    }
    fn select(&mut self, id: &str) {
        self.selected = id.into();
        self.tab = 0;
        self.browse = false;
        self.error = None;
        self.page = ui::Page::Main;
    }
    pub(super) fn review_tool(&mut self, tool: Result<Tool, String>) {
        self.open = true;
        match tool {
            Ok(tool) => self.tool = Some(tool),
            Err(e) => self.fail(e),
        }
    }
    fn close(&mut self) {
        self.open = false;
        self.page = ui::Page::Main;
        self.preview = None;
        self.tool = None;
        self.trust = None;
        self.error = None;
    }
    pub(super) fn saved(&mut self, error: Option<&str>) {
        if let Some(action) = self.pending.take() {
            if let Some(error) = error {
                self.fail(error.into())
            } else {
                self.record(action)
            }
            self.open = true;
        }
    }
}
impl DesktopApp {
    pub(super) fn choose_extension(&mut self, ctx: &egui::Context) {
        let sender = self.file_dialogs.sender();
        let initial = self.dialog_directory();
        self.extensions.open = false;
        self.file_task(ctx, move || {
            let path = request_file(&sender, FileDialogKind::OpenExtension, initial);
            if let Some(path) = path.as_ref().filter(|p| {
                p.extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("grtool"))
            }) {
                return FileEvent::ExtensionTool(Tool::load(path));
            }
            FileEvent::Extension(path.as_deref().map(Manifest::load).transpose())
        });
    }

    pub(super) fn review_extension(&mut self, result: Result<Option<Manifest>, String>) {
        self.extensions.open = true;
        match result {
            Ok(preview) => self.extensions.preview = preview,
            Err(error) => self.extensions.fail(error),
        }
    }

    pub(super) fn execute_extension(&mut self, key: &str, context: &egui::Context) {
        if self.navigation_commands_blocked()
            || (!self.search_available() && !Catalog::opens_tab(key))
        {
            self.status = "Open a program and finish the current operation first".into();
            return;
        }
        if let Err(e) = self.run_command(key, context) {
            self.extensions.fail(e.clone());
            self.status = e;
            self.extensions.open = true;
        }
        context.request_repaint();
    }

    fn run_search(&mut self, search: Validated, context: &egui::Context) {
        match search {
            Validated::Memory(spec) => {
                let mode = match &spec.pattern {
                    MemoryPattern::Hex { .. } => MemoryMode::Hex,
                    MemoryPattern::Ascii { .. } => MemoryMode::Ascii,
                    MemoryPattern::Utf16Le { .. } => MemoryMode::Utf16Le,
                    MemoryPattern::Utf16Be { .. } => MemoryMode::Utf16Be,
                };
                self.start_memory_search(spec, mode, context);
            }
            Validated::Text(spec, _) => self.start_text_search(spec),
        }
        context.request_repaint();
    }

    pub(super) fn extension_dialog(&mut self, ctx: &egui::Context) {
        if !self.extensions.open {
            return;
        }
        if self.file_job.is_none() && self.extensions.stop.take().is_some() {
            self.extensions.fail(self.status.clone())
        }
        let Some(cat) = self.preferences.catalog() else {
            return;
        };
        let label = if self.info.is_some() {
            self.program_label()
        } else {
            "No program".into()
        };
        let stamp = Binding::capture(self);
        let available = self.search_available();
        let shortcut =
            ctx.input_mut(|input| {
                if let Some(i) = input.events.iter().position(|e| {
                    self.commands.bindings.lookup(e) == Some(commands::Action::Palette)
                }) {
                    input.events.remove(i);
                    true
                } else {
                    false
                }
            });
        let tooltip = self.commands.tooltip(commands::Action::Palette);
        let modal = egui::Modal::new(egui::Id::unique("desktop-extensions")).show(ctx, |ui| {
            self.extensions.show(
                ui,
                cat,
                &label,
                available,
                stamp.as_ref(),
                (&tooltip, shortcut),
            )
        });
        let decision = if modal.should_close() {
            Decision::Back
        } else {
            modal.inner
        };
        if matches!(decision, Decision::None) {
            return;
        }
        self.extensions.open = false;
        let result = match decision {
            Decision::Close => {
                self.extensions.close();
                Ok(())
            }
            Decision::Back => {
                let m = &mut self.extensions;
                if let Some(stop) = &m.stop {
                    stop.store(true, Ordering::Relaxed)
                } else if m.page != ui::Page::Main
                    || m.trust.is_some()
                    || m.preview.is_some()
                    || m.tool.is_some()
                    || m.browse
                {
                    m.close();
                    m.browse = false;
                } else {
                    m.close();
                    return;
                }
                m.open = true;
                Ok(())
            }
            Decision::Update(next, action) => {
                if let Err(error) = next.validate() {
                    self.extensions.fail(error);
                    self.extensions.open = true;
                    return;
                }
                self.extensions.close();
                self.extensions.output = None;
                self.extensions.pending = Some(action);
                self.save_extensions(next, ctx);
                Ok(())
            }
            Decision::Load => {
                self.extensions.close();
                self.choose_extension(ctx);
                Ok(())
            }
            Decision::Palette => {
                self.extensions.close();
                self.run_action(commands::Action::Palette, ctx);
                Ok(())
            }
            Decision::Run(key) => {
                self.extensions.close();
                self.execute_extension(&key, ctx);
                Ok(())
            }
            Decision::Trust => self.trust_once(ctx),
            Decision::Apply => self.apply_selected(ctx),
            Decision::Undo => {
                if self.extensions.undo.take().is_some_and(|s| s.current(self))
                    && self.can_undo_edit()
                    && self.undo.back().is_some_and(|e| e.batch.is_some())
                {
                    self.undo(ctx);
                    self.extensions.output = None;
                    self.extensions.record("Undid labels".into());
                    self.extensions.open = true;
                    Ok(())
                } else {
                    Err(STALE.into())
                }
            }
            Decision::Go(link) => {
                if !self
                    .extensions
                    .output
                    .as_ref()
                    .is_some_and(|r| r.binding.current(self))
                    || self.navigation_commands_blocked()
                {
                    Err(STALE.into())
                } else {
                    self.extensions.close();
                    match link {
                        Link::Address(pc) => self.navigate_annotation(pc, true, ctx),
                        Link::Record(id) => self.inspect_record(id),
                        Link::Unmapped(_) => {}
                    }
                    Ok(())
                }
            }
            Decision::None => unreachable!(),
        };
        if let Err(e) = result {
            self.extensions.fail(e);
            self.extensions.open = true
        }
        ctx.request_repaint();
    }
}
#[cfg(test)]
mod tests;
