//! Data Type Manager source selection and explicit, two-stage review.
mod details;
mod export;
mod jobs;
#[cfg(feature = "capture")]
mod native;
mod review;

pub(super) use details::provenance;

use super::{Item, Manager, browser::Browser, next_draft_id};
use crate::{
    debug_info::recovery::{Binding, Source as DebugSource},
    theme,
    type_library::{Header, MAX_HEADER_BYTES, MAX_HEADERS, Standard},
    type_store::{Abi, CategoryId},
};
use eframe::egui::{self, Align, Button, Layout, RichText, TextEdit, Ui, vec2};
use export::ExportForm;
use jobs::Job;
pub(in crate::app) use jobs::TransferReply;
use review::Review;
use std::{sync::Arc, time::Duration};

const MAX_PASTE: usize = 32 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    Headers,
    Library,
    Standard,
    Debug,
}

enum Action {
    Back,
    Cancel,
    Recheck,
    Apply,
}

pub(super) struct Transfer {
    id: u64,
    binding: Option<(u64, u64, u64)>,
    running: Option<u64>,
    waiting: Option<(u64, u64)>,
    debug_binding: Option<(u64, Binding)>,
    request: Option<Job>,
    error: Option<String>,
    destination: CategoryId,
    source: Source,
    headers: Vec<Arc<Header>>,
    paste: String,
    preprocess: bool,
    review: Option<Box<Review>>,
    export: Option<ExportForm>,
    #[cfg(feature = "capture")]
    capture_apply: bool,
}

impl Transfer {
    pub(super) fn new(destination: CategoryId, selected: Item, exporting: bool) -> Self {
        Self {
            id: next_draft_id(),
            binding: None,
            running: None,
            waiting: None,
            debug_binding: None,
            request: None,
            error: None,
            destination,
            source: Source::Headers,
            headers: vec![],
            paste: String::new(),
            preprocess: false,
            review: None,
            export: exporting.then(|| ExportForm::new(selected, destination)),
            #[cfg(feature = "capture")]
            capture_apply: false,
        }
    }

    fn sources(&mut self, ui: &mut Ui, browser: &Browser, abi: Abi) {
        ui.horizontal(|ui| {
            if theme::segmented(
                ui,
                &mut self.source,
                &[
                    (Source::Headers, "C headers"),
                    (Source::Library, "Type library"),
                    (Source::Standard, "Standard types"),
                    (Source::Debug, "Debug info"),
                ],
            ) {
                self.error = None;
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                browser.category_picker(ui, &mut self.destination);
                ui.label("Destination");
            });
        });
        ui.separator();
        match self.source {
            Source::Debug => {
                ui.add_space(12.);
                ui.heading("Recover debug types");
                ui.label("Review structures, classes, unions and enums from the active worker before importing local copies.");
                ui.add_space(8.);
                if ui.button("Review embedded DWARF").clicked() {
                    self.request = Some(Job::Debug(DebugSource::Embedded));
                }
                if ui.button("Review loaded companion").clicked() {
                    self.request = Some(Job::Debug(DebugSource::Companion));
                }
                ui.add_space(8.);
                ui.weak("Use Analysis to enable debug info or load a matching local PDB or dSYM. No files are downloaded.");
                ui.weak("Review inferred alignments and declaration-only entries. Conflicting definitions are renamed by default.");
            }
            Source::Headers => self.headers(ui),
            Source::Library => {
                ui.add_space(12.);
                ui.heading("Import a type library");
                ui.label("Review the library version, categories and dependencies before copying definitions into this project.");
                ui.weak("The target ABI must match exactly. Copies stay editable if you move or delete the library.");
                ui.add_space(12.);
                if ui.button("Open .grtypes…").clicked() {
                    self.request = Some(Job::Library);
                }
            }
            Source::Standard => {
                ui.label("Original layout models · Apache-2.0");
                ui.weak(
                    "Choose a set to review. Other platforms are unavailable for the open binary.",
                );
                ui.add_space(8.);
                for set in Standard::ALL {
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(
                                set.supports(abi),
                                Button::new(set.name()).min_size(vec2(175., 28.)),
                            )
                            .on_hover_text("Preview this collection for the current program")
                            .on_disabled_hover_text(format!(
                                "ABI mismatch. {} does not support {abi:?}.",
                                set.name()
                            ))
                            .clicked()
                        {
                            self.request = Some(Job::Standard(set));
                        }
                        ui.weak(format!("v{}", set.release()));
                        ui.label(set.description());
                    });
                }
            }
        }
    }

    fn headers(&mut self, ui: &mut Ui) {
        let pasted = if self.paste.trim().is_empty() {
            0
        } else {
            self.paste.len()
        };
        let bytes = self
            .headers
            .iter()
            .map(|file| file.text.len())
            .sum::<usize>()
            + pasted;
        let count = self.headers.len() + usize::from(pasted != 0);
        let over = self.paste.len() > MAX_PASTE || bytes > MAX_HEADER_BYTES || count > MAX_HEADERS;
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    count < MAX_HEADERS && bytes < MAX_HEADER_BYTES,
                    Button::new("Add header…"),
                )
                .clicked()
            {
                self.request = Some(Job::Header);
            }
            ui.weak("UTF-8 · up to 32 inputs and 2 MiB total");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .add_enabled(
                        !over && count > 0,
                        Button::new("Parse and preview").fill(theme::NODE_SELECTED),
                    )
                    .clicked()
                {
                    self.request = Some(Job::Parse(
                        self.headers.clone(),
                        self.paste.clone(),
                        self.preprocess,
                    ));
                }
            });
        });
        if ui.checkbox(&mut self.preprocess, "Preprocess selected headers").on_hover_text(
            "Expand bounded macros and conditionals for this program’s ABI. Includes use exact selected basenames only. No compiler or filesystem search."
        ).changed() { self.error = None; }
        ui.label(if self.preprocess {
            "Pasted text is the root if present, otherwise the first file. Include other selected files by basename, for example #include \"types.h\"."
        } else {
            "Parsed in order. Includes are ignored. Supply declarations without macros or conditional branches."
        });
        if !self.headers.is_empty() {
            let mut remove = None;
            let mut up = None;
            egui::ScrollArea::vertical()
                .id_salt("header-list")
                .max_height(110.)
                .show(ui, |ui| {
                    for (i, file) in self.headers.iter().enumerate() {
                        ui.push_id(i, |ui| {
                            ui.horizontal(|ui| {
                                ui.strong(format!("{}", i + 1));
                                if ui.add_enabled(i > 0, Button::new("Up")).clicked() {
                                    up = Some(i);
                                }
                                if ui.small_button("Remove").clicked() {
                                    remove = Some(i);
                                }
                                ui.weak(format!("{} B", file.text.len()));
                                ui.add(egui::Label::new(&file.name).truncate())
                                    .on_hover_text(&file.name);
                            });
                        });
                    }
                });
            if let Some(i) = remove {
                self.headers.remove(i);
                self.error = None;
            } else if let Some(i) = up {
                self.headers.swap(i, i - 1);
                self.error = None;
            }
        }
        ui.separator();
        ui.horizontal(|ui| {
            ui.strong("Paste declarations");
            ui.weak(if self.preprocess {
                "Optional root · 32 KiB"
            } else {
                "Optional · parsed last · 32 KiB"
            });
            if over {
                ui.colored_label(
                    theme::ERROR,
                    "Input too large. Use fewer files or shorten the pasted text.",
                );
            }
        });
        let size = ui.available_size();
        egui::ScrollArea::both().id_salt("pasted-header").max_height((size.y - 8.).max(40.)).show(ui, |ui| {
            if ui.add(TextEdit::multiline(&mut self.paste)
                .code_editor()
                .char_limit(MAX_PASTE + 1)
                .desired_width((size.x - 30.).max(100.))
                .desired_rows(((size.y - 20.) / 18.).clamp(3., 30.) as usize)
                .hint_text("typedef struct Node {\n    uint32_t tag;\n    struct Node *next;\n} Node;")).changed() {
                self.error = None;
            }
        });
    }
}

impl Manager {
    pub(super) fn show_transfer(&mut self, ctx: &egui::Context, can_publish: bool) {
        let state = self.transfer.as_mut().expect("type transfer");
        let mut action = None;
        let id = egui::Id::unique("data-type-manager");
        let area = egui::Modal::default_area(id).order(egui::Order::Middle);
        let response = egui::Modal::new(id).area(area).show(ctx, |ui| {
            let size = (ctx.content_rect().size() - vec2(48., 54.)).min(vec2(1190., 785.));
            ui.set_width(size.x);
            ui.set_height(size.y);
            ui.push_id(state.id, |ui| {
                if state.running.is_some() || state.waiting.is_some() {
                    ui.disable();
                }
                ui.horizontal(|ui| {
                    ui.heading(if state.export.is_some() {
                        "Export type library"
                    } else if state.review.is_some() {
                        "Review import"
                    } else {
                        "Import types"
                    });
                    ui.separator();
                    let org = self.abi.organization();
                    ui.colored_label(theme::DATA_POINTER, format!("{:?}", self.abi));
                    ui.weak(format!(
                        "Pointer {} B   ·   long {} B   ·   wchar_t {} B",
                        org.pointer_size(),
                        org.long_size(),
                        org.wchar_size()
                    ));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("Back to manager").clicked() {
                            action = Some(Action::Cancel);
                        }
                        if state.review.is_some() && ui.button("Change source").clicked() {
                            action = Some(Action::Back);
                        }
                    });
                });
                ui.separator();
                if state.running.is_some() || state.waiting.is_some() {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(if state.waiting.is_some() {
                            "Reading debug types from the analysis worker…"
                        } else {
                            "Waiting for file selection or type processing…"
                        });
                    });
                    return;
                }
                if let Some(error) = &state.error {
                    message(ui, error, theme::ERROR);
                }
                if let Some(review) = &mut state.review {
                    if let Some(choice) = review.show(ui, &self.types, can_publish) {
                        action = Some(choice);
                    }
                } else if let Some(form) = &mut state.export {
                    if let Some(job) = form.show(ui, self.types.store()) {
                        state.request = Some(job);
                    }
                } else {
                    state.sources(ui, &self.browser, self.abi);
                }
            });
        });
        if state.running.is_some() || state.waiting.is_some() {
            ctx.request_repaint_after(Duration::from_millis(100));
            return;
        }
        #[cfg(feature = "capture")]
        if std::mem::take(&mut state.capture_apply) {
            assert!(can_publish && action.is_none());
            action = Some(Action::Apply);
        }
        if response.should_close() || ctx.input(|i| i.viewport().close_requested()) {
            action = Some(Action::Cancel);
        }
        if action.is_some() || state.request.is_some() {
            ctx.request_repaint();
        }
        match action {
            Some(Action::Back) => {
                state.review = None;
                state.debug_binding = None;
                state.error = None;
            }
            Some(Action::Cancel) => self.transfer = None,
            Some(Action::Recheck) => {
                state.request = state.review.take().map(Job::Recheck);
            }
            Some(Action::Apply) if can_publish => {
                if let Some(ready) = state.review.as_mut().and_then(|r| r.take_prepared()) {
                    self.transfer = None;
                    self.finish(ready);
                }
            }
            _ => (),
        }
    }
}

fn message(ui: &mut Ui, text: &str, color: egui::Color32) {
    ui.add(egui::Label::new(RichText::new(text).color(color)).truncate())
        .on_hover_text(text);
}
