use super::{DesktopApp, Direction, Mode, Progress, Reference, State};
use crate::app::parse_address;
use crate::model::{DataProvenance, MAX_SEARCH_PATTERN_BYTES};
use crate::project::index::Source;
use crate::theme;
use eframe::egui::{self, RichText};

enum Action {
    Index(bool),
    Search,
    References(u64, Option<Reference>),
    Navigate(u64, Option<u64>),
    Cancel,
}

impl DesktopApp {
    pub(in crate::app) fn project_index_window(&mut self, context: &egui::Context) {
        let mut open = self.project_index.open;
        if !open {
            return;
        }
        let mut action = None;
        let enabled = !self.navigation_commands_blocked()
            && self.signature_replay.is_none()
            && !self.updater.installing();
        let saved = self.project_path.is_some() && self.revision == self.saved_revision;
        let task = self.index_tasks.task.as_ref();
        let current = task.filter(|task| task.scope.current(self));
        let progress = current.and_then(|task| task.progress.try_lock().ok().map(|v| *v));
        let busy = task.is_some();
        let state = &mut self.project_index;
        egui::Window::new("Project index")
            .open(&mut open)
            .default_size([680.0, 470.0])
            .min_width(390.0)
            .resizable(true)
            .show(context, |ui| {
                ui.add_enabled_ui(enabled, |ui| {
                    ui.weak("Indexes the functions in the last saved project. Pages are stored beside it in .grindex.");
                    ui.add_enabled_ui(!busy, |ui| state.index_controls(ui, saved, &mut action));
                    if busy && current.is_none() {
                        ui.weak("Waiting for the previous index job to stop…");
                    }
                    if let Some(p) = progress {
                        ui.horizontal(|ui| {
                            if ui.button("Cancel").clicked() {
                                action = Some(Action::Cancel);
                            }
                            ui.add(
                                egui::ProgressBar::new(p.committed as f32 / p.total.max(1) as f32)
                                    .animate(true)
                                    .text(format!("{} / {} functions", p.committed, p.total)),
                            );
                        });
                        if let Some(pc) = p.active {
                            ui.weak(format!("Analyzing {pc:#x} · progress advances when the batch is saved"));
                        }
                    }
                    ui.label(&state.status);
                    if state.attached.is_none() {
                        if !busy && state.progress.committed != 0 {
                            coverage(ui, state.mode, state.progress);
                        }
                        return;
                    }
                    coverage(ui, state.mode, state.progress);
                    ui.colored_label(theme::WARNING, "Saved results are unverified. Refresh a function for live analysis.");
                    ui.separator();
                    ui.add_enabled_ui(!busy, |ui| {
                        ui.horizontal(|ui| {
                            theme::tab(ui, &mut state.show_references, false, "Text search");
                            theme::tab(ui, &mut state.show_references, true, "References");
                        });
                        if state.show_references {
                            state.reference_controls(ui, self.selected, self.result_scope, &mut action);
                        } else {
                            state.search_controls(ui, &mut action);
                        }
                    });
                });
            });
        self.project_index.open = open;
        match action {
            Some(Action::Index(build)) => {
                if let Err(e) = self.start_project_index(build, context) {
                    self.project_index.status = e;
                }
            }
            Some(Action::Search) => self.start_index_search(context),
            Some(Action::References(address, after)) => {
                self.start_index_references(address, after, context)
            }
            Some(Action::Navigate(owner, pc)) => {
                if let Some(pc) = pc {
                    self.navigate_reference(owner, pc, context);
                } else {
                    self.navigate(owner, true, context);
                }
            }
            Some(Action::Cancel) => {
                if let Some(task) = &self.index_tasks.task {
                    task.token.cancel();
                }
            }
            None => {}
        }
    }
}

fn coverage(ui: &mut egui::Ui, mode: Mode, p: Progress) {
    ui.weak(format!(
        "{}/{} functions · {} restored · {} graphs · {} pseudocode · {} references · {:.1} MiB",
        p.committed,
        p.total,
        p.restored,
        p.graphs,
        p.decompiled,
        p.references,
        p.bytes as f64 / 1048576.0
    ));
    if mode == Mode::ListingAndCode && p.decompiled < p.graphs {
        ui.colored_label(
            theme::WARNING,
            format!("Graphs without pseudocode · {}", p.graphs - p.decompiled),
        );
    }
    if p.committed < p.total
        || p.truncated_inventory
        || p.failed > 0
        || p.limited > 0
        || p.partial_references
    {
        ui.colored_label(
            theme::WARNING,
            format!(
                "Partial coverage · {} missing graphs · {} limited walks{}{}",
                p.failed,
                p.limited,
                if p.partial_references {
                    " · incomplete references"
                } else {
                    ""
                },
                if p.truncated_inventory {
                    " · truncated inventory"
                } else {
                    ""
                }
            ),
        );
    }
}

impl State {
    fn index_controls(&mut self, ui: &mut egui::Ui, saved: bool, action: &mut Option<Action>) {
        let mode = self.mode;
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.mode, Mode::Listing, "Disassembly");
            ui.selectable_value(
                &mut self.mode,
                Mode::ListingAndCode,
                "Disassembly and pseudocode",
            );
        });
        if self.mode != mode {
            self.detach();
            self.search.source = match self.mode {
                Mode::Listing => Source::Disassembly,
                Mode::ListingAndCode => Source::Both,
            };
            self.status.clear();
        }
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(saved, egui::Button::new("Build / Resume"))
                .clicked()
            {
                *action = Some(Action::Index(true));
            }
            if ui
                .add_enabled(saved, egui::Button::new("Open saved index"))
                .clicked()
            {
                *action = Some(Action::Index(false));
            }
            if ui
                .add_enabled(self.attached.is_some(), egui::Button::new("Detach"))
                .clicked()
            {
                self.detach();
                self.status.clear();
            }
            if !saved {
                ui.weak("Save the project first.");
            }
        });
    }

    fn search_controls(&mut self, ui: &mut egui::Ui, action: &mut Option<Action>) {
        let options = (self.search.source, self.search.case_sensitive);
        let mut changed = false;
        ui.horizontal_wrapped(|ui| {
            if self.mode == Mode::Listing {
                ui.weak("Disassembly only");
            } else {
                ui.selectable_value(&mut self.search.source, Source::Both, "Both");
                ui.selectable_value(&mut self.search.source, Source::Disassembly, "Disassembly");
                ui.selectable_value(&mut self.search.source, Source::Pseudocode, "Pseudocode");
            }
            ui.checkbox(&mut self.search.case_sensitive, "Match case")
                .on_hover_text("Case folding is ASCII only");
        });
        ui.horizontal_wrapped(|ui| {
            let edit = ui.add(
                egui::TextEdit::singleline(&mut self.search.query)
                    .hint_text("Literal in a line")
                    .char_limit(MAX_SEARCH_PATTERN_BYTES),
            );
            changed = edit.changed() || options != (self.search.source, self.search.case_sensitive);
            let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (ui.button("Search").clicked() || enter) && !self.search.query.is_empty() {
                *action = Some(Action::Search);
            }
        });
        if changed && self.hits.take().is_some() {
            self.status.clear();
        }
        let Some(result) = &self.hits else { return };
        ui.weak("Double-click to open the owning function. An address requires an exact mapping.");
        theme::rows::<()>(
            ui,
            "index-text",
            result.hits.len(),
            theme::ROW_HEIGHT,
            0.0,
            None,
            |ui, row, rect| {
                let hit = &result.hits[row];
                let address = hit.pc.map_or_else(
                    || format!("{:#x} (owner)", hit.owner),
                    |pc| format!("{pc:#x}"),
                );
                let label = format!(
                    "{address}  ·  {:?} {}  ·  {}",
                    hit.source,
                    hit.line,
                    theme::display_label(&hit.snippet)
                );
                if hit_row(ui, rect, row, label) {
                    *action = Some(Action::Navigate(hit.owner, hit.pc));
                }
                None
            },
        );
    }

    fn reference_controls(
        &mut self,
        ui: &mut egui::Ui,
        selected: Option<u64>,
        owner: Option<u64>,
        action: &mut Option<Action>,
    ) {
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.direction, Direction::Incoming, "To address");
            ui.selectable_value(&mut self.direction, Direction::Outgoing, "From function");
            let current = match self.direction {
                Direction::Incoming => selected,
                Direction::Outgoing => owner,
            };
            if ui
                .add_enabled(current.is_some(), egui::Button::new("Use current"))
                .clicked()
                && let Some(pc) = current
            {
                self.address = format!("{pc:x}");
            }
            ui.add(
                egui::TextEdit::singleline(&mut self.address)
                    .desired_width(150.0)
                    .char_limit(18)
                    .hint_text("Hex address"),
            );
            if ui.button("Find").clicked() {
                match parse_address(&self.address) {
                    Ok(address) => *action = Some(Action::References(address, None)),
                    Err(e) => self.status = e,
                }
            }
        });
        let Some((direction, address, page)) = &self.references else {
            return;
        };
        ui.horizontal_wrapped(|ui| {
            ui.weak(format!(
                "{direction:?} {address:#x} · Double-click a source instruction to open it"
            ));
            if page.more && ui.button("Next page").clicked() {
                self.direction = *direction;
                self.address = format!("{address:x}");
                *action = Some(Action::References(*address, page.rows.last().copied()));
            }
        });
        theme::rows::<()>(
            ui,
            "index-refs",
            page.rows.len(),
            theme::ROW_HEIGHT,
            0.0,
            None,
            |ui, row, rect| {
                let r = &page.rows[row];
                let width = if r.width != 0 {
                    format!(" {} B", r.width)
                } else {
                    String::new()
                };
                let origin = if r.provenance == DataProvenance::Propagated {
                    " · propagated"
                } else {
                    ""
                };
                let label = format!(
                    "{:#x}  ·  {:#x} → {:#x}  ·  {:?}{width}{origin}",
                    r.owner, r.site, r.target, r.kind
                );
                if hit_row(ui, rect, row, label) {
                    *action = Some(Action::Navigate(r.owner, Some(r.site)));
                }
                None
            },
        );
    }
}

fn hit_row(ui: &mut egui::Ui, rect: egui::Rect, row: usize, text: String) -> bool {
    let response = theme::row_response(ui, ui.scope_id().with(row), rect, false, false);
    theme::cell_text(ui, rect, RichText::new(&text).monospace(), theme::TEXT);
    response.on_hover_text(text).double_clicked()
}
