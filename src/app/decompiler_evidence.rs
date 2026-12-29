//! Inspect evidence without applying signatures, claiming code ownership,
//! or attaching a type to an unrelated instance.
use super::*;
use crate::class_tables::{ClassReport, TableAbi};

#[derive(Default)]
pub(super) struct Panel {
    pub(super) open: bool,
    classes: bool,
    report: Option<(u64, ClassReport)>,
    selected: Option<usize>,
}

impl Panel {
    pub(super) fn receive(&mut self, generation: u64, report: ClassReport) {
        self.selected = None;
        self.report = Some((generation, report));
    }

    fn report(&self, generation: u64) -> Option<&ClassReport> {
        self.report
            .as_ref()
            .filter(|(g, _)| *g == generation)
            .map(|(_, report)| report)
    }
}

#[derive(Clone, Copy)]
enum Action {
    Scan,
    Select(usize),
    Tables,
    Method(u64),
    Slot(u64, u64),
    Site(u64),
}

impl DesktopApp {
    pub(super) fn show_decompiler_evidence(&mut self, ui: &mut egui::Ui) {
        if !self.decompiler_evidence.open {
            return;
        }
        let enabled = self.info.is_some()
            && self.file_job.is_none()
            && self.opening.is_none()
            && self.signature_change.is_none()
            && self.signature_replay.is_none();
        let mut action = None;
        ui.add_enabled_ui(enabled, |ui| {
            ui.horizontal_wrapped(|ui| {
                let classes = &mut self.decompiler_evidence.classes;
                ui.selectable_value(classes, false, "Function");
                ui.selectable_value(classes, true, "C++ tables");
                if ui.small_button("Close").clicked() {
                    self.decompiler_evidence.open = false;
                }
            });
            let height = (ui.available_height() * 0.4).clamp(50.0, 280.0);
            if self.decompiler_evidence.classes {
                action = self.class_browser(ui, height);
            } else if let Some(view) = self.view() {
                egui::ScrollArea::vertical()
                    .id_salt(("function-evidence", view.address))
                    .max_height(height)
                    .show(ui, |ui| {
                        if self.cached_graph || self.saved_analysis {
                            ui.weak("Saved analysis · Refresh to recompute");
                        }
                        let mut indirect =
                            view.calls.iter().filter(|c| c.target.is_none()).peekable();
                        if indirect.peek().is_none() {
                            ui.weak("No indirect calls in this graph");
                        }
                        for call in indirect.take(64) {
                            ui.horizontal_wrapped(|ui| {
                                if ui
                                    .link(format!("{:#x}", call.address))
                                    .on_hover_text("Select the exact call instruction")
                                    .clicked()
                                {
                                    action = Some(Action::Site(call.address));
                                }
                                if let Some(hint) = call.inferred {
                                    let label = hint.label(self.reference_name(hint.target));
                                    if ui.link(label).on_hover_text(hint.description()).clicked() {
                                        action = Some(Action::Method(hint.target));
                                    }
                                } else {
                                    ui.weak("Unresolved indirect call");
                                }
                            });
                        }
                    });
            } else {
                ui.weak("Select a function to inspect its evidence");
            }
            ui.separator();
        });
        if !enabled {
            return;
        }
        let context = ui.ctx().clone();
        match action {
            Some(Action::Scan) if self.can_request_tables() => {
                self.request(Request::ClassTables, &context)
            }
            Some(Action::Select(index)) => self.decompiler_evidence.selected = Some(index),
            Some(Action::Tables) => self.decompiler_evidence.selected = None,
            Some(Action::Method(target)) if self.function_names(target).is_some() => {
                self.navigate(target, true, &context)
            }
            Some(Action::Slot(slot, width)) => self.show_in_listing(slot, width, &context),
            Some(Action::Site(pc)) if self.listing().contains(pc) => {
                self.select_instruction(pc);
                self.pending_listing_scroll = self.listing().position(pc);
                self.program.reveal = Some(program_listing::Reveal::Address(pc));
                if let Some(canvas) = &mut self.canvas {
                    canvas.reveal_instruction(pc);
                }
            }
            _ => (),
        }
    }

    fn can_request_tables(&self) -> bool {
        self.info.is_some()
            && self.pending.is_none()
            && self.opening.is_none()
            && self.file_job.is_none()
            && self.discovery_job.is_none()
            && self.signature_change.is_none()
            && self.signature_replay.is_none()
            && self.queue.is_empty()
            && !self.results.preparing()
    }

    fn class_browser(&self, ui: &mut egui::Ui, height: f32) -> Option<Action> {
        let panel = &self.decompiler_evidence;
        let Some(report) = panel.report(self.generation) else {
            let scanning = self
                .pending
                .as_ref()
                .is_some_and(|p| matches!(p.request, Request::ClassTables));
            let label = if scanning {
                "Checking C++ tables…"
            } else {
                "Find C++ tables"
            };
            return ui
                .add_enabled(self.can_request_tables(), egui::Button::new(label))
                .on_disabled_hover_text("Available when the current analysis finishes")
                .clicked()
                .then_some(Action::Scan);
        };
        let abi = match report.abi {
            TableAbi::Msvc => "MSVC RTTI",
            TableAbi::Itanium => "Itanium ABI · named primary tables",
            TableAbi::Packed => {
                ui.weak("Class recovery is disabled on packed images");
                return None;
            }
            TableAbi::Unsupported => {
                ui.weak("No supported class-table reader for this image");
                return None;
            }
        };
        let mut action = None;
        let width = crate::architecture::properties(&self.info.as_ref()?.architecture)?.0;
        let row_height = ui
            .text_style_height(&egui::TextStyle::Body)
            .max(ui.spacing().interact_size.y);
        let browse = egui::ScrollArea::vertical().max_height(height).id_salt((
            "class-report",
            self.generation,
            panel.selected,
        ));
        if let Some(index) = panel.selected
            && let Some(table) = report.tables.get(index)
        {
            ui.horizontal_wrapped(|ui| {
                if ui.small_button("‹ Tables").clicked() {
                    action = Some(Action::Tables);
                }
                ui.strong(&table.name);
                if ui
                    .link(format!("RTTI {:#x}", table.rtti))
                    .on_hover_text(abi)
                    .clicked()
                {
                    action = Some(Action::Slot(table.rtti, 4));
                }
            });
            ui.weak("Candidate slots · select a slot to inspect its bytes");
            let slots = report.slots(index)?;
            browse.show_rows(ui, row_height, slots.len(), |ui, rows| {
                for slot in rows {
                    let target = slots[slot];
                    let address = table.address + slot as u64 * width;
                    ui.horizontal(|ui| {
                        if ui
                            .link(format!("+{:#x}", slot as u64 * width))
                            .on_hover_text(format!("Slot {slot} at {address:#x}"))
                            .clicked()
                        {
                            action = Some(Action::Slot(address, width));
                        }
                        if let Some(name) = self.reference_name(target) {
                            if ui
                                .add(
                                    egui::Button::new(format!("{target:#x}  {}", crop(name, 96)))
                                        .truncate(),
                                )
                                .on_hover_text(crop(name, MAX_HOVER_NAME))
                                .clicked()
                            {
                                action = Some(Action::Method(target));
                            }
                        } else {
                            ui.add(
                                egui::Label::new(format!("{target:#x} · unconfirmed entry"))
                                    .truncate(),
                            );
                        }
                    });
                }
            });
        } else {
            ui.weak(format!(
                "{} candidates · {abi}{}",
                report.tables.len(),
                if report.truncated {
                    " · scan limited"
                } else {
                    ""
                }
            ));
            browse.show_rows(ui, row_height, report.tables.len(), |ui, rows| {
                for index in rows {
                    let table = &report.tables[index];
                    let label = format!("{}  ·  {:#x}", table.name, table.address);
                    let slots = report.slots(index).map_or(0, <[_]>::len);
                    if ui
                        .add(egui::Button::new(label).truncate())
                        .on_hover_text(format!(
                            "{slots} candidate slots · subobject offset {:#x}",
                            table.subobject_offset
                        ))
                        .clicked()
                    {
                        action = Some(Action::Select(index));
                    }
                }
            });
        }
        action
    }
}
