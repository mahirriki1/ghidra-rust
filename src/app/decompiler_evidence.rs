//! Inspect evidence without applying signatures, claiming code ownership,
//! or attaching a type to an unrelated instance.
use super::*;
use crate::class_tables::{ClassReport, TableAbi};
use crate::model::IndirectTarget;

#[cfg(feature = "capture")]
mod capture;
#[cfg(test)]
mod tests;

#[derive(Default)]
pub(super) struct Panel {
    pub(super) open: bool,
    classes: bool,
    report: Option<(u64, ClassReport)>,
    selected: Option<usize>,
    slot: Option<usize>,
    reveal_slot: bool,
}

impl Panel {
    pub(super) fn receive(&mut self, generation: u64, report: ClassReport) {
        self.select(None, None);
        self.report = Some((generation, report));
    }

    fn select(&mut self, table: Option<usize>, slot: Option<usize>) {
        self.selected = table;
        self.slot = slot;
        self.reveal_slot = slot.is_some();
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
    Select(usize, Option<usize>),
    Tables,
    Method(u64),
    Inferred(u64, IndirectTarget),
    Inspect(u64, u64, Option<usize>),
    Site(u64),
    Local(usize),
    Suggest(usize),
    Draft(usize, u64),
}

impl DesktopApp {
    pub(crate) fn can_toggle_decompiler_evidence(&self) -> bool {
        self.info.is_some() && self.opening.is_none() && self.file_job.is_none()
    }

    pub(crate) fn decompiler_evidence_open(&self) -> bool {
        self.decompiler_evidence.open
    }

    pub(crate) fn toggle_decompiler_evidence(&mut self) {
        if self.can_toggle_decompiler_evidence() {
            self.decompiler_evidence.open = !self.decompiler_evidence.open;
        }
    }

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
                action = self.function_evidence(ui, height, view);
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
            Some(Action::Select(index, slot)) => {
                self.decompiler_evidence.classes = true;
                self.decompiler_evidence.select(Some(index), slot);
            }
            Some(Action::Tables) => self.decompiler_evidence.select(None, None),
            Some(Action::Method(target)) if self.function_names(target).is_some() => {
                self.navigate(target, true, &context)
            }
            Some(Action::Inferred(pc, hint)) => self.follow_decompiler_hint(pc, hint, &context),
            Some(Action::Inspect(address, width, slot)) => {
                self.decompiler_evidence.slot = slot;
                self.inspect_table_bytes(address, width, &context);
            }
            Some(Action::Local(local)) => self.select_evidence_local(local),
            Some(Action::Suggest(local)) if !self.saved_analysis => {
                if let Some(name) = self
                    .session
                    .as_ref()
                    .and_then(|s| self.semantics().suggested_name(local, &s.local_renames))
                    && self.begin_local_rename(local)
                    && let Some(dialog) = self.browser_dialog.as_mut()
                {
                    dialog.text = name.to_owned();
                }
            }
            Some(Action::Draft(local, revision)) => self.begin_recovered_structure(local, revision),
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

    /// Keep the exact machine call as the departure even when a printed
    /// expression has several engine addresses or another row had focus.
    pub(super) fn follow_decompiler_hint(
        &mut self,
        pc: u64,
        hint: IndirectTarget,
        context: &egui::Context,
    ) {
        if self.listing().contains(pc)
            && self.view().and_then(|v| v.call_at(pc)).is_some_and(|c| {
                c.inferred == Some(hint) && c.navigation_target() == Some(hint.target)
            })
            && self.function_names(hint.target).is_some()
        {
            self.select_instruction(pc);
            self.navigate(hint.target, true, context);
        }
    }

    fn inspect_table_bytes(&mut self, slot: u64, length: u64, context: &egui::Context) {
        if !self
            .info
            .as_ref()
            .is_some_and(|info| crate::semantic::mapped_data_span(&info.sections, slot, length))
        {
            return;
        }
        // The departure is the current function or listing row. The Hex
        // pane's Show in Listing records a different origin by design.
        self.set_listing_scope(program_listing::ListingScope::Program);
        if !self.land_destination(slot, length, true, context) {
            self.status = format!("No listing row at {slot:#x}");
        }
    }

    fn select_evidence_local(&mut self, local: usize) {
        let Some(byte) = self.visible_local_byte(local) else {
            self.status =
                "No visible, verified token for this variable in the current render".into();
            return;
        };
        self.select_decompiled_byte(byte);
        self.pending_code_scroll =
            Some(code_lines(&self.code).partition_point(|&(_, end)| end <= byte));
    }

    fn function_evidence(
        &self,
        ui: &mut egui::Ui,
        height: f32,
        view: &FunctionView,
    ) -> Option<Action> {
        use crate::semantic::AccessKind::*;
        let semantics = self.semantics();
        let width = crate::architecture::properties(&self.info.as_ref()?.architecture)?.0;
        let indirect: Vec<_> = view.calls.iter().filter(|c| c.target.is_none()).collect();
        let facts = &semantics.recovery;
        let insights = self
            .graph
            .as_ref()?
            .insights(&self.info.as_ref()?.architecture);
        if self.cached_graph || self.saved_analysis {
            ui.weak("Saved analysis · Refresh to recompute");
        }
        if indirect.is_empty() && facts.is_empty() && insights.is_empty() {
            ui.weak("No recovered accesses or indirect calls");
            return None;
        }
        ui.weak("Candidate evidence · select an address or variable")
            .on_hover_text("One engine operation per access kind and offset. Layout candidates do not change types. Table slots do not establish dynamic targets.");
        let mut action = None;
        let row = ui
            .text_style_height(&egui::TextStyle::Body)
            .max(ui.spacing().interact_size.y);
        let count = indirect.len() + facts.len() + insights.len();
        egui::ScrollArea::vertical()
            .id_salt((
                "function-evidence",
                self.generation,
                view.address,
                self.code_text_revision,
            ))
            .max_height(height)
            .show_rows(ui, row, count, |ui, rows| {
                for index in rows {
                    ui.horizontal(|ui| {
                        if index >= indirect.len() + facts.len() {
                            let hint = insights[index - indirect.len() - facts.len()];
                            for pc in [hint.first, hint.last] {
                                if ui
                                    .small_button(format!("{pc:#x}"))
                                    .on_hover_text("Select the exact instruction")
                                    .clicked()
                                {
                                    action = Some(Action::Site(pc));
                                }
                            }
                            ui.label(hint.kind.to_string());
                            return;
                        }
                        let call = indirect.get(index).copied();
                        let pc =
                            call.map_or_else(|| facts[index - indirect.len()].pc, |c| c.address);
                        let available = self.listing().contains(pc);
                        if ui
                            .add_enabled(available, egui::Button::new(format!("{pc:#x}")))
                            .on_hover_text("Select the exact instruction")
                            .on_disabled_hover_text(
                                "This operation is outside the displayed instruction set",
                            )
                            .clicked()
                        {
                            action = Some(Action::Site(pc));
                        }
                        if let Some(call) = call {
                            if let Some(hint) = call.inferred {
                                if let Some(slot) = hint.pointer_slot
                                    && let Some(report) =
                                        self.decompiler_evidence.report(self.generation)
                                    && let Some((table, index)) =
                                        report.table_slot(width, slot, hint.target)
                                    && ui
                                        .small_button(format!("Slot {index}"))
                                        .on_hover_text(format!(
                                            "Inspect {} · candidate table slot at {slot:#x}",
                                            report.tables[table].name
                                        ))
                                        .clicked()
                                {
                                    action = Some(Action::Select(table, Some(index)));
                                }
                                let label = hint.label(self.reference_name(hint.target));
                                if ui
                                    .add(egui::Button::new(label).truncate())
                                    .on_hover_text(hint.description())
                                    .clicked()
                                {
                                    action = Some(Action::Inferred(pc, hint));
                                }
                            } else {
                                ui.add(egui::Label::new("Unresolved indirect call").truncate());
                            }
                            return;
                        }
                        let fact = facts[index - indirect.len()];
                        let Some(local) = semantics.locals.get(fact.local) else {
                            return;
                        };
                        if !self.saved_analysis
                            && (index == indirect.len()
                                || facts[index - indirect.len() - 1].local != fact.local)
                            && let Some(session) = self.session.as_ref()
                            && let Some(name) =
                                semantics.suggested_name(fact.local, &session.local_renames)
                            && ui
                                .small_button(format!("Suggest {name}…"))
                                .on_hover_text("Review a role-based name in the rename dialog")
                                .clicked()
                        {
                            action = Some(Action::Suggest(fact.local));
                        }
                        let storage = local.identity.storage_description(width as u32);
                        if fact.kind.field()
                            && fact.offset == 0
                            && (index == indirect.len() || {
                                let last = facts[index - indirect.len() - 1];
                                last.local != fact.local || !last.kind.field()
                            })
                            && ui
                                .add_enabled(!self.saved_analysis, egui::Button::new("Draft…"))
                                .on_hover_text(
                                    "Review this candidate layout in the Data Type Manager",
                                )
                                .on_disabled_hover_text(
                                    "Refresh saved pseudocode before creating a draft",
                                )
                                .clicked()
                        {
                            action = Some(Action::Draft(fact.local, self.code_text_revision));
                        }
                        let detail = match fact.kind {
                            StackDefinition => format!("{storage} · defined"),
                            StackUse => format!("{storage} · used"),
                            StackAddress => format!("{storage} · address taken"),
                            FieldRead => format!("field +{:#x}? · read", fact.offset),
                            FieldWrite => format!("field +{:#x}? · write", fact.offset),
                            TableCall => format!(
                                "possible table slot {} · dynamic target unknown",
                                fact.offset / fact.bytes
                            ),
                        };
                        let size = match fact.kind {
                            StackAddress => format!("{} B storage", fact.bytes),
                            StackUse | StackDefinition if fact.bytes < local.identity.size => {
                                format!("first {} of {} B", fact.bytes, local.identity.size)
                            }
                            _ => format!("{} B", fact.bytes),
                        };
                        let label = format!(
                            "{} · {detail} · {size}",
                            crate::annotation_display::preview(&local.name, 48),
                        );
                        if ui
                            .add(egui::Button::new(&label).truncate())
                            .on_hover_text(format!(
                                "{label}\nHighlight verified variable occurrences"
                            ))
                            .clicked()
                        {
                            action = Some(Action::Local(fact.local));
                        }
                    });
                }
            });
        action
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

    fn class_browser(&mut self, ui: &mut egui::Ui, height: f32) -> Option<Action> {
        let reveal = std::mem::take(&mut self.decompiler_evidence.reveal_slot);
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
                if let Some(base) = table.base_table
                    && let Some(root) = report.tables.get(base)
                    && ui.link(format!("Base candidate · {}", root.name))
                        .on_hover_text("RTTI connects this class to a separate primary table for one non-virtual base")
                        .clicked()
                {
                    action = Some(Action::Select(base, None));
                }
                if ui
                    .link(format!("RTTI {:#x}", table.rtti))
                    .on_hover_text(abi)
                    .clicked()
                {
                    action = Some(Action::Inspect(table.rtti, report.abi.rtti_bytes(width, table.base_table.is_some()), None));
                }
            });
            ui.weak("Candidate slots · select a slot to inspect its bytes");
            let slots = report.slots(index)?;
            // A following click may come from any slot, including one far
            // outside the first virtualized row range. Reveal it once so
            // that scrolling away remains possible.
            let browse = if reveal && let Some(slot) = panel.slot.filter(|&slot| slot < slots.len())
            {
                let stride = row_height + ui.spacing().item_spacing.y;
                let centered = (slot as f32 + 0.5) * stride - height / 2.0;
                browse.vertical_scroll_offset(
                    centered.clamp(0.0, (slots.len() as f32 * stride - height).max(0.0)),
                )
            } else {
                browse
            };
            browse.show_rows(ui, row_height, slots.len(), |ui, rows| {
                for slot in rows {
                    let target = slots[slot];
                    let address = table.address + slot as u64 * width;
                    ui.horizontal(|ui| {
                        if ui
                            .selectable_label(
                                panel.slot == Some(slot),
                                format!("+{:#x}", slot as u64 * width),
                            )
                            .on_hover_text(format!("Slot {slot} at {address:#x}"))
                            .clicked()
                        {
                            action = Some(Action::Inspect(address, width, Some(slot)));
                        }
                        if let Some((base, address, shared)) = report.base_method(index, slot) {
                            let label = if shared {
                                "Shared target"
                            } else {
                                "Possible override"
                            };
                            if ui
                                .small_button(label)
                                .on_hover_text(format!(
                                    "Compare {} slot {slot} at {address:#x}",
                                    report.tables[base].name
                                ))
                                .clicked()
                            {
                                action = Some(Action::Select(base, Some(slot)));
                            }
                        }
                        if let Some(name) = self.reference_name(target) {
                            if ui
                                .add(
                                    egui::Button::new(format!(
                                        "{target:#x}  {}",
                                        crate::annotation_display::preview(name, 96)
                                    ))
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
                        action = Some(Action::Select(index, None));
                    }
                }
            });
        }
        action
    }
}
