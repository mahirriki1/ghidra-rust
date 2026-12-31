//! Keep target values visible. Existing labels and conflicting fields are
//! always opt-in, including in the "Select additions" command.
use super::*;

struct Row {
    proposal: Proposal,
    conflict: bool,
    checked: bool,
    caption: String,
}

impl Proposal {
    fn current(&self, app: &DesktopApp) -> Option<Field> {
        let slot = self.value.slot();
        if let Some(value) = app.note_at(self.address).and_then(|note| slot.read(note)) {
            return Some(value);
        }
        // Inventory names can be meaningful without an annotation record.
        // Treat even an automatic name as a replacement that needs review.
        if slot == Slot::Label {
            function_at(&app.info.as_ref()?.functions, self.address)
                .map(|f| Field::Label(f.name.clone()))
        } else {
            None
        }
    }
}

pub(in crate::app) struct Review {
    pub(super) binding: Binding,
    origin: String,
    rows: Vec<Row>,
    omitted: String,
    focus: usize,
    filter: String,
    visible: Vec<usize>,
}

impl Review {
    pub(super) fn new(app: &DesktopApp, binding: Binding, input: Incoming) -> Result<Self, String> {
        let info = app.info.as_ref().ok_or(STALE)?;
        let ranges = crate::selection::MappedRanges::new(&info.sections)?;
        let mut skipped = input.proposals.skipped;
        let mut same = 0usize;
        let mut rows = Vec::new();
        for proposal in input.proposals.entries.into_values().flatten() {
            let slot = proposal.value.slot();
            let pc = proposal.address;
            if !ranges.contains(pc)
                || (slot.function_only() && function_at(&info.functions, pc).is_none())
            {
                skipped += 1;
                continue;
            }
            let current = proposal.current(app);
            if current.as_ref() == Some(&proposal.value) {
                same += 1;
                continue;
            }
            let location = if let Some(site) = &proposal.source {
                let marker = if site.changed {
                    " · changed bytes"
                } else {
                    ""
                };
                format!("{:#x} → {pc:#x}{marker}", site.pc)
            } else {
                format!("{pc:#x}")
            };
            let preview = crate::annotation_display::preview(&proposal.value.text(), 96);
            let caption = format!("{location}   {}   {preview}", slot.title());
            rows.push(Row {
                proposal,
                conflict: current.is_some(),
                checked: false,
                caption,
            });
        }
        let omitted = format!(
            "{same} unchanged · {skipped} skipped · {} ambiguous fields excluded",
            input.proposals.ambiguous
        );
        if rows.is_empty() {
            return Err(format!("No applicable changes. {omitted}"));
        }
        Ok(Self {
            binding,
            origin: input.origin,
            visible: (0..rows.len()).collect(),
            rows,
            omitted,
            focus: 0,
            filter: String::new(),
        })
    }

    fn filter(&mut self) {
        let query = self.filter.trim().to_lowercase();
        self.visible = self
            .rows
            .iter()
            .enumerate()
            .filter_map(|(index, row)| {
                (query.is_empty() || row.caption.to_lowercase().contains(&query)).then_some(index)
            })
            .collect();
        if !self.visible.contains(&self.focus)
            && let Some(index) = self.visible.first()
        {
            self.focus = *index;
        }
    }

    pub(super) fn select_additions(&mut self) {
        for &index in &self.visible {
            let row = &mut self.rows[index];
            if !row.conflict && !row.proposal.source.as_ref().is_some_and(|s| s.changed) {
                row.checked = true;
            }
        }
    }

    pub(super) fn proposals(self) -> Vec<Proposal> {
        self.rows
            .into_iter()
            .filter(|row| row.checked)
            .map(|row| row.proposal)
            .collect()
    }

    fn show_rows(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            if ui
                .add(
                    TextEdit::singleline(&mut self.filter)
                        .desired_width(235.)
                        .char_limit(100)
                        .hint_text("Filter addresses, kinds or previews"),
                )
                .changed()
            {
                self.filter();
            }
            if ui
                .button("Select additions")
                .on_hover_text("Select visible additions except sites with changed encodings")
                .clicked()
            {
                self.select_additions();
            }
            if ui.button("Clear selection").clicked() {
                for row in &mut self.rows {
                    row.checked = false;
                }
            }
        });
        ScrollArea::vertical()
            .id_salt("proposed-fields")
            .max_height((ui.ctx().content_rect().height() * 0.33).max(65.))
            .show_rows(ui, theme::ROW_HEIGHT, self.visible.len(), |ui, range| {
                for &index in &self.visible[range] {
                    let row = &mut self.rows[index];
                    ui.push_id(index, |ui| {
                        ui.horizontal(|ui| {
                            let action = if row.conflict { "Replace" } else { "Add" };
                            if ui.checkbox(&mut row.checked, action).changed() {
                                self.focus = index;
                            }
                            let label = egui::Button::selectable(
                                self.focus == index,
                                RichText::new(&row.caption).monospace(),
                            )
                            .truncate();
                            if ui
                                .add_sized([ui.available_width(), theme::ROW_HEIGHT], label)
                                .clicked()
                            {
                                self.focus = index;
                            }
                        });
                    });
                }
            });
    }
}

fn detail(ui: &mut egui::Ui, title: &str, value: Option<&Field>) {
    ui.strong(title);
    let Some(value) = value else {
        ui.weak("Empty");
        return;
    };
    let text = value.text();
    let preview = crate::annotation_display::preview(&text, 2048);
    ui.monospace(preview);
    if text.chars().nth(2048).is_some() && ui.small_button("Copy full value").clicked() {
        ui.ctx().copy_text(text);
    }
}

impl Review {
    fn show_detail(&self, ui: &mut egui::Ui, app: &DesktopApp) {
        if self.visible.is_empty() {
            ui.weak("No fields match this filter.");
            return;
        }
        let row = &self.rows[self.focus];
        let before = row.proposal.current(app);
        ui.separator();
        ScrollArea::vertical()
            .id_salt(("transfer-detail", self.focus))
            .max_height((ui.ctx().content_rect().height() * 0.22).max(50.))
            .show(ui, |ui| {
                if let Some(site) = &row.proposal.source {
                    ui.monospace(format!("From  {}", site.original));
                    ui.monospace(format!("To    {}", site.destination));
                    if site.changed {
                        ui.colored_label(
                            theme::WARNING,
                            "Instruction bytes differ. Select this field individually after checking both sites.",
                        );
                    }
                }
                if ui.available_width() < 455. {
                    detail(ui, "Current", before.as_ref());
                    detail(ui, "Proposed", Some(&row.proposal.value));
                } else {
                    ui.columns(2, |columns| {
                        detail(&mut columns[0], "Current", before.as_ref());
                        detail(&mut columns[1], "Proposed", Some(&row.proposal.value));
                    });
                }
            });
    }

    fn show_summary(&self, ui: &mut egui::Ui, app: &DesktopApp) {
        ui.heading("Review annotations");
        ui.label(&self.origin);
        ui.label(format!(
            "Destination · {} · SHA-256 {}",
            app.program_label(),
            crop(&self.binding.target.hash, 16)
        ))
        .on_hover_text(&self.binding.target.hash);
        let warning = if self.binding.source.is_none() {
            "XML does not verify the binary. Check the image and absolute addresses."
        } else {
            "Structural similarity is a candidate match. Verify each instruction before applying."
        };
        ui.colored_label(theme::WARNING, warning);
        ui.weak(&self.omitted);
    }
}

impl DesktopApp {
    pub(in crate::app) fn transfer_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut review) = self.transfer.take() else {
            return;
        };
        if !review.binding.current(self) || self.navigation_commands_blocked() {
            self.status = STALE.into();
            return;
        }
        let mut apply = false;
        let mut cancel = false;
        let modal =
            egui::Modal::new(egui::Id::unique("review-annotation-transfer")).show(ctx, |ui| {
                ui.set_width((ctx.content_rect().width() - 48.).clamp(220., 805.));
                ScrollArea::vertical()
                    .id_salt("transfer-preview")
                    .max_height((ctx.content_rect().height() - 115.).max(85.))
                    .show(ui, |ui| {
                        review.show_summary(ui, self);
                        review.show_rows(ui);
                        review.show_detail(ui, self);
                    });
                let count = review.rows.iter().filter(|r| r.checked).count();
                let replaced = review
                    .rows
                    .iter()
                    .filter(|r| r.checked && r.conflict)
                    .count();
                let hidden = count
                    - review
                        .visible
                        .iter()
                        .filter(|&&i| review.rows[i].checked)
                        .count();
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    apply = ui
                        .add_enabled(
                            count > 0,
                            egui::Button::new(format!("Apply {count} fields")),
                        )
                        .clicked();
                    cancel = ui.button("Cancel").clicked();
                    ui.weak(format!("{replaced} replacements · one undo step"));
                    if hidden > 0 {
                        ui.colored_label(
                            theme::WARNING,
                            format!("{hidden} selected outside the filter"),
                        );
                    }
                });
            });
        if !cancel && !modal.should_close() {
            if apply {
                if let Err(error) =
                    self.apply_transfer(review.binding.clone(), review.proposals(), ctx)
                {
                    self.status = error;
                }
            } else {
                self.transfer = Some(review);
            }
        }
    }
}
