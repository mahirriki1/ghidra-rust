//! Clickable, exact-address navigation. Each dialog indexes the existing
//! bounded history and discards a choice if its names or targets changed.
use super::*;
use crate::linkage_ui::Place;

pub(super) struct Journal {
    key: u64,
    labels: Vec<String>,
    filter: String,
    focus: bool,
}

impl Journal {
    fn matching(&self) -> Vec<usize> {
        let filter = self.filter.trim().to_lowercase();
        self.labels
            .iter()
            .enumerate()
            .rev()
            .filter_map(|(index, label)| {
                (filter.is_empty() || label.to_lowercase().contains(&filter)).then_some(index)
            })
            .collect()
    }
}

impl DesktopApp {
    pub(super) fn show_history(&mut self) {
        if self.history.is_empty() {
            return;
        }
        let labels = self
            .history
            .iter()
            .map(|&place| {
                let detail = match place {
                    Place::Data { length, .. } => format!("Hex · {length} B"),
                    Place::Listing { rank, .. } => format!("Listing · {rank:?}"),
                    Place::Code(_) => "Code".to_owned(),
                };
                let name = self.history_name(place).unwrap_or_default();
                format!("{:#x}  {detail}    {}", place.address(), crop(&name, 120))
            })
            .collect();
        self.history_dialog = Some(Journal {
            key: self.history_key(),
            labels,
            filter: String::new(),
            focus: true,
        });
    }

    pub(super) fn history_window(&mut self, ctx: &egui::Context) {
        let Some(mut journal) = self.history_dialog.take() else {
            return;
        };
        if self.history_key() != journal.key || self.navigation_commands_blocked() {
            self.status =
                "Navigation changed. Reopen history to review the new destinations.".into();
            return;
        }
        let mut chosen = None;
        let mut close = false;
        let modal = egui::Modal::new(egui::Id::unique("navigation-history")).show(ctx, |ui| {
            ui.set_width((ctx.content_rect().width() - 46.).clamp(230., 660.));
            ui.heading("Navigation history");
            let query = ui.add(
                TextEdit::singleline(&mut journal.filter)
                    .char_limit(120)
                    .desired_width(f32::INFINITY)
                    .hint_text("Filter by address, symbol, or view"),
            );
            if std::mem::take(&mut journal.focus) {
                query.request_focus();
            }
            let rows = journal.matching();
            if query.lost_focus()
                && ui.input(|i| i.key_pressed(egui::Key::Enter))
                && rows.len() == 1
            {
                chosen = rows.first().copied();
            }
            ui.weak(format!(
                "{} of {} destinations · newest first",
                rows.len(),
                journal.labels.len()
            ));
            ScrollArea::vertical()
                .max_height(
                    (ctx.content_rect().height() - 178.)
                        .max(42.)
                        .min(ctx.content_rect().height() * 0.58),
                )
                .show_rows(ui, theme::ROW_HEIGHT, rows.len(), |ui, range| {
                    for &index in &rows[range] {
                        let current = index == self.history_index;
                        let label = &journal.labels[index];
                        let direction = match index.cmp(&self.history_index) {
                            std::cmp::Ordering::Less => "Back   ",
                            std::cmp::Ordering::Equal => "Current",
                            std::cmp::Ordering::Greater => "Forward",
                        };
                        let row = egui::Button::selectable(
                            current,
                            RichText::new(format!("{direction}   {label}")).monospace(),
                        )
                        .truncate();
                        if ui
                            .add_sized([ui.available_width(), theme::ROW_HEIGHT], row)
                            .on_hover_text(label)
                            .clicked()
                        {
                            chosen = Some(index);
                        }
                    }
                });
            ui.separator();
            close = ui.button("Close").clicked();
        });
        if !close && !modal.should_close() {
            if let Some(index) = chosen {
                self.history_jump(index, ctx);
            } else {
                self.history_dialog = Some(journal);
            }
        }
    }

    /// Never turn a data selection or an arbitrary byte near a function into
    /// a code destination. Prefer evidence from the exact visible view.
    fn crumb_owner(&self, address: u64) -> Option<u64> {
        if self.data_location.is_some() {
            return None;
        }
        self.info
            .as_ref()
            .and_then(|info| function_at(&info.functions, address))
            .map(|f| f.address)
            .or_else(|| {
                self.owner_with_mapping(address, || {
                    self.comment_rows_key
                        == Some((
                            self.generation,
                            self.selection_generation,
                            self.revision,
                            self.symbol_revision,
                        ))
                        && self.comment_rows.contains_mapped_pc(address)
                })
            })
    }

    pub(super) fn breadcrumbs(&mut self, ui: &mut egui::Ui, width: f32) {
        let Some(address) = self.selected.or_else(|| self.view().map(|v| v.address)) else {
            return;
        };
        let Some(info) = self.info.as_ref() else {
            return;
        };
        let owner = self.crumb_owner(address);
        let section = info.sections.iter().take(512).find(|s| s.backs(address, 1));
        let mut section_click = None;
        let mut entry_click = None;
        let mut history = false;
        let blocked = self.navigation_commands_blocked();
        ui.allocate_ui_with_layout(
            egui::vec2(width, 22.),
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.set_clip_rect(ui.clip_rect().intersect(ui.max_rect()));
                if blocked {
                    ui.disable();
                }
                if width > 285.
                    && let Some(section) = section
                {
                    let button = egui::Button::new(crop(&section.name, 24))
                        .frame(false)
                        .truncate();
                    if ui
                        .add_sized([88., 22.], button)
                        .on_hover_text(format!(
                            "Open section start in Hex · {:#x}",
                            section.address
                        ))
                        .clicked()
                    {
                        section_click = Some(section.address);
                    }
                    ui.weak("›");
                }
                let address_width = if address > u64::from(u32::MAX) {
                    160.
                } else {
                    100.
                };
                if ui.available_width() > address_width + 68.
                    && let Some(entry) = owner
                {
                    let name = self
                        .function_names(entry)
                        .map_or_else(|| format!("{entry:#x}"), |(label, _)| crop(label, 80));
                    let button = egui::Button::new(&name).frame(false).truncate();
                    if ui
                        .add_sized(
                            [(ui.available_width() - address_width - 20.).min(240.), 22.],
                            button,
                        )
                        .on_hover_text(format!("Open {name} · {entry:#x}"))
                        .clicked()
                    {
                        entry_click = Some(entry);
                    }
                    ui.weak("›");
                }
                let button = egui::Button::new(RichText::new(format!("{address:#x}")).monospace())
                    .frame(false)
                    .truncate();
                history = ui
                    .add_enabled(!self.history.is_empty(), button)
                    .on_hover_text("Navigation history")
                    .clicked();
            },
        );
        if let Some(address) = section_click {
            self.record_destination(Place::Data { address, length: 1 }, address);
            self.open_data(address, 1, ui.ctx());
        } else if let Some(entry) = entry_click {
            self.navigate(entry, true, ui.ctx());
        } else if history {
            self.run_action(Command::History, ui.ctx());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::tests::keyboard_app;

    #[test]
    fn trail_never_invents_ownership_and_history_does_not_conflate_equal_addresses() {
        let mut app = keyboard_app();
        assert_eq!(app.crumb_owner(0x1040), Some(0x1040));
        assert_eq!(app.crumb_owner(0x1041), None);
        app.data_location = Some((0x1040, 12));
        assert_eq!(app.crumb_owner(0x1040), None);
        app.history = vec![
            Place::Code(0x1040),
            Place::Data {
                address: 0x1040,
                length: 12,
            },
        ];
        app.show_history();
        assert!(app.navigation_commands_blocked());
        let journal = app.history_dialog.as_mut().unwrap();
        journal.filter = "0X1040".into();
        assert_eq!(journal.matching(), [1, 0]);
        journal.filter = "hex".into();
        assert_eq!(journal.matching(), [1]);
        app.revision += 1;
        app.history_window(&egui::Context::default());
        assert!(app.history_dialog.is_none());
        assert_eq!(app.history_index, 0);
    }
}
