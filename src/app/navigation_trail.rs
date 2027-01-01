//! Clickable, exact-address navigation. Each dialog indexes the existing
//! bounded history and discards a choice if its names or targets changed.
use super::*;
use crate::linkage_ui::Place;

pub(super) struct Journal {
    key: u64,
    labels: Vec<String>,
    filter: String,
    rows: Vec<usize>,
    cursor: Option<usize>,
    focus: bool,
}

impl Journal {
    fn refilter(&mut self) {
        let filter = self.filter.trim().to_lowercase();
        self.cursor = None;
        self.rows = self
            .labels
            .iter()
            .enumerate()
            .rev()
            .filter_map(|(index, label)| {
                (filter.is_empty() || label.to_lowercase().contains(&filter)).then_some(index)
            })
            .collect();
    }

    /// Consume only plain, first presses while the query has focus. Tab
    /// navigation and text editing in other controls remain with egui.
    fn input(ui: &egui::Ui, id: egui::Id) -> Option<egui::Key> {
        use commands::Chord;
        use egui::Key::{ArrowDown, ArrowUp, Enter};
        if !ui.memory(|m| m.has_focus(id)) {
            return None;
        }
        ui.input_mut(|input| {
            let (index, key) = input.events.iter().enumerate().find_map(|(i, event)| {
                let chord = Chord::pressed(event)?;
                [ArrowDown, ArrowUp, Enter]
                    .into_iter()
                    .find(|&k| chord == Chord::plain(k))
                    .map(|k| (i, k))
            })?;
            input.events.remove(index);
            Some(key)
        })
    }
}

impl DesktopApp {
    pub(super) fn show_history(&mut self) {
        if self.history.is_empty() {
            return;
        }
        // Index mapped instructions once for all 256 possible destinations.
        if !self.semantic.mappings.is_empty() {
            self.update_comment_rows();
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
                format!(
                    "{:#x}  {detail}    {}",
                    place.address(),
                    theme::display_label(&crop(&name, 120))
                )
            })
            .collect();
        self.history_dialog = Some(Journal {
            key: self.history_key(),
            rows: (0..self.history.len()).rev().collect(),
            cursor: None,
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
            let id = egui::Id::unique("navigation-query");
            let key = Journal::input(ui, id);
            let query = ui.add(
                TextEdit::singleline(&mut journal.filter)
                    .id(id)
                    .char_limit(120)
                    .desired_width(f32::INFINITY)
                    .hint_text("Filter by address, symbol, or view"),
            );
            let opening = std::mem::take(&mut journal.focus);
            if opening {
                query.request_focus();
            }
            if query.changed() {
                journal.refilter();
            }
            let rows = &journal.rows;
            let mut reveal = (query.changed() || opening).then_some(0);
            if let Some(last) = rows.len().checked_sub(1) {
                match key {
                    Some(egui::Key::ArrowDown) => {
                        journal.cursor = Some(journal.cursor.map_or(0, |row| (row + 1).min(last)));
                        reveal = journal.cursor;
                    }
                    Some(egui::Key::ArrowUp) => {
                        journal.cursor =
                            Some(journal.cursor.map_or(last, |row| row.saturating_sub(1)));
                        reveal = journal.cursor;
                    }
                    Some(egui::Key::Enter) => {
                        chosen = journal.cursor.or((last == 0).then_some(0)).map(|i| rows[i]);
                    }
                    _ => {}
                }
            }
            ui.weak(format!(
                "{} of {} destinations · newest first",
                rows.len(),
                journal.labels.len()
            ));
            let height = (ctx.content_rect().height() - 178.)
                .max(42.)
                .min(ctx.content_rect().height() * 0.58);
            let mut list = ScrollArea::vertical().max_height(height);
            if let Some(row) = reveal {
                let y = row as f32 * (theme::ROW_HEIGHT + ui.spacing().item_spacing.y);
                list = list.vertical_scroll_offset((y - height * 0.45).max(0.));
            }
            list.show_rows(ui, theme::ROW_HEIGHT, rows.len(), |ui, range| {
                for &index in &rows[range] {
                    let current = index == self.history_index;
                    let label = &journal.labels[index];
                    let direction = match index.cmp(&self.history_index) {
                        std::cmp::Ordering::Less => "Back   ",
                        std::cmp::Ordering::Equal => "Current",
                        std::cmp::Ordering::Greater => "Forward",
                    };
                    let row = egui::Button::selectable(
                        journal.cursor.map_or(current, |at| rows[at] == index),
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
        if self.data_location.is_some() || self.hex_crumb().is_some() {
            return None;
        }
        self.info
            .as_ref()
            .and_then(|info| function_at(&info.functions, address))
            .map(|f| f.address)
            .or_else(|| {
                self.owner_with_mapping(address, || self.indexed_mapping(address).unwrap_or(false))
            })
    }

    pub(super) fn indexed_mapping(&self, address: u64) -> Option<bool> {
        (self.comment_rows_key
            == Some((
                self.generation,
                self.selection_generation,
                self.revision,
                self.symbol_revision,
            )))
        .then(|| self.comment_rows.contains_mapped_pc(address))
    }

    fn hex_crumb(&self) -> Option<Place> {
        if self.tab != Tab::Hex {
            return None;
        }
        let (address, length) = self.hex.location()?;
        Some(Place::Data { address, length })
    }

    fn crumb_section(info: &BinaryInfo, address: u64) -> Option<&SectionInfo> {
        let sections = &info.sections;
        let index = sections
            .partition_point(|s| s.address <= address)
            .checked_sub(1)?;
        let section = &sections[index];
        (section.file_offset_at(address)? < info.file_len).then_some(section)
    }

    pub(super) fn breadcrumbs(&mut self, ui: &mut egui::Ui, width: f32) {
        let Some(address) = self
            .function_step_origin()
            .or_else(|| self.view().map(|v| v.address))
        else {
            return;
        };
        let Some(info) = self.info.as_ref() else {
            return;
        };
        let owner = self.crumb_owner(address);
        let section = Self::crumb_section(info, address);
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
                    let button = egui::Button::new(theme::display_label(&crop(&section.name, 24)))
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
                    let name = self.function_names(entry).map_or_else(
                        || format!("{entry:#x}"),
                        |(label, _)| theme::display_label(&crop(label, 80)),
                    );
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
            self.record_departure(
                self.hex_crumb(),
                Place::Data { address, length: 1 },
                address,
            );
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
        journal.refilter();
        assert_eq!(journal.rows, [1, 0]);
        journal.filter = "hex".into();
        journal.refilter();
        assert_eq!(journal.rows, [1]);
        app.revision += 1;
        app.history_window(&egui::Context::default());
        assert!(app.history_dialog.is_none());
        assert_eq!(app.history_index, 0);
    }

    #[test]
    fn breadcrumbs_follow_the_hex_cursor_beyond_the_first_512_sections() {
        let mut app = keyboard_app();
        let info = app.info.as_mut().unwrap();
        info.sections = (0..640)
            .map(|n| SectionInfo {
                arm_mode: None,
                address: 0x1000 + n * 32,
                size: 32,
                file_offset: n * 32,
                file_size: 16,
                executable: false,
                name: format!("part_{n}"),
            })
            .collect();
        info.file_len = 640 * 32;
        let base = info.sections.last().unwrap().address;
        let address = base + 3;
        let section = DesktopApp::crumb_section(info, address).unwrap();
        assert_eq!(section.name, "part_639");
        assert!(DesktopApp::crumb_section(info, base + 16).is_none());
        app.hex.go_to_span(address, 5, &info.sections);
        assert_eq!(app.selected, Some(0x1000));
        app.tab = Tab::Hex;
        assert_eq!(app.function_step_origin(), Some(address));
        assert_eq!(app.hex_crumb(), Some(Place::Data { address, length: 5 }));
        assert_eq!(app.crumb_owner(0x1000), None);
        app.tab = Tab::Listing;
        assert!(app.hex_crumb().is_none());
        assert_eq!(app.crumb_owner(0x1000), Some(0x1000));
    }

    #[test]
    fn history_keys_require_an_explicit_choice_and_preserve_the_exact_span() {
        use crate::app::tests::{key_event, test_ui};
        use egui::{Event, Key, Modifiers};
        let mut app = keyboard_app();
        app.history = vec![
            Place::Data {
                address: 0x1004,
                length: 5,
            },
            Place::Data {
                address: 0x1040,
                length: 6,
            },
        ];
        let original = app.history.clone();
        let ctx = egui::Context::default();
        theme::install(&ctx);
        app.show_history();
        let frame = |app: &mut DesktopApp, events| {
            test_ui(
                &ctx,
                egui::RawInput {
                    events,
                    ..Default::default()
                },
                |_| app.history_window(&ctx),
            );
        };
        let tap = |key, modifiers| {
            let event = key_event(key, modifiers);
            let mut release = event.clone();
            if let Event::Key { pressed, .. } = &mut release {
                *pressed = false;
            }
            vec![event, release]
        };
        for _ in 0..3 {
            frame(&mut app, Vec::new());
        }
        frame(&mut app, tap(Key::Enter, Modifiers::NONE));
        frame(&mut app, tap(Key::ArrowUp, Modifiers::CTRL));
        assert_eq!(app.history_index, 0);
        assert!(app.history_dialog.as_ref().unwrap().cursor.is_none());
        // egui derives repeat from the set of keys already held. Keep Down
        // pressed across frames and release only after its second press.
        frame(&mut app, vec![key_event(Key::ArrowDown, Modifiers::NONE)]);
        assert_eq!(app.history_dialog.as_ref().unwrap().cursor, Some(0));
        frame(&mut app, tap(Key::ArrowDown, Modifiers::NONE));
        assert_eq!(app.history_dialog.as_ref().unwrap().cursor, Some(0));
        frame(&mut app, tap(Key::Enter, Modifiers::NONE));
        assert!(app.history_dialog.is_none());
        assert_eq!(app.history_index, 1);
        assert_eq!(app.hex.location(), Some((0x1040, 6)));
        assert_eq!(app.history, original);
    }
}
