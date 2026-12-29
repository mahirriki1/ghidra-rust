use super::*;

#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
enum Page {
    #[default]
    Offsets,
    Names,
    Instructions,
}

#[derive(Default)]
pub(super) struct Table {
    page: Page,
    prefix: String,
    row: usize,
    reveal: bool,
}

fn preview(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for byte in bytes {
        let _ = write!(out, "{byte:02X} ");
    }
    out
}

impl Table {
    fn show(&mut self, ui: &mut egui::Ui, report: &Report) -> Option<(usize, Destination)> {
        let mut jump = None;
        ui.horizontal_wrapped(|ui| {
            let before = self.page;
            ui.selectable_value(&mut self.page, Page::Offsets, "File offsets");
            ui.selectable_value(&mut self.page, Page::Names, "Function names");
            ui.selectable_value(&mut self.page, Page::Instructions, "Open functions");
            if before != self.page {
                self.row = 0;
                self.reveal = true;
            }
            ui.weak(format!(
                "{} changed bytes · {} ranges · {} displayed",
                report.changed,
                report.runs,
                report.deltas.len()
            ));
        });
        let observed = &report.observed;
        let (count, base) = if self.page == Page::Instructions {
            if let Some(reason) = observed.reason {
                ui.label(reason);
                return None;
            }
            let [left, right] = observed.entries;
            ui.label(format!(
                "Entries {left:#x} and {right:#x} · {} equal encodings · {} differences",
                observed.unchanged,
                observed.rows.len()
            ));
            ui.weak("Only recovered instruction starts at equal entry-relative offsets are compared. Insertions can shift later rows.");
            (observed.rows.len(), 0)
        } else if self.page == Page::Names {
            if let Some(reason) = report.omitted {
                ui.label(reason);
                return None;
            }
            ui.label("Exact inventory names only. Prefixes compare up to 16 entry bytes, never whole functions.");
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add(
                        TextEdit::singleline(&mut self.prefix)
                            .char_limit(MAX_FUNCTION_NAME_BYTES)
                            .desired_width(210.)
                            .hint_text("Name starts with…"),
                    )
                    .changed()
                {
                    self.row = 0;
                    self.reveal = true;
                }
                ui.weak(format!("{} duplicate names excluded", report.ambiguous));
            });
            let first = report
                .names
                .partition_point(|p| p.name.as_str() < self.prefix.as_str());
            let n = report.names[first..].partition_point(|p| p.name.starts_with(&self.prefix));
            (n, first)
        } else {
            ui.weak("Compared at equal file offsets. A length change can shift later bytes.");
            (report.deltas.len(), 0)
        };
        if count == 0 {
            ui.label(match self.page {
                Page::Instructions => {
                    "No differences in the observed instruction bytes or offsets."
                }
                Page::Names => "No matching names",
                Page::Offsets => "The binary images are identical.",
            });
            return None;
        }
        self.row = self.row.min(count - 1);
        if !ui.ctx().egui_wants_keyboard_input() {
            for (key, down) in [(egui::Key::ArrowUp, false), (egui::Key::ArrowDown, true)] {
                if ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, key)) {
                    self.row = if down {
                        (self.row + 1).min(count - 1)
                    } else {
                        self.row.saturating_sub(1)
                    };
                    self.reveal = true;
                }
            }
        }
        let width = ui.available_width();
        let columns = if self.page == Page::Instructions {
            [
                ("From entry", 0.),
                ("Left instruction", width * 0.14),
                ("Right instruction", width * 0.48),
                ("Observation", width * 0.82),
            ]
        } else if self.page == Page::Names {
            [
                ("Function name", 0.),
                ("Left", width * 0.35),
                ("Right", width * 0.53),
                ("Observation", width * 0.71),
            ]
        } else {
            [
                ("File offset", 0.),
                ("Bytes", width * 0.19),
                ("Left", width * 0.33),
                ("Right", width * 0.67),
            ]
        };
        theme::column_header(ui, &columns, 0.);
        let height = (ui.ctx().content_rect().height() * 0.32).clamp(80., 420.);
        let rows = ui.allocate_ui(egui::vec2(width, height), |ui| {
            theme::rows(
                ui,
                ("comparison-rows", self.page),
                count,
                theme::ROW_HEIGHT,
                0.,
                std::mem::take(&mut self.reveal).then_some(self.row),
                |ui, row, rect| {
                    let cells = if self.page == Page::Instructions {
                        let diff = &observed.rows[row];
                        let [a, b] = &diff.sides;
                        let display =
                            |site: &observed::Site| format!("{:x}  {}", site.address, site.text);
                        let sign = if diff.offset < 0 { '-' } else { '+' };
                        [
                            format!("{sign}{:#x}", diff.offset.unsigned_abs()),
                            a.as_ref().map(display).unwrap_or_default(),
                            b.as_ref().map(display).unwrap_or_default(),
                            match (a, b) {
                                (Some(_), Some(_)) => "Bytes differ",
                                (Some(_), None) => "Left only",
                                (None, Some(_)) => "Right only",
                                (None, None) => unreachable!(),
                            }
                            .to_owned(),
                        ]
                    } else if self.page == Page::Names {
                        let pair = &report.names[base + row];
                        let addr = |site: &images::Site| format!("{:x}", site.address);
                        [
                            pair.name.clone(),
                            pair.left.as_ref().map(addr).unwrap_or_default(),
                            pair.right.as_ref().map(addr).unwrap_or_default(),
                            pair.description().to_owned(),
                        ]
                    } else {
                        let delta = &report.deltas[row];
                        [
                            format!("{:#x}", delta.offset),
                            delta.len.to_string(),
                            preview(&delta.left),
                            preview(&delta.right),
                        ]
                    };
                    let response = theme::row_response(
                        ui,
                        ui.scope_id().with((self.page, base + row)),
                        rect,
                        self.row == row,
                        false,
                    );
                    response.widget_info(|| {
                        egui::WidgetInfo::selected(
                            egui::Role::ListItem,
                            true,
                            self.row == row,
                            cells.join("  "),
                        )
                    });
                    for (i, text) in cells.iter().enumerate() {
                        let left = rect.left() + columns[i].1;
                        let right = columns
                            .get(i + 1)
                            .map_or(rect.right(), |c| rect.left() + c.1);
                        theme::cell_text(
                            ui,
                            egui::Rect::from_x_y_ranges(left..=right, rect.y_range()),
                            text,
                            theme::TEXT,
                        );
                    }
                    response
                        .on_hover_text(cells.join("  "))
                        .clicked()
                        .then_some(row)
                },
            )
            .0
        });
        if let Some(row) = rows.inner {
            self.row = row;
        }
        for (side, label) in ["Go to left", "Go to right"].into_iter().enumerate() {
            let (bytes, destination) = if self.page == Page::Instructions {
                observed.rows[self.row].sides[side]
                    .as_ref()
                    .map_or((&[][..], None), |site| {
                        (
                            site.bytes.as_slice(),
                            Some(Destination::Instruction {
                                function: observed.entries[side],
                                pc: site.address,
                            }),
                        )
                    })
            } else if self.page == Page::Names {
                let pair = &report.names[base + self.row];
                let site = if side == 0 { &pair.left } else { &pair.right };
                site.as_ref().map_or((&[][..], None), |site| {
                    (
                        site.bytes.as_slice(),
                        Some(Destination::Function(site.address)),
                    )
                })
            } else {
                let delta = &report.deltas[self.row];
                let bytes = if side == 0 { &delta.left } else { &delta.right };
                (
                    bytes.as_slice(),
                    (!bytes.is_empty()).then_some(Destination::Byte(delta.offset)),
                )
            };
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(destination.is_some(), egui::Button::new(label))
                    .clicked()
                {
                    jump = destination.map(|target| (side, target));
                }
                ui.monospace(preview(bytes));
            });
        }
        jump
    }
}

impl Comparison {
    pub(super) fn show(&mut self, app: &mut DesktopApp, ctx: &egui::Context) {
        let mut close = false;
        let mut destination = None;
        let modal = egui::Modal::new(egui::Id::unique("compare-programs")).show(ctx, |ui| {
            ui.set_width((ctx.content_rect().width() - 56.).clamp(345., 910.));
            ui.heading("Compare programs");
            let names = app.program_names();
            let before = self.ids;
            ui.add_enabled_ui(!self.busy(), |ui| {
                for (side, label) in ["Left", "Right"].into_iter().enumerate() {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(label);
                        let id = &mut self.ids[side];
                        let selected = names
                            .iter()
                            .find(|x| x.0 == *id)
                            .map_or("Select…", |x| &x.1);
                        egui::ComboBox::from_id_salt(("compare-program", side))
                            .width((ui.available_width() * 0.54).min(410.))
                            .selected_text(selected)
                            .show_ui(ui, |ui| {
                                for (program, label) in &names {
                                    ui.selectable_value(id, *program, label);
                                }
                            });
                        if let Some(info) = app.program_by_id(*id).and_then(|p| p.info.as_ref()) {
                            ui.weak(format!(
                                "{} · {} · {} bytes",
                                info.format, info.architecture, info.file_len
                            ))
                            .on_hover_text(format!("SHA-256 {}", info.sha256));
                        }
                    });
                }
            });
            if self.ids != before {
                self.clear();
            }
            ui.horizontal_wrapped(|ui| {
                if self.busy() {
                    ui.spinner();
                    ui.label(if matches!(self.stage, Stage::Capturing(_)) {
                        "Reading inventories…"
                    } else {
                        "Verifying and comparing images…"
                    });
                    if ui.button("Cancel comparison").clicked() {
                        self.clear();
                    }
                } else if ui
                    .add_enabled(self.ids[0] != self.ids[1], egui::Button::new("Compare"))
                    .clicked()
                {
                    if let Err(e) = self.start(app) {
                        self.message = Some(e);
                    }
                    ctx.request_repaint();
                }
                close = ui.button("Close").clicked();
            });
            if let Some(error) = &self.message {
                ui.colored_label(theme::WARNING, error);
            }
            if let Stage::Ready(report) = &self.stage {
                ui.separator();
                destination = self.table.show(ui, report);
            }
        });
        if close || modal.should_close() {
            if self.busy() {
                self.clear();
            }
            self.open = false;
        } else if let Some((side, to)) = destination {
            match self.follow(app, side, to, ctx) {
                Ok(()) => {
                    self.open = false;
                    self.message = None;
                    ctx.request_repaint();
                }
                Err(error) => self.message = Some(error),
            }
        }
    }
}
