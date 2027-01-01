use super::*;
use crate::linkage_ui::Table as Declarations;
use images::NameFilter;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
enum Page {
    #[default]
    Offsets,
    Sections,
    Imports,
    Exports,
    Names,
    Prefixes,
    Structure,
    Instructions,
}

#[derive(Default)]
pub(super) struct Table {
    page: Page,
    prefix: String,
    names: NameFilter,
    moved_only: bool,
    shape_filter: String,
    changed_shapes: bool,
    changed_sections: bool,
    declaration_prefix: String,
    changed_declarations: bool,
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
    fn accepts_keys(ctx: &egui::Context) -> bool {
        !ctx.egui_wants_keyboard_input() && !egui::Popup::is_any_open(ctx)
    }

    fn keyboard(&mut self, ui: &egui::Ui, count: usize, height: f32) -> Option<usize> {
        use egui::Key::{ArrowDown, ArrowUp, End, Enter, Home, PageDown, PageUp};
        let page = (height / theme::ROW_HEIGHT).floor().max(1.) as usize;
        let mut side = None;
        ui.input_mut(|input| {
            input.events.retain(|event| {
                let egui::Event::Key {
                    key,
                    modifiers,
                    pressed: true,
                    repeat,
                    ..
                } = *event
                else {
                    return true;
                };
                if key == Enter
                    && !repeat
                    && (modifiers == egui::Modifiers::NONE || modifiers == egui::Modifiers::SHIFT)
                {
                    side.get_or_insert(usize::from(modifiers.shift));
                    return false;
                }
                // Repetition scrolls within the report. It never follows a link.
                if modifiers != egui::Modifiers::NONE || side.is_some() {
                    return true;
                }
                self.row = match key {
                    ArrowUp => self.row.saturating_sub(1),
                    ArrowDown => (self.row + 1).min(count - 1),
                    PageUp => self.row.saturating_sub(page),
                    PageDown => (self.row + page).min(count - 1),
                    Home => 0,
                    End => count - 1,
                    _ => return true,
                };
                self.reveal = true;
                false
            });
        });
        side
    }

    fn show(
        &mut self,
        ui: &mut egui::Ui,
        report: &Report,
        had_keys: bool,
    ) -> Option<(usize, Destination)> {
        let mut jump = None;
        ui.horizontal_wrapped(|ui| {
            let before = self.page;
            ui.selectable_value(&mut self.page, Page::Offsets, "File offsets");
            ui.selectable_value(&mut self.page, Page::Sections, "Sections");
            ui.selectable_value(&mut self.page, Page::Imports, "Imports");
            ui.selectable_value(&mut self.page, Page::Exports, "Exports");
            ui.selectable_value(&mut self.page, Page::Names, "Function names");
            ui.selectable_value(&mut self.page, Page::Prefixes, "Entry bytes");
            ui.selectable_value(&mut self.page, Page::Instructions, "Open functions");
            ui.selectable_value(&mut self.page, Page::Structure, "Structure");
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
        if matches!(self.page, Page::Names | Page::Prefixes)
            && let Some(reason) = report.omitted
        {
            ui.label(reason);
            return None;
        }
        let observed = &report.observed;
        let prefixes = &report.prefixes;
        let mut name_rows = &[][..];
        let mut shape_rows = Vec::new();
        let sections = &report.sections;
        let declarations = match self.page {
            Page::Imports => Some(Declarations::Imports),
            Page::Exports => Some(Declarations::Exports),
            _ => None,
        };
        let declarations = match declarations
            .map(|kind| report.declarations.view(kind))
            .transpose()
        {
            Ok(view) => view,
            Err(reason) => {
                ui.label(reason);
                return None;
            }
        };
        let count = if let Some(view) = &declarations {
            ui.weak("Exact declared names or ordinals, versions and import owners. Attributes and locations are compared separately.");
            ui.horizontal_wrapped(|ui| {
                let changed = ui
                    .checkbox(&mut self.changed_declarations, "Differences only")
                    .changed();
                let filter = ui.add(
                    TextEdit::singleline(&mut self.declaration_prefix)
                        .char_limit(crate::model::MAX_SYMBOL_RAW_BYTES)
                        .desired_width(210.)
                        .hint_text("Declared name starts with…"),
                );
                if changed || filter.changed() {
                    self.row = 0;
                    self.reveal = true;
                }
                name_rows = view.matching(self.changed_declarations, &self.declaration_prefix);
                ui.weak(format!(
                    "{} matching · {} ambiguous declarations excluded",
                    name_rows.len(),
                    view.ambiguous()
                ));
            });
            name_rows.len()
        } else if self.page == Page::Sections {
            if let Some(reason) = sections.omitted {
                ui.label(reason);
                return None;
            }
            ui.horizontal_wrapped(|ui| {
                if ui
                    .checkbox(&mut self.changed_sections, "Differences only")
                    .changed()
                {
                    self.row = 0;
                    self.reveal = true;
                }
                ui.weak(format!(
                    "{} different · {} names · {} excluded",
                    sections.changed,
                    sections.rows.len(),
                    sections.excluded
                ));
            });
            ui.weak("Unique names with file-backed bytes. Mapping covers address, file offset, virtual size and executable flag.");
            if self.changed_sections {
                sections.changed
            } else {
                sections.rows.len()
            }
        } else if self.page == Page::Structure {
            let shapes = &report.structure;
            if let Some(reason) = shapes.reason {
                ui.label(reason);
                return None;
            }
            ui.horizontal_wrapped(|ui| {
                let filter = ui.add(
                    TextEdit::singleline(&mut self.shape_filter)
                        .char_limit(128)
                        .desired_width(215.)
                        .hint_text("Name or address on either side"),
                );
                let changed = ui.checkbox(&mut self.changed_shapes, "Changed encodings");
                if filter.changed() || changed.changed() {
                    self.row = 0;
                    self.reveal = true;
                }
                let query = self.shape_filter.trim().to_lowercase();
                shape_rows = shapes
                    .pairs
                    .iter()
                    .enumerate()
                    .filter_map(|(index, pair)| {
                        pair.matches(&query, self.changed_shapes).then_some(index)
                    })
                    .collect();
                ui.weak(format!(
                    "{} of {} candidates · {} ambiguous shapes excluded",
                    shape_rows.len(),
                    shapes.pairs.len(),
                    shapes.ambiguous
                ));
            });
            ui.weak(format!(
                "{} / {} computed graphs examined · {} / {} skipped. Equal shapes may differ in behavior.",
                shapes.examined[0], shapes.examined[1], shapes.skipped[0], shapes.skipped[1]
            ));
            shape_rows.len()
        } else if self.page == Page::Instructions {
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
            observed.rows.len()
        } else if self.page == Page::Prefixes {
            if prefixes.different_isa {
                ui.label("Entry byte comparison requires the same architecture.");
                return None;
            }
            let moved = prefixes.pairs.partition_point(images::PrefixPair::moved);
            ui.horizontal_wrapped(|ui| {
                if ui.checkbox(&mut self.moved_only, "Moved only").changed() {
                    self.row = 0;
                    self.reveal = true;
                }
                ui.weak(format!(
                    "{} unique pairs · {moved} moved · {} repeated prefixes excluded",
                    prefixes.pairs.len(),
                    prefixes.repeated
                ));
            });
            ui.weak("Equal 16-byte prefixes at known entries, including unnamed ones. Code beyond the prefix can differ.");
            if self.moved_only {
                moved
            } else {
                prefixes.pairs.len()
            }
        } else if self.page == Page::Names {
            ui.label("Exact inventory names only. Prefixes compare up to 16 entry bytes, never whole functions.");
            ui.horizontal_wrapped(|ui| {
                for (filter, label) in [
                    (NameFilter::All, "All names"),
                    (NameFilter::Changed, "Changed bytes"),
                    (NameFilter::Moved, "Moved"),
                    (NameFilter::LeftOnly, "Left only"),
                    (NameFilter::RightOnly, "Right only"),
                ] {
                    if ui
                        .selectable_value(&mut self.names, filter, label)
                        .changed()
                    {
                        self.row = 0;
                        self.reveal = true;
                    }
                }
            });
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
                name_rows = report.name_rows(self.names, &self.prefix);
                ui.weak(format!(
                    "{} matching · {} duplicate names excluded",
                    name_rows.len(),
                    report.ambiguous
                ));
            });
            name_rows.len()
        } else {
            ui.weak("Compared at equal file offsets. A length change can shift later bytes.");
            report.deltas.len()
        };
        if count == 0 {
            ui.label(match self.page {
                Page::Structure if !report.structure.pairs.is_empty() => "No candidates match the filter.",
                Page::Structure => "No unique structural matches. Open or refresh functions in both programs and compare again.",
                Page::Instructions => {
                    "No differences in the observed instruction bytes or offsets."
                }
                Page::Prefixes if self.moved_only => {
                    "No moved entries with unique matching prefixes"
                }
                Page::Prefixes => "No entries with unique matching prefixes",
                Page::Sections if self.changed_sections => {
                    "No differences among comparable sections."
                }
                Page::Sections => "No uniquely named file-backed sections.",
                Page::Imports | Page::Exports => "No matching declarations",
                Page::Names => "No matching names",
                Page::Offsets => "The binary images are identical.",
            });
            return None;
        }
        self.row = self.row.min(count - 1);
        let height = (ui.ctx().content_rect().height() * 0.32).clamp(80., 420.);
        // A filter or combo may surrender focus on Enter in this frame.
        let follow = if had_keys && Self::accepts_keys(ui.ctx()) {
            self.keyboard(ui, count, height)
        } else {
            None
        };
        let width = ui.available_width();
        let columns = if self.page == Page::Imports {
            [
                ("Declared import", 0.),
                ("Library or scope", width * 0.34),
                ("Version", width * 0.57),
                ("Observation", width * 0.72),
            ]
        } else if self.page == Page::Exports {
            [
                ("Declared export", 0.),
                ("Version", width * 0.34),
                ("Target kind", width * 0.49),
                ("Observation", width * 0.72),
            ]
        } else if self.page == Page::Sections {
            [
                ("Section", 0.),
                ("Left address / bytes", width * 0.23),
                ("Right address / bytes", width * 0.49),
                ("Observation", width * 0.75),
            ]
        } else if self.page == Page::Structure {
            [
                ("Left function", 0.),
                ("Right function", width * 0.24),
                ("Blocks / instructions", width * 0.48),
                ("Equal encodings", width * 0.76),
            ]
        } else if self.page == Page::Instructions {
            [
                ("From entry", 0.),
                ("Left instruction", width * 0.14),
                ("Right instruction", width * 0.48),
                ("Observation", width * 0.82),
            ]
        } else if self.page == Page::Prefixes {
            [
                ("Left entry", 0.),
                ("Right entry", width * 0.18),
                ("Location", width * 0.36),
                ("Shared entry bytes", width * 0.50),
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
        let rows = ui.allocate_ui(egui::vec2(width, height), |ui| {
            theme::rows(
                ui,
                ("comparison-rows", self.page),
                count,
                theme::ROW_HEIGHT,
                0.,
                std::mem::take(&mut self.reveal).then_some(self.row),
                |ui, row, rect| {
                    let cells = if let Some(view) = &declarations {
                        view.cells(name_rows[row])
                    } else if self.page == Page::Sections {
                        let pair = &sections.rows[row];
                        let site = |s: &sections::Site| format!("{:#x} / {}", s.address, s.len);
                        [
                            pair.name.clone(),
                            pair.sides[0].as_ref().map(site).unwrap_or_default(),
                            pair.sides[1].as_ref().map(site).unwrap_or_default(),
                            pair.description().to_owned(),
                        ]
                    } else if self.page == Page::Structure {
                        let pair = &report.structure.pairs[shape_rows[row]];
                        [
                            pair.captions[0].clone(),
                            pair.captions[1].clone(),
                            format!("{} / {}", pair.blocks, pair.sites.len()),
                            format!("{} of {}", pair.identical, pair.sites.len()),
                        ]
                    } else if self.page == Page::Instructions {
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
                    } else if self.page == Page::Prefixes {
                        let pair = &prefixes.pairs[row];
                        [
                            format!("{:x}", pair.addresses[0]),
                            format!("{:x}", pair.addresses[1]),
                            if pair.moved() { "Moved" } else { "Same" }.to_owned(),
                            preview(&pair.bytes),
                        ]
                    } else if self.page == Page::Names {
                        let pair = &report.names[name_rows[row]];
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
                        ui.scope_id()
                            .with((self.page, name_rows.get(row).copied().unwrap_or(row))),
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
            let go = |ui: &mut egui::Ui, enabled: bool| {
                let key = if side == 0 { "Enter" } else { "Shift+Enter" };
                let clicked = ui
                    .add_enabled(enabled, egui::Button::new(label))
                    .on_hover_text(format!("{label} ({key})"))
                    .clicked();
                enabled && (clicked || follow == Some(side))
            };
            if let Some(view) = &declarations {
                let (detail, endpoint) = view.detail(name_rows[self.row], side);
                ui.horizontal(|ui| {
                    if go(ui, endpoint.is_some()) {
                        jump = endpoint.map(|target| (side, target));
                    }
                    ui.add(egui::Label::new(RichText::new(&detail).monospace()).truncate())
                        .on_hover_text(&detail);
                });
                continue;
            }
            if self.page == Page::Sections {
                let site = sections.rows[self.row].sides[side].as_ref();
                ui.horizontal_wrapped(|ui| {
                    let open = go(ui, site.is_some());
                    if let Some(site) = site {
                        if open {
                            jump = Some((side, Destination::Byte(site.offset)));
                        }
                        let kind = if site.executable {
                            "executable"
                        } else {
                            "non-executable"
                        };
                        ui.monospace(format!(
                            "File {:#x} · virtual size {:#x} · {kind} · SHA-256 {}…",
                            site.offset,
                            site.size,
                            &site.digest[..16]
                        ))
                        .on_hover_text(&site.digest);
                    }
                });
                continue;
            }
            if self.page == Page::Structure {
                let index = shape_rows[self.row];
                let pair = &report.structure.pairs[index];
                let entry = pair.entries[side];
                ui.horizontal_wrapped(|ui| {
                    if go(ui, true) {
                        jump = Some((side, Destination::Function(entry)));
                    }
                    ui.monospace(format!("{entry:#x}"))
                        .on_hover_text(&pair.captions[side]);
                    let action = if side == 1 {
                        "Review annotations from left → right"
                    } else {
                        "Review annotations from right → left"
                    };
                    if ui.button(action).clicked() {
                        jump = Some((side, Destination::Transfer(index)));
                    }
                });
                continue;
            }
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
            } else if self.page == Page::Prefixes {
                let pair = &prefixes.pairs[self.row];
                (
                    pair.bytes.as_slice(),
                    Some(Destination::Function(pair.addresses[side])),
                )
            } else if self.page == Page::Names {
                let pair = &report.names[name_rows[self.row]];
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
                if go(ui, destination.is_some()) {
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
        let had_keys = Table::accepts_keys(ctx);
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
                destination = self.table.show(ui, report, had_keys);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::tests::{pointer_events, rendered_text};
    use egui::{Event, Key, Modifiers};

    #[test]
    fn switching_byte_and_name_filters_navigates_only_the_displayed_rows() {
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let mut table = Table::default();
        let mut report = super::super::tests::name_fixture();
        assert!(report.prefixes.pairs.is_empty());
        for addresses in [[0x1000, 0x2010], [0x1010, 0x2100], [0x1100, 0x1100]] {
            let mut bytes = [0x90; 16];
            bytes[0] = 0x55;
            bytes[1] = 0xb8;
            bytes[2] = report.prefixes.pairs.len() as u8;
            bytes[14] = 0x5d;
            bytes[15] = 0xc3;
            report
                .prefixes
                .pairs
                .push(images::PrefixPair { addresses, bytes });
        }
        let frame = |table: &mut Table, events| {
            let mut jump = None;
            let out = crate::app::tests::test_ui(
                &ctx,
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1100., 790.),
                    )),
                    events,
                    ..Default::default()
                },
                |ui| {
                    jump = table.show(ui, &report, Table::accepts_keys(&ctx));
                },
            );
            (out, jump)
        };
        let click = |table: &mut Table, label: &str| {
            let (out, _) = frame(table, vec![]);
            let center = out
                .shapes
                .iter()
                .find_map(|s| match &s.shape {
                    egui::epaint::Shape::Text(t) if t.galley.text() == label => {
                        Some(t.pos + 0.5 * t.galley.size())
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("missing {label}: {:?}", rendered_text(&out)));
            frame(table, pointer_events(center)).1
        };
        assert!(click(&mut table, "Sections").is_none());
        assert!(click(&mut table, "Differences only").is_none());
        assert!(table.changed_sections);
        assert!(matches!(
            click(&mut table, "Go to right"),
            Some((1, Destination::Byte(0)))
        ));
        assert!(click(&mut table, "Entry bytes").is_none());
        assert!(table.page == Page::Prefixes);
        assert!(click(&mut table, "Moved only").is_none());
        assert!(table.moved_only);
        let press = |table: &mut Table, key, modifiers, repeat| {
            let stroke = |pressed, modifiers| Event::Key {
                key,
                physical_key: None,
                pressed,
                repeat: false,
                modifiers,
            };
            if repeat {
                // egui derives repeats from the previous frame's held keys.
                assert!(
                    frame(table, vec![stroke(true, Modifiers::CTRL)])
                        .1
                        .is_none()
                );
            }
            frame(
                table,
                vec![stroke(true, modifiers), stroke(false, modifiers)],
            )
            .1
        };
        press(&mut table, Key::ArrowDown, Modifiers::ALT, false);
        assert_eq!(table.row, 0);
        press(&mut table, Key::PageDown, Modifiers::NONE, false);
        assert_eq!(table.row, 1);
        press(&mut table, Key::PageUp, Modifiers::NONE, false);
        assert_eq!(table.row, 0);
        press(&mut table, Key::End, Modifiers::NONE, false);
        assert!(matches!(
            press(&mut table, Key::Enter, Modifiers::SHIFT, false),
            Some((1, Destination::Function(0x2100)))
        ));
        press(&mut table, Key::Home, Modifiers::NONE, false);
        assert!(matches!(
            press(&mut table, Key::Enter, Modifiers::NONE, false),
            Some((0, Destination::Function(0x1000)))
        ));
        let arrow = |pressed| Event::Key {
            key: Key::ArrowDown,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers: Modifiers::NONE,
        };
        for _ in 0..3 {
            frame(&mut table, vec![arrow(true), arrow(false)]);
        }
        assert!(matches!(
            click(&mut table, "Go to right"),
            Some((1, Destination::Function(0x2100)))
        ));
        assert!(click(&mut table, "Function names").is_none());
        assert!(click(&mut table, "Changed bytes").is_none());
        frame(&mut table, vec![arrow(true), arrow(false)]);
        assert!(matches!(
            click(&mut table, "Go to right"),
            Some((1, Destination::Function(0x1030)))
        ));
        assert!(click(&mut table, "Right only").is_none());
        assert!(click(&mut table, "Go to left").is_none());
        assert!(press(&mut table, Key::Enter, Modifiers::NONE, false).is_none());
        assert!(press(&mut table, Key::Enter, Modifiers::SHIFT, true).is_none());
        assert!(press(&mut table, Key::Enter, Modifiers::CTRL, false).is_none());
        assert!(click(&mut table, "Name starts with…").is_none());
        assert!(ctx.text_edit_focused());
        assert!(press(&mut table, Key::Enter, Modifiers::SHIFT, false).is_none());
        assert!(matches!(
            click(&mut table, "Go to right"),
            Some((1, Destination::Function(0x1020)))
        ));
    }
}
