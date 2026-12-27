//! The layout view has one row per declaration and one per whole-byte gap.
//! No part of it expands a record into its individual bytes.
use super::picker;
use crate::theme::{self, ROW_HEIGHT};
use crate::type_store::{
    Composite, Field, Layout, Packing, Placement, RecordLayout, Ty, TypeId, TypeStore,
};
use eframe::egui::{self, Rect, Sense, Ui, vec2};
use std::ops::Range;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Row {
    Field(usize, Option<Placement>),
    Padding(u32, u32),
}

impl Row {
    // Positions in the strip are in bits. Layouts are bounded by MAX_TYPE_SIZE.
    fn span(self, c: &Composite) -> Option<Range<u32>> {
        match self {
            Self::Padding(offset, len) => Some(offset * 8..(offset + len) * 8),
            Self::Field(i, Some(p)) => {
                let start = p.offset * 8 + u32::from(p.first_bit);
                let bits = c.fields[i]
                    .bits
                    .map_or(p.length * 8, |b| u32::from(b.width));
                Some(start..start + bits)
            }
            Self::Field(_, None) => None,
        }
    }
}

pub(super) struct Map {
    layout: Layout,
    union: bool,
    padding: u32,
    rows: Vec<Row>,
    field_rows: Vec<usize>,
}

impl Map {
    pub(super) fn new(layout: &RecordLayout, is_union: bool) -> Self {
        let mut map = Self {
            layout: layout.layout,
            union: is_union,
            padding: 0,
            rows: Vec::with_capacity(layout.members.len()),
            field_rows: Vec::with_capacity(layout.members.len()),
        };
        // Struct members are ordered, union members all start at zero.
        // Bitfields can share a storage byte even in structs.
        let mut end = 0;
        for (i, &slot) in layout.members.iter().enumerate() {
            if let Some(p) = slot {
                map.gap(end, p.offset);
                end = end.max(p.offset + p.length);
            }
            map.field_rows.push(map.rows.len());
            map.rows.push(Row::Field(i, slot));
        }
        map.gap(end, layout.layout.size);
        map
    }

    fn gap(&mut self, start: u32, end: u32) {
        if start < end {
            self.padding += end - start;
            self.rows.push(Row::Padding(start, end - start));
        }
    }

    // Repeated clicks on shared storage cycle through the alternatives at that bit.
    fn hit(&self, c: &Composite, bit: u32, selected: Option<usize>) -> Option<Row> {
        let from = selected
            .and_then(|i| self.field_rows.get(i))
            .map_or(0, |r| r + 1);
        self.rows[from..]
            .iter()
            .chain(&self.rows[..from])
            .copied()
            .find(|row| row.span(c).is_some_and(|span| span.contains(&bit)))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn show(
        &self,
        ui: &mut Ui,
        c: &Composite,
        store: &TypeStore,
        current: (TypeId, &str),
        selected: &mut Option<usize>,
        reveal: bool,
        height: f32,
    ) {
        let map = (self.field_rows.len() == c.fields.len()).then_some(self);
        View {
            map,
            c,
            store,
            current,
        }
        .show(ui, selected, reveal, height);
    }
}

pub(super) fn unplaced(
    ui: &mut Ui,
    c: &Composite,
    store: &TypeStore,
    current: (TypeId, &str),
    selected: &mut Option<usize>,
    reveal: bool,
    height: f32,
) {
    View {
        map: None,
        c,
        store,
        current,
    }
    .show(ui, selected, reveal, height);
}

struct View<'a> {
    map: Option<&'a Map>,
    c: &'a Composite,
    store: &'a TypeStore,
    current: (TypeId, &'a str),
}

fn label(field: &Field) -> &str {
    if !field.name.is_empty() {
        &field.name
    } else if field.bits.is_some() {
        "(unnamed)"
    } else {
        "(anonymous)"
    }
}

fn dimensions(field: &Field, slot: Option<Placement>, manual: bool) -> (String, String) {
    let origin = slot
        .map(|p| (p.offset, p.first_bit))
        .or_else(|| manual.then(|| (field.offset, field.bits.map_or(0, |b| b.first))));
    let offset = match origin {
        Some((byte, bit)) if field.bits.is_some() => format!("0x{byte:02X}.{bit}"),
        Some((byte, _)) => format!("0x{byte:02X}"),
        None => "—".into(),
    };
    let size = match field.bits {
        Some(b) => format!("{} bit{}", b.width, if b.width == 1 { "" } else { "s" }),
        None if matches!(field.ty, Ty::Array { count: 0, .. }) => "flex".into(),
        None => slot.map_or_else(|| "—".into(), |p| format!("{} B", p.length)),
    };
    (offset, size)
}

impl View<'_> {
    fn show(&self, ui: &mut Ui, selected: &mut Option<usize>, reveal: bool, height: f32) {
        ui.allocate_ui_with_layout(
            vec2(ui.available_width(), height),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                ui.spacing_mut().item_spacing.y = 2.;
                let jump = self.header(ui, selected, height < 136.);
                self.table(ui, selected, reveal || jump);
            },
        );
    }

    fn header(&self, ui: &mut Ui, selected: &mut Option<usize>, compact: bool) -> bool {
        let width = ui.available_width();
        let summary = match self.map {
            Some(m) => format!(
                "Size {} B   Align {} B   Padding {} B",
                m.layout.size, m.layout.align, m.padding
            ),
            None if self.c.packing == Packing::Disabled => "Manual offsets".into(),
            None => "Layout pending".into(),
        };
        let height = if compact {
            ROW_HEIGHT
        } else {
            ROW_HEIGHT * 2. + 6.
        };
        let (mut rect, _) = ui.allocate_exact_size(vec2(width, height), Sense::hover());
        let mut caption = rect;
        if compact {
            caption.set_width((width * 0.68).min(390.));
            rect.min.x = caption.right();
        } else {
            caption.set_height(ROW_HEIGHT);
            let hint = if self.map.is_some_and(|m| m.union) {
                "Click to cycle union fields"
            } else {
                "Hex offsets · bits from LSB"
            };
            ui.painter().text(
                caption.right_center(),
                egui::Align2::RIGHT_CENTER,
                hint,
                egui::FontId::proportional(12.),
                theme::MUTED,
            );
            caption.max.x -= 165.;
            rect.min.y = caption.bottom();
        }
        theme::cell_text(ui, caption, summary, theme::TEXT);
        ui.painter().rect_filled(rect, 0, theme::CHROME);
        let Some(map) = self.map.filter(|m| m.layout.size > 0 && rect.width() >= 2.) else {
            let message = if self.c.fields.is_empty() {
                "Add a field to begin"
            } else {
                "Waiting for a valid layout"
            };
            theme::cell_text(ui, rect, message, theme::MUTED);
            return false;
        };
        let response = ui.interact(rect, ui.scope_id().with("memory-strip"), Sense::click());
        let mut jump = false;
        if let Some(pos) = response.hover_pos() {
            let bits = map.layout.size * 8;
            let bit = (((pos.x - rect.left()) / rect.width() * bits as f32) as u32).min(bits - 1);
            if let Some(row) = map.hit(self.c, bit, *selected) {
                if let Row::Field(i, _) = row {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                    if response.clicked() {
                        *selected = Some(i);
                        jump = true;
                    }
                }
                response.on_hover_ui(|ui| self.tooltip(ui, row));
            }
        }
        self.strip(ui, rect, map, *selected);
        jump
    }

    fn table(&self, ui: &mut Ui, selected: &mut Option<usize>, reveal: bool) {
        let width = ui.available_width();
        let rest = width - 180.;
        let columns = [
            ("Offset", 0.),
            ("Size", 98.),
            ("Field", 180.),
            ("Type", 180. + rest * 0.30),
            ("Comment", 180. + rest * 0.68),
        ];
        theme::column_header(ui, &columns, 0.);
        let count = self.map.map_or(self.c.fields.len(), |m| m.rows.len());
        // Padding rows disappear while a draft is invalid. Follow a moving
        // selection without pulling a manually scrolled table back every frame.
        let target = selected.map(|i| {
            self.map
                .and_then(|m| m.field_rows.get(i))
                .copied()
                .unwrap_or(i)
        });
        let id = ui.scope_id().with("selected-layout-row");
        let previous =
            ui.data_mut(|data| std::mem::replace(data.get_temp_mut_or_default(id), target));
        let (clicked, _) = theme::rows(
            ui,
            "layout-fields",
            count,
            ROW_HEIGHT,
            0.,
            target.filter(|_| reveal || previous != target),
            |ui, index, rect| {
                let row = self.map.map_or(Row::Field(index, None), |m| m.rows[index]);
                let cell = |n: usize| {
                    Rect::from_x_y_ranges(
                        rect.left() + columns[n].1
                            ..=columns
                                .get(n + 1)
                                .map_or(rect.right(), |(_, x)| rect.left() + x),
                        rect.y_range(),
                    )
                };
                match row {
                    Row::Padding(offset, len) => {
                        let response = ui.interact(
                            rect,
                            ui.scope_id().with(("padding", index)),
                            Sense::hover(),
                        );
                        theme::cell_text(ui, cell(0), format!("0x{offset:02X}"), theme::MUTED);
                        theme::cell_text(ui, cell(1), format!("{len} B"), theme::MUTED);
                        theme::cell_text(
                            ui,
                            cell(2),
                            if index + 1 == count {
                                "Tail padding"
                            } else {
                                "Padding"
                            },
                            theme::MUTED,
                        );
                        response.on_hover_ui(|ui| self.tooltip(ui, row));
                        None
                    }
                    Row::Field(i, slot) => {
                        let field = &self.c.fields[i];
                        let response = theme::row_response(
                            ui,
                            ui.scope_id().with(("member", i)),
                            rect,
                            *selected == Some(i),
                            false,
                        );
                        let (offset, size) =
                            dimensions(field, slot, self.c.packing == Packing::Disabled);
                        theme::cell_text(ui, cell(0), offset, theme::BLUE);
                        theme::cell_text(ui, cell(1), size, theme::TEXT);
                        theme::cell_text(ui, cell(2), label(field), theme::TEXT);
                        theme::cell_text(
                            ui,
                            cell(3),
                            picker::describe(&field.ty, self.store, Some(self.current)),
                            theme::SYNTAX_TYPE,
                        );
                        theme::cell_text(ui, cell(4), field.comment.as_str(), theme::MUTED);
                        response
                            .on_hover_ui(|ui| self.tooltip(ui, row))
                            .clicked()
                            .then_some(i)
                    }
                }
            },
        );
        if clicked.is_some() {
            *selected = clicked;
        }
    }

    fn tooltip(&self, ui: &mut Ui, row: Row) {
        ui.set_max_width(340.);
        match row {
            Row::Padding(offset, len) => {
                ui.label(format!(
                    "Padding   0x{offset:02X} .. 0x{:02X}   ({len} B)",
                    offset + len - 1
                ));
            }
            Row::Field(i, p) => {
                let f = &self.c.fields[i];
                let (offset, size) = dimensions(f, p, self.c.packing == Packing::Disabled);
                ui.strong(label(f));
                ui.monospace(picker::describe(&f.ty, self.store, Some(self.current)));
                ui.label(format!("Offset {offset}    Size {size}"));
                if let (Some(b), Some(p)) = (f.bits, p) {
                    ui.weak(format!(
                        "{} bits starting at bit {} of the first byte (LSB = 0)",
                        b.width, p.first_bit
                    ));
                }
                if let Some(align) = f.align {
                    ui.weak(format!("Requested alignment {align} B"));
                }
                if !f.comment.is_empty() {
                    ui.label(&f.comment);
                }
            }
        }
    }

    fn strip(&self, ui: &Ui, rect: Rect, map: &Map, selected: Option<usize>) {
        let painter = ui.painter().with_clip_rect(rect.intersect(ui.clip_rect()));
        let x = |bit: u32| {
            rect.left() + (rect.width() * bit as f32 / (map.layout.size * 8) as f32).round()
        };
        if map.union {
            let shared = Rect::from_x_y_ranges(
                rect.left()..=x((map.layout.size - map.padding) * 8),
                rect.y_range(),
            );
            painter.rect_filled(shared, 0, theme::CURRENT_LINE);
            if selected.is_none() {
                theme::cell_text(ui, shared, "Shared storage", theme::TEXT);
            }
        }
        let mut focus = None;
        for &row in &map.rows {
            if map.union && matches!(row, Row::Field(i, _) if selected != Some(i)) {
                continue;
            }
            let Some(span) = row.span(self.c) else {
                continue;
            };
            let cell = Rect::from_x_y_ranges(x(span.start)..=x(span.end), rect.y_range());
            match row {
                Row::Padding(..) => {
                    if cell.width() < 1. {
                        continue;
                    }
                    let mut dx = cell.left() + 1.;
                    let hatch = painter.with_clip_rect(cell.intersect(painter.clip_rect()));
                    while dx < cell.right() + cell.height() {
                        hatch.line_segment(
                            [
                                egui::pos2(dx, cell.top()),
                                egui::pos2(dx - cell.height(), cell.bottom()),
                            ],
                            (1., theme::CURRENT_LINE),
                        );
                        dx += 7.;
                    }
                }
                Row::Field(i, _) => {
                    let active = selected == Some(i);
                    if active {
                        focus = Some(cell);
                    } else if span.is_empty() {
                        painter.vline(
                            cell.left().min(rect.right() - 1.),
                            cell.y_range(),
                            (2., theme::DATA_POINTER),
                        );
                    }
                    if cell.width() < 1. {
                        continue;
                    }
                    let fill = if active {
                        theme::NODE_SELECTED
                    } else if i % 2 == 0 {
                        theme::BLUE.gamma_multiply(0.31)
                    } else {
                        theme::DATA_POINTER.gamma_multiply(0.30)
                    };
                    painter.rect_filled(cell, 0, fill);
                    painter.vline(cell.left(), cell.y_range(), (1., theme::CHROME));
                    if cell.width() > 30. {
                        theme::cell_text(ui, cell, label(&self.c.fields[i]), theme::TEXT);
                    }
                }
            }
        }
        if let Some(cell) = focus {
            if cell.width() < 2. {
                painter.vline(
                    cell.left().clamp(rect.left() + 1., rect.right() - 1.),
                    rect.y_range(),
                    (2., theme::ACCENT),
                );
            } else {
                painter.rect_stroke(cell, 0, (1., theme::ACCENT), egui::StrokeKind::Inside);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::type_store::{
        Abi,
        BuiltinId::{UInt8, UInt32},
        Kind, MAX_FIELDS, MAX_TYPE_SIZE, TypeRecord, TypeRef,
    };

    fn layout(c: &Composite, union: bool) -> Map {
        let mut store = TypeStore::new();
        let kind = if union {
            Kind::Union(c.clone())
        } else {
            Kind::Struct(c.clone())
        };
        let id = store.insert(TypeRecord::new("Packet", kind)).unwrap();
        let record = store
            .layouts(Abi::X64Gcc)
            .record(TypeRef::User(id))
            .unwrap();
        Map::new(&record, union)
    }

    #[test]
    fn gaps_include_tail_and_keep_bit_positions() {
        let c = Composite::packed(vec![
            Field::bitfield("a", Ty::builtin(UInt8), 3),
            Field::bitfield("b", Ty::builtin(UInt8), 5),
            Field::new("value", Ty::builtin(UInt32)),
            Field::new("end", Ty::builtin(UInt8)),
            Field::new("data", Ty::array(Ty::builtin(UInt8), 0)),
        ]);
        let m = layout(&c, false);
        assert_eq!(m.padding, 6);
        assert_eq!(m.field_rows, [0, 1, 3, 4, 5]);
        assert_eq!(m.hit(&c, 2, None), Some(m.rows[0]));
        assert_eq!(m.hit(&c, 3, None), Some(m.rows[1]));
        assert_eq!(m.hit(&c, 8, None), Some(Row::Padding(1, 3)));
        assert_eq!(m.rows[5].span(&c), Some(72..72));
        assert_eq!(m.rows[6], Row::Padding(9, 3));
    }

    #[test]
    fn union_cycle_visits_only_members_containing_the_bit() {
        let mut c = Composite::packed(vec![
            Field::new("word", Ty::builtin(UInt32)),
            Field::new("byte", Ty::builtin(UInt8)),
        ]);
        c.packing = Packing::Disabled;
        c.size = MAX_TYPE_SIZE;
        let m = layout(&c, true);
        assert_eq!(m.rows.len(), 3);
        assert_eq!(m.padding, MAX_TYPE_SIZE - 4);
        assert_eq!(m.hit(&c, 0, Some(0)), Some(m.rows[1]));
        assert_eq!(m.hit(&c, 0, Some(1)), Some(m.rows[0]));
        assert_eq!(m.hit(&c, 8, Some(0)), Some(m.rows[0]));
    }

    #[test]
    fn compact_table_reveals_selection_even_without_a_valid_layout() {
        let mut c = Composite::packed(
            (0..MAX_FIELDS)
                .map(|i| {
                    let mut field = Field::new(&format!("item{i}"), Ty::builtin(UInt8));
                    field.offset = i as u32 * 2;
                    field
                })
                .collect(),
        );
        c.packing = Packing::Disabled;
        c.size = MAX_FIELDS as u32 * 2;
        let map = layout(&c, false);
        let context = egui::Context::default();
        theme::install(&context);
        for (frame, placed) in [true, false, true].into_iter().enumerate() {
            let mut output = context.run_ui(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(606., 180.))),
                    ..Default::default()
                },
                |ui| {
                    let mut selected = Some(MAX_FIELDS - 1);
                    let top = ui.available_rect_before_wrap().top();
                    let store = TypeStore::new();
                    let current = (TypeId(1), "Packet");
                    if placed {
                        map.show(ui, &c, &store, current, &mut selected, frame == 0, 110.);
                    } else {
                        unplaced(ui, &c, &store, current, &mut selected, frame == 0, 110.);
                    }
                    assert!((ui.min_rect().bottom() - top - 110.).abs() <= 1.);
                },
            );
            output.textures_delta.clear();
            let cells: Vec<_> = output
                .shapes
                .iter()
                .filter_map(|s| match &s.shape {
                    egui::Shape::Text(t) => Some(t.galley.text()),
                    _ => None,
                })
                .collect();
            assert!(cells.len() < 50);
            assert!(cells.contains(&format!("item{}", MAX_FIELDS - 1).as_str()));
            assert!(cells.contains(&format!("0x{:02X}", (MAX_FIELDS - 1) * 2).as_str()));
        }
    }
}
