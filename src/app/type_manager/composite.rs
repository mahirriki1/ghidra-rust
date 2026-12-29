//! Structure and union editing. The ABI packer owns computed offsets. Manual
//! mode starts from its last valid placements, including bit positions.
use super::{draft::Preview, layout_view, number::NumberInput, picker};
use crate::theme;
use crate::type_store::{
    Abi, Alignment, BitField, BuiltinId, Composite, Field, Kind, MAX_ALIGNMENT, MAX_BITFIELD_WIDTH,
    MAX_COMMENT, MAX_FIELD_NAME, MAX_FIELDS, MAX_TYPE_SIZE, Packing, RecordLayout, Ty, TypeRecord,
    TypeStore,
};
use eframe::egui::{self, ComboBox, TextEdit, Ui};
use std::collections::HashSet;

fn packing_name(packing: Packing) -> String {
    match packing {
        Packing::Default => "Natural".into(),
        Packing::Value(n) => format!("Pack {n}"),
        Packing::GnuPacked => "GNU packed".into(),
        Packing::Disabled => "Manual".into(),
    }
}

impl State {
    fn set_packing(
        &mut self,
        c: &mut Composite,
        next: Packing,
        layout: Option<&RecordLayout>,
    ) -> bool {
        if c.packing == next {
            return false;
        }
        if next == Packing::Disabled {
            let Some(layout) = layout else { return false };
            if c.fields.len() != layout.members.len() || layout.members.iter().any(Option::is_none)
            {
                return false;
            }
            self.computed_alignment = Some(c.alignment);
            c.size = layout.layout.size.max(1);
            c.alignment = Alignment::Explicit(layout.layout.align);
            c.align_floor = layout.align_floor;
            for (field, place) in c.fields.iter_mut().zip(layout.members.iter().flatten()) {
                field.offset = place.offset;
                if let Some(bits) = &mut field.bits {
                    bits.first = place.first_bit;
                }
            }
        } else {
            if c.packing == Packing::Disabled {
                // Manual mode freezes effective alignment. Restore the declared
                // policy unless the user explicitly changed alignment in Manual.
                if let Some(declared) = self.computed_alignment.take() {
                    c.alignment = declared;
                }
                for field in &mut c.fields {
                    field.offset = 0;
                    if let Some(bits) = &mut field.bits {
                        bits.first = 0;
                    }
                }
            }
            c.align_floor = 1;
            c.size = 0;
        }
        c.packing = next;
        true
    }
}

fn alignment(ui: &mut Ui, value: &mut Alignment, member: bool) -> bool {
    let old = *value;
    ComboBox::from_id_salt(if member {
        "field-align"
    } else {
        "record-align"
    })
    .width(85.)
    .selected_text(match *value {
        Alignment::Default => "Default".into(),
        Alignment::Machine => "Machine".into(),
        Alignment::Explicit(n) => format!("{n} B"),
    })
    .show_ui(ui, |ui| {
        ui.selectable_value(value, Alignment::Default, "Default");
        if !member {
            ui.selectable_value(value, Alignment::Machine, "Machine");
        }
        for k in 0..=MAX_ALIGNMENT.ilog2() {
            let n = 1 << k;
            ui.selectable_value(value, Alignment::Explicit(n), format!("{n} B"));
        }
    });
    old != *value
}

fn options(
    ui: &mut Ui,
    abi: Abi,
    c: &mut Composite,
    layout: Option<&RecordLayout>,
    state: &mut State,
) -> bool {
    let ms = abi.organization().bitfields().uses_ms_convention();
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.label("Packing");
        let mut next = c.packing;
        ComboBox::from_id_salt("packing")
            .width(114.)
            .selected_text(packing_name(c.packing))
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut next, Packing::Default, "Natural");
                for n in [1, 2, 4, 8, 16] {
                    ui.selectable_value(&mut next, Packing::Value(n), format!("Pack {n}"));
                }
                if !ms {
                    ui.selectable_value(&mut next, Packing::GnuPacked, "GNU packed");
                }
                let can_freeze = layout.is_some_and(|l| l.members.iter().all(Option::is_some));
                ui.add_enabled_ui(can_freeze, |ui| {
                    ui.selectable_value(&mut next, Packing::Disabled, "Manual");
                })
                .response
                .on_disabled_hover_text("Requires a valid layout without zero-width bitfields.");
            })
            .response
            .on_hover_text(
                "Natural uses the program ABI. Manual lets you set offsets and total size.",
            );
        changed |= state.set_packing(c, next, layout);
        ui.label("Align");
        if alignment(ui, &mut c.alignment, false) {
            state.computed_alignment = None;
            changed = true;
        }
        if c.packing == Packing::Disabled {
            ui.label("Size");
            changed |= state
                .size
                .edit(ui, &mut c.size, 1..=MAX_TYPE_SIZE, true, 76.);
            if ms {
                ui.label("Floor")
                    .on_hover_text("Minimum alignment preserved inside a packed MSVC record.");
                ComboBox::from_id_salt("floor")
                    .width(55.)
                    .selected_text(c.align_floor.to_string())
                    .show_ui(ui, |ui| {
                        for k in 0..=MAX_ALIGNMENT.ilog2() {
                            let n = 1 << k;
                            changed |= ui
                                .selectable_value(&mut c.align_floor, n, n.to_string())
                                .changed();
                        }
                    });
            }
        } else if c.size != 0 {
            ui.label(format!("Expected {} B", c.size));
            if ui.button("Unlock size").clicked() {
                c.size = 0;
                changed = true;
            }
        } else {
            ui.weak("Computed offsets");
        }
    });
    changed
}

#[derive(Default)]
pub(super) struct State {
    selected: Option<usize>,
    focus_name: bool,
    reveal: bool,
    serial: u64,
    offset: NumberInput,
    size: NumberInput,
    bit_width: NumberInput,
    bit_start: NumberInput,
    picker: picker::State,
    computed_alignment: Option<Alignment>,
}

impl State {
    pub(super) fn error(&self) -> Option<&'static str> {
        if self.size.invalid {
            Some(
                "Enter a positive size in decimal or 0x hexadecimal, up to the project type size limit.",
            )
        } else if self.offset.invalid {
            Some("Enter a valid byte offset in decimal or 0x hexadecimal.")
        } else if self.bit_width.invalid {
            Some("Enter a valid bit width. Only unnamed computed fields allow zero.")
        } else if self.bit_start.invalid {
            Some("Enter a starting bit between 0 and 7.")
        } else {
            self.picker.error()
        }
    }

    fn select(&mut self, row: Option<usize>, reveal: bool) {
        self.offset = NumberInput::default();
        self.bit_width = NumberInput::default();
        self.bit_start = NumberInput::default();
        self.picker = picker::State::default();
        self.selected = row;
        self.focus_name = false;
        self.reveal = reveal;
        self.serial = self.serial.wrapping_add(1);
    }

    fn append(
        &mut self,
        c: &mut Composite,
        abi: Abi,
        union: bool,
        duplicate: Option<usize>,
        layout: Option<&RecordLayout>,
    ) {
        let names: HashSet<_> = c.fields.iter().map(|f| f.name.as_str()).collect();
        let name = (c.fields.len()..)
            .map(|i| format!("field_{i}"))
            .find(|n| !names.contains(n.as_str()))
            .unwrap();
        let mut field = duplicate.map_or_else(
            || Field::new(&name, Ty::builtin(BuiltinId::UInt32)),
            |i| c.fields[i].clone(),
        );
        field.name = name;
        let at = if c.packing == Packing::Disabled {
            // Append after all existing storage. Never shift preceding manual offsets.
            field.offset = if union { 0 } else { c.size };
            if let Some(bits) = &mut field.bits {
                bits.first = 0;
            }
            let bytes = duplicate
                .and_then(|i| layout?.members.get(i)?.map(|p| p.length))
                .unwrap_or(4);
            // Even while a preview is pending, manual size must be a
            // multiple of the declared alignment for the target program.
            let align =
                crate::type_store::layout::unpacked_alignment(c.alignment, abi.organization());
            c.size = c
                .size
                .max(field.offset + bytes)
                .next_multiple_of(align)
                .min(MAX_TYPE_SIZE);
            c.fields.len()
        } else {
            let end = c.fields.len()
                - usize::from(
                    c.fields
                        .last()
                        .is_some_and(|f| matches!(f.ty, Ty::Array { count: 0, .. })),
                );
            duplicate.map_or(end, |i| (i + 1).min(end))
        };
        c.fields.insert(at, field);
        self.select(Some(at), true);
        self.focus_name = true;
    }

    fn actions(
        &mut self,
        ui: &mut Ui,
        c: &mut Composite,
        abi: Abi,
        union: bool,
        layout: Option<&RecordLayout>,
    ) -> bool {
        let len = c.fields.len();
        if self.selected.is_some_and(|i| i >= len) || (len > 0 && self.selected.is_none()) {
            self.select((len > 0).then_some(0), false);
        }
        let selected = self.selected;
        let manual = c.packing == Packing::Disabled;
        let flexible = |index: usize| matches!(c.fields[index].ty, Ty::Array { count: 0, .. });
        let tail = len > 0 && flexible(len - 1);
        let can_append = len < MAX_FIELDS && !(manual && tail);
        let can_copy = can_append
            && (!manual || layout.is_some())
            && selected
                .is_some_and(|i| !flexible(i) && !c.fields[i].bits.is_some_and(|b| b.width == 0));
        ui.horizontal(|ui| {
            if ui
                .add_enabled(can_append, egui::Button::new("+ Field"))
                .on_disabled_hover_text(
                    "Keep flexible arrays last and stay within the field limit.",
                )
                .clicked()
            {
                self.append(c, abi, union, None, layout);
                return true;
            }
            if ui
                .add_enabled(can_copy, egui::Button::new("Duplicate"))
                .clicked()
            {
                self.append(c, abi, union, selected, layout);
                return true;
            }
            if manual && !union {
                if ui
                    .add_enabled(len > 1, egui::Button::new("Sort offsets"))
                    .on_hover_text("Order fields by offset and starting bit. Keeps all placements.")
                    .clicked()
                {
                    let key = |f: &Field| (f.offset, f.bits.map_or(0, |b| b.first));
                    let old = selected.map(|i| c.fields[i].clone());
                    c.fields.sort_by_key(key);
                    self.select(c.fields.iter().position(|f| Some(f) == old.as_ref()), true);
                    return true;
                }
            } else {
                for (label, next) in [
                    ("↑ Up", selected.and_then(|i| i.checked_sub(1))),
                    ("↓ Down", selected.map(|i| i + 1).filter(|&i| i < len)),
                ] {
                    let can_move = next.is_some()
                        && !(tail && (selected == Some(len - 1) || next == Some(len - 1)));
                    if ui.add_enabled(can_move, egui::Button::new(label)).clicked()
                        && let (Some(from), Some(to)) = (selected, next)
                    {
                        c.fields.swap(from, to);
                        self.select(Some(to), true);
                        return true;
                    }
                }
            }
            if ui
                .add_enabled(selected.is_some(), egui::Button::new("Remove"))
                .clicked()
                && let Some(i) = selected
            {
                c.fields.remove(i);
                self.select((len > 1).then(|| i.min(len - 2)), true);
                return true;
            }
            ui.weak(format!("{len} / {MAX_FIELDS} fields"));
            false
        })
        .inner
    }

    pub(super) fn edit(
        &mut self,
        ui: &mut Ui,
        abi: Abi,
        record: &mut TypeRecord,
        store: &TypeStore,
        preview: Option<&Preview>,
    ) -> bool {
        let union = matches!(record.kind, Kind::Union(_));
        let (Kind::Struct(c) | Kind::Union(c)) = &mut record.kind else {
            unreachable!()
        };
        let current = (record.id, record.name.as_str());
        let layout = preview.map(|p| &p.layout);
        let mut changed = options(ui, abi, c, layout, self);
        if c.packing != Packing::Disabled {
            self.size = NumberInput::default();
            self.bit_start = NumberInput::default();
            self.offset = NumberInput::default();
        }
        changed |= ui
            .add_enabled_ui(self.error().is_none(), |ui| {
                self.actions(ui, c, abi, union, layout)
            })
            .inner;
        let mut row = self.selected;
        let reveal = std::mem::take(&mut self.reveal);
        let height = (ui.available_height() - 117.).max(110.);
        if !changed && let Some(map) = preview.and_then(|p| p.map.as_ref()) {
            map.show(ui, c, store, current, &mut row, reveal, height);
        } else {
            layout_view::unplaced(ui, c, store, current, &mut row, reveal, height);
        }
        if self.error().is_some() {
            row = self.selected;
        } else if self.selected != row {
            self.select(row, false);
        }
        ui.separator();
        let Some(i) = row else {
            ui.weak("Add a field to edit its type, name and placement.");
            return changed;
        };
        let field = &mut c.fields[i];
        ui.push_id(("field", self.serial), |ui| {
            ui.horizontal(|ui| {
                ui.colored_label(theme::BLUE, format!("#{}", i + 1));
                let name = TextEdit::singleline(&mut field.name)
                    .hint_text("Field name")
                    .char_limit(MAX_FIELD_NAME)
                    .desired_width(145.);
                changed |=
                    super::inspector::edit_name(ui, name, std::mem::take(&mut self.focus_name));
                if c.packing == Packing::Disabled && !union {
                    ui.label("Offset");
                    changed |=
                        self.offset
                            .edit(ui, &mut field.offset, 0..=MAX_TYPE_SIZE, true, 76.);
                }
                let mut bitfield = field.bits.is_some();
                if ui
                    .checkbox(&mut bitfield, "Bits")
                    .on_hover_text("Integer bitfield")
                    .changed()
                {
                    field.bits = bitfield.then_some(BitField { width: 1, first: 0 });
                    self.bit_width = NumberInput::default();
                    self.bit_start = NumberInput::default();
                    field.align = None;
                    changed = true;
                }
                if let Some(bits) = &mut field.bits {
                    let minimum =
                        u32::from(!field.name.is_empty() || c.packing == Packing::Disabled);
                    let mut width = u32::from(bits.width);
                    changed |= self.bit_width.edit(
                        ui,
                        &mut width,
                        minimum..=MAX_BITFIELD_WIDTH.into(),
                        false,
                        42.,
                    );
                    bits.width = width as u8;
                    if c.packing == Packing::Disabled {
                        ui.label("Start bit");
                        let mut first = u32::from(bits.first);
                        changed |= self.bit_start.edit(ui, &mut first, 0..=7, false, 35.);
                        bits.first = first as u8;
                    }
                } else if c.packing != Packing::Disabled {
                    ui.label("Align");
                    let mut align = field.align.map_or(Alignment::Default, Alignment::Explicit);
                    if alignment(ui, &mut align, true) {
                        field.align = match align {
                            Alignment::Explicit(n) => Some(n),
                            _ => None,
                        };
                        changed = true;
                    }
                }
            });
            changed |= picker::edit(ui, &mut field.ty, store, Some(current), &mut self.picker);
            changed |= ui
                .add(
                    TextEdit::singleline(&mut field.comment)
                        .hint_text("Field comment")
                        .char_limit(MAX_COMMENT)
                        .desired_width(f32::INFINITY),
                )
                .changed();
        });
        changed
    }
}

#[cfg(test)]
mod tests;
