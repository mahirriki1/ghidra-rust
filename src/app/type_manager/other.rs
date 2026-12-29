//! Inspectors for records without a field layout.

use super::picker;
use crate::theme;
use crate::type_store::{
    BuiltinId, Convention, EnumValue, FunctionShape, Kind, MAX_ALIGNMENT, MAX_ENUM_VALUES,
    MAX_FIELD_NAME, MAX_FUNCTION_PARAMETERS, MAX_TYPE_NAME, OpaqueTag, Param, Ty, TypeId,
    TypeStore,
};
use eframe::egui::{self, ComboBox, TextEdit, Ui};
use std::collections::HashSet;

#[derive(Default)]
pub(super) struct State {
    row: usize,
    reveal: bool,
    // A row can be removed and replaced at the very same index. Give the
    // replacement its own text undo stack and picker popups.
    serial: u64,
    number: Option<String>,
    error: Option<&'static str>,
    target: picker::State,
    parameter: picker::State,
}

impl State {
    pub(super) fn error(&self) -> Option<&'static str> {
        self.error
            .or_else(|| self.target.error())
            .or_else(|| self.parameter.error())
    }

    fn select(&mut self, row: usize) {
        self.row = row;
        self.serial = self.serial.wrapping_add(1);
        self.reveal = true;
        self.number = None;
        self.error = None;
        self.parameter = picker::State::default();
    }

    fn actions<T>(
        &mut self,
        ui: &mut Ui,
        items: &mut Vec<T>,
        limit: usize,
        label: &str,
        new_item: impl FnOnce(&[T]) -> T,
    ) -> bool {
        let editable = self.error.is_none() && self.parameter.error().is_none();
        let i = self.row;
        let add = ui
            .add_enabled(editable && items.len() < limit, egui::Button::new(label))
            .clicked();
        let up = ui
            .add_enabled(editable && i > 0, egui::Button::new("↑"))
            .on_hover_text("Move up")
            .clicked();
        let down = ui
            .add_enabled(editable && i + 1 < items.len(), egui::Button::new("↓"))
            .on_hover_text("Move down")
            .clicked();
        let remove = ui
            .add_enabled(!items.is_empty(), egui::Button::new("Remove"))
            .clicked();
        if add {
            items.push(new_item(items));
            self.select(items.len() - 1);
        } else if up || down {
            let target = if up { i - 1 } else { i + 1 };
            items.swap(i, target);
            self.select(target);
        } else if remove {
            items.remove(i);
            self.select(i.min(items.len().saturating_sub(1)));
        } else {
            return false;
        }
        true
    }

    fn table(
        &mut self,
        ui: &mut Ui,
        count: usize,
        columns: [(&str, f32); 3],
        cells: impl Fn(usize) -> [String; 3],
    ) {
        theme::column_header(ui, &columns, 0.0);
        let (clicked, _) = theme::rows(
            ui,
            "members",
            count,
            theme::ROW_HEIGHT,
            0.0,
            std::mem::take(&mut self.reveal).then_some(self.row),
            |ui, row, rect| {
                let id = ui.scope_id().with(row);
                let response = theme::row_response(ui, id, rect, row == self.row, false);
                let cells = cells(row);
                response.widget_info(|| {
                    egui::WidgetInfo::selected(
                        egui::Role::ListItem,
                        true,
                        row == self.row,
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
                        if i == 2 {
                            theme::SYNTAX_TYPE
                        } else {
                            theme::TEXT
                        },
                    );
                }
                response.clicked().then_some(row)
            },
        );
        if let Some(row) = clicked
            && self.error.is_none()
            && self.parameter.error().is_none()
            && row != self.row
        {
            self.select(row);
        }
    }
}

fn fresh_name<'a>(prefix: &str, names: impl Iterator<Item = &'a str>) -> String {
    let names: HashSet<_> = names.collect();
    let mut index = names.len() + 1;
    while names.contains(format!("{prefix}_{index}").as_str()) {
        index += 1;
    }
    format!("{prefix}_{index}")
}

// EnumValue stores unsigned 64-bit numbers as i64 bit patterns. Passing
// through a floating-point control here would lose the low bits above 2^53.
fn decimal(value: i64, signed: bool) -> String {
    if signed {
        value.to_string()
    } else {
        (value as u64).to_string()
    }
}

fn mask(size: u8) -> u64 {
    u64::MAX >> (64 - 8 * size)
}

fn hex_value(value: i64, size: u8, signed: bool) -> String {
    // Narrowing the storage type can temporarily leave existing values out
    // of range. Do not present truncated bytes as a usable representation.
    let max = mask(size);
    let half = (max / 2) as i64;
    if (signed && !(-half - 1..=half).contains(&value)) || (!signed && value as u64 > max) {
        return "Out of range".into();
    }
    let raw = value as u64 & max;
    let width = usize::from(size) * 2;
    format!("0x{raw:0width$X}")
}

const MAX_ENUM_VALUE_CHARS: usize = 64;

fn parse_value(input: &str, size: u8, signed: bool) -> Result<i64, &'static str> {
    if input.chars().count() > MAX_ENUM_VALUE_CHARS {
        return Err("An enum value can contain at most 64 characters.");
    }
    let input = input.trim();
    let negative = input.starts_with('-');
    let input = input.strip_prefix('-').unwrap_or(input);
    let hex = input
        .strip_prefix("0x")
        .or_else(|| input.strip_prefix("0X"));
    let digits = hex.unwrap_or(input);
    let syntax = "Enter a decimal integer or 0x-prefixed hexadecimal value.";
    let range = "Value outside the selected enum range.";
    if digits.starts_with('+') {
        return Err(syntax);
    }
    let n = u64::from_str_radix(digits, if hex.is_some() { 16 } else { 10 }).map_err(|_| syntax)?;
    let max = mask(size);
    if negative {
        if !signed || n > max / 2 + 1 {
            return Err(range);
        }
        Ok((n as i64).wrapping_neg())
    } else if n > max || signed && hex.is_none() && n > max / 2 {
        Err(range)
    } else if signed && n > max / 2 {
        // A signed hexadecimal spelling may specify the exact storage bits.
        Ok((n | !max) as i64)
    } else {
        Ok(n as i64)
    }
}

fn enumeration(
    ui: &mut Ui,
    size: &mut u8,
    signed: &mut bool,
    values: &mut Vec<EnumValue>,
    state: &mut State,
) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.label("Bytes");
        changed |= theme::segmented(ui, size, &[(1, "1"), (2, "2"), (4, "4"), (8, "8")]);
        changed |= theme::segmented(ui, signed, &[(true, "Signed"), (false, "Unsigned")]);
    });
    let format_changed = changed;
    if format_changed && state.error.is_none() {
        state.number = None;
    }
    ui.horizontal(|ui| {
        changed |= state.actions(ui, values, MAX_ENUM_VALUES, "Add value", |v| {
            let next = v.last().map_or(0, |v| v.value.wrapping_add(1));
            EnumValue {
                name: fresh_name("VALUE", v.iter().map(|v| v.name.as_str())),
                value: parse_value(&decimal(next, *signed), *size, *signed).unwrap_or(0),
            }
        });
        ui.weak(format!("{} / {MAX_ENUM_VALUES}", values.len()));
    });
    let Some(value) = values.get_mut(state.row) else {
        ui.weak("Add a value to name an integer constant.");
        return changed;
    };
    ui.push_id(state.serial, |ui| {
        ui.horizontal(|ui| {
            ui.label("Name");
            changed |= ui
                .add(
                    TextEdit::singleline(&mut value.name)
                        .desired_width(210.0)
                        .char_limit(MAX_TYPE_NAME),
                )
                .changed();
            ui.label("Value");
            let input = state
                .number
                .get_or_insert_with(|| decimal(value.value, *signed));
            let edited = ui
                .add(
                    TextEdit::singleline(input)
                        .desired_width(202.0)
                        // Keep one extra character so a long paste cannot become a valid prefix.
                        .char_limit(MAX_ENUM_VALUE_CHARS + 1)
                        .font(egui::TextStyle::Monospace),
                )
                .on_hover_text("Decimal or 0x hex. Signed hex uses two’s complement.")
                .changed();
            if edited || format_changed && state.error.is_some() {
                match parse_value(input, *size, *signed) {
                    Ok(n) => {
                        value.value = n;
                        state.error = None;
                    }
                    Err(error) => state.error = Some(error),
                }
                changed = true;
            }
        });
    });
    if let Some(message) = state.error {
        ui.horizontal(|ui| {
            ui.colored_label(theme::ERROR, message);
            if ui.button("Reset value").clicked() {
                state.select(state.row);
                changed = true;
            }
        });
    }
    let x = ui.available_width() - ui.spacing().scroll.allocated_width();
    let unit = theme::glyph_width(ui);
    state.table(
        ui,
        values.len(),
        [
            ("Name", 0.0),
            ("Decimal", x - 41.0 * unit),
            ("Hex", x - 19.5 * unit),
        ],
        |i| {
            let item = &values[i];
            [
                item.name.clone(),
                decimal(item.value, *signed),
                hex_value(item.value, *size, *signed),
            ]
        },
    );
    changed
}

fn function(
    ui: &mut Ui,
    shape: &mut FunctionShape,
    store: &TypeStore,
    current: (TypeId, &str),
    state: &mut State,
) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.label("Calling convention");
        ComboBox::from_id_salt("convention")
            .selected_text(shape.convention.engine_name().unwrap_or("Default"))
            .show_ui(ui, |ui| {
                for value in [
                    Convention::Default,
                    Convention::Cdecl,
                    Convention::Stdcall,
                    Convention::Fastcall,
                    Convention::Thiscall,
                    Convention::Vectorcall,
                ] {
                    changed |= ui
                        .selectable_value(
                            &mut shape.convention,
                            value,
                            value.engine_name().unwrap_or("Default"),
                        )
                        .changed();
                }
            });
        changed |= ui.checkbox(&mut shape.varargs, "Variadic (…)").changed();
    });
    ui.label("Return type");
    changed |= ui
        .push_id("return", |ui| {
            picker::edit(ui, &mut shape.ret, store, Some(current), &mut state.target)
        })
        .inner;
    ui.separator();
    ui.horizontal(|ui| {
        changed |= state.actions(
            ui,
            &mut shape.params,
            MAX_FUNCTION_PARAMETERS,
            "Add parameter",
            |params| Param {
                name: fresh_name("param", params.iter().map(|p| p.name.as_str())),
                ty: Ty::builtin(BuiltinId::Int),
            },
        );
        ui.weak(format!(
            "{} / {MAX_FUNCTION_PARAMETERS}",
            shape.params.len()
        ));
    });
    let Some(param) = shape.params.get_mut(state.row) else {
        ui.weak("No fixed parameters.");
        return changed;
    };
    ui.push_id(("parameter", state.serial), |ui| {
        ui.horizontal(|ui| {
            ui.label("Name");
            changed |= ui
                .add(
                    TextEdit::singleline(&mut param.name)
                        .desired_width(230.0)
                        .char_limit(MAX_FIELD_NAME)
                        .hint_text("Unnamed"),
                )
                .changed();
        });
        changed |= picker::edit(
            ui,
            &mut param.ty,
            store,
            Some(current),
            &mut state.parameter,
        );
    });
    state.table(
        ui,
        shape.params.len(),
        [("#", 0.0), ("Parameter", 46.0), ("Type", 245.0)],
        |i| {
            let p = &shape.params[i];
            [
                (i + 1).to_string(),
                p.name.clone(),
                picker::describe(&p.ty, store, Some(current)),
            ]
        },
    );
    changed
}

pub(super) fn edit(
    ui: &mut Ui,
    kind: &mut Kind,
    store: &TypeStore,
    current: (TypeId, &str),
    state: &mut State,
) -> bool {
    match kind {
        Kind::Enum {
            size,
            signed,
            values,
        } => enumeration(ui, size, signed, values, state),
        Kind::FunctionDef(shape) => function(ui, shape, store, current, state),
        Kind::Typedef(alias) => {
            ui.label("Alias of");
            let mut changed = ui
                .push_id("alias", |ui| {
                    picker::edit(ui, &mut alias.ty, store, Some(current), &mut state.target)
                })
                .inner;
            ui.horizontal(|ui| {
                ui.label("Alignment");
                ComboBox::from_id_salt("alignment")
                    .selected_text(
                        alias
                            .align
                            .map_or_else(|| "Inherited".to_owned(), |n| n.to_string()),
                    )
                    .show_ui(ui, |ui| {
                        changed |= ui
                            .selectable_value(&mut alias.align, None, "Inherited")
                            .changed();
                        for power in 0..=MAX_ALIGNMENT.ilog2() {
                            let value = 1 << power;
                            changed |= ui
                                .selectable_value(&mut alias.align, Some(value), value.to_string())
                                .changed();
                        }
                    });
                ui.weak("bytes");
            });
            changed
        }
        Kind::Opaque(tag) => {
            let changed = ui
                .horizontal(|ui| {
                    ui.label("Declaration");
                    theme::segmented(
                        ui,
                        tag,
                        &[
                            (OpaqueTag::Struct, "struct"),
                            (OpaqueTag::Union, "union"),
                            (OpaqueTag::Unknown, "Unknown"),
                        ],
                    )
                })
                .inner;
            ui.weak("Forward declaration only. Use a pointer until the layout is defined.");
            changed
        }
        Kind::Struct(_) | Kind::Union(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enum_text_round_trips_full_width_storage() {
        let value = parse_value("0xFFFfFFFFffffFFFF", 8, false).unwrap();
        assert_eq!(decimal(value, false), "18446744073709551615");
        assert_eq!(parse_value("18446744073709551615", 8, false), Ok(value));
        assert_eq!(parse_value("-9223372036854775808", 8, true), Ok(i64::MIN));
        assert_eq!(parse_value("0X8000", 2, true), Ok(-32768));
        assert_eq!(parse_value("-0x80", 1, true), Ok(-128));
        assert_eq!(parse_value("0xff", 1, true), Ok(-1));
        assert_eq!(parse_value("0xff", 1, false), Ok(255));
        assert_eq!(hex_value(i64::MIN, 8, true), "0x8000000000000000");
        assert_eq!(hex_value(-1, 1, true), "0xFF");
        assert_eq!(hex_value(255, 1, true), "Out of range");
        assert_eq!(hex_value(256, 1, false), "Out of range");
    }

    #[test]
    fn invalid_enum_edits_never_wrap_or_truncate() {
        // Check length before trimming, even when only the prefix fits.
        assert!(parse_value(&format!("{:064} ", 7), 8, false).is_err());
        assert!(parse_value(&format!("0x{:080x}", 7), 8, false).is_err());
        for bad in ["", "-", "0x", "1.5", "-+1", "0x+1", "-129", "128", "0x100"] {
            assert!(parse_value(bad, 1, true).is_err(), "{bad}");
        }
        for bad in ["-1", "18446744073709551616", "0x10000000000000000"] {
            assert!(parse_value(bad, 8, false).is_err(), "{bad}");
        }
    }

    #[test]
    fn selected_enum_value_is_visible_even_at_the_limit() {
        let context = egui::Context::default();
        theme::install(&context);
        let mut state = State::default();
        let mut kind = Kind::Enum {
            size: 8,
            signed: false,
            values: (0..MAX_ENUM_VALUES)
                .map(|i| EnumValue {
                    name: format!("ITEM_{i}"),
                    value: i as i64,
                })
                .collect(),
        };
        let mut frame = |state: &mut State| {
            let mut output = context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(590., 290.),
                    )),
                    ..Default::default()
                },
                |ui| {
                    assert!(!edit(
                        ui,
                        &mut kind,
                        &TypeStore::new(),
                        (TypeId(1), "Mode"),
                        state
                    ));
                },
            );
            output.textures_delta.clear();
            output
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::Shape::Text(t) if t.galley.text().starts_with("0x") => {
                        Some(t.galley.text().to_owned())
                    }
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        frame(&mut state);
        state.select(MAX_ENUM_VALUES - 1);
        let hex = frame(&mut state);
        assert!(hex.len() < 20);
        assert!(hex.contains(&hex_value((MAX_ENUM_VALUES - 1) as i64, 8, false)));
    }
}
