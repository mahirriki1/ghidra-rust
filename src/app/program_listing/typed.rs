//! Display project-defined data using the same worker byte cache as an
//! expanded gap. Only complete, little-endian scalar values are decoded.
//! Zero-filled spans keep their provenance and never request file bytes.

use super::{DesktopApp, Position, Rank, Reveal, Row, crop, egui, hex, theme};
use crate::program_listing::{MAX_EXPANSIONS, Members, unalias};
use crate::type_store::{BuiltinId, Field, Kind, Placement, Ty, TypeRef, TypeStore};

/// One extra byte lets the shared byte column elide a long object. It also
/// covers a 64-bit bitfield whose first bit is not byte aligned.
pub(super) fn preview_range(row: &Row) -> Option<(u64, u64)> {
    match *row {
        Row::Byte { address } => Some((address, address + 1)),
        Row::Typed { start, end, .. } => Some((
            start,
            end.min(start.saturating_add(theme::LISTING_BYTES as u64 + 1)),
        )),
        _ => None,
    }
}

fn mnemonic(store: &TypeStore, ty: &Ty) -> &'static str {
    match ty {
        Ty::Pointer { .. } => "pointer",
        Ty::Array { .. } => "array",
        Ty::Ref(TypeRef::User(id)) => match store.get(*id).map(|r| &r.kind) {
            Some(Kind::Struct(_)) => "struct",
            Some(Kind::Union(_)) => "union",
            Some(Kind::Enum { .. }) => "enum",
            Some(Kind::Typedef(_)) => "typedef",
            _ => "data",
        },
        _ => "data",
    }
}

/// The picker includes the category path. Keep it in the tooltip and
/// display the unqualified name in the narrow Listing.
fn short_name(store: &TypeStore, ty: &Ty) -> String {
    let mut name = store.describe_type(ty);
    if let Some(index) = name.rfind('/') {
        name.drain(..=index);
    }
    name
}

fn scalar(store: &TypeStore, ty: &Ty, bytes: &[u8], bits: Option<(u8, u8)>) -> Option<String> {
    use BuiltinId::*;
    if bytes.is_empty() || bytes.len() > 9 {
        return None;
    }
    let (shift, width) = bits.unwrap_or((0, bytes.len() as u8 * 8));
    if !(1..=64).contains(&width) || usize::from(shift) + usize::from(width) > bytes.len() * 8 {
        return None;
    }
    let mut raw = [0; 16];
    raw[..bytes.len()].copy_from_slice(bytes);
    let value = ((u128::from_le_bytes(raw) >> shift) & ((1_u128 << width) - 1)) as u64;
    let signed = ((value << (64 - width)) as i64) >> (64 - width);
    Some(match unalias(store, ty) {
        Ty::Pointer { .. } => format!("{value:#x}"),
        Ty::Ref(TypeRef::Builtin(id)) => match id {
            SChar | Short | Int | Long | LongLong | Int8 | Int16 | Int32 | Int64 | IntPtr => {
                signed.to_string()
            }
            Bool if value == 0 => "false".into(),
            Bool if value == 1 => "true".into(),
            Char if (32..127).contains(&value) => format!("{:?}", value as u8 as char),
            Float if width == 32 => format!("{:?}", f32::from_bits(value as u32)),
            Double | LongDouble if width == 64 => format!("{:?}", f64::from_bits(value)),
            Void | Float | Double | LongDouble => return None,
            Char | WChar | Undefined1 | Undefined2 | Undefined4 | Undefined8 => {
                format!("{value:#x}")
            }
            _ => value.to_string(),
        },
        Ty::Ref(TypeRef::User(id)) => {
            let Kind::Enum {
                signed: is_signed,
                values,
                ..
            } = &store.get(*id)?.kind
            else {
                return None;
            };
            let key = if *is_signed { signed } else { value as i64 };
            values.iter().find(|item| item.value == key).map_or_else(
                || {
                    if *is_signed {
                        signed.to_string()
                    } else {
                        value.to_string()
                    }
                },
                |item| item.name.clone(),
            )
        }
        _ => return None,
    })
}

struct TypedRow<'a> {
    store: &'a TypeStore,
    ty: &'a Ty,
    base: u64,
    size: u32,
    offset: u32,
    members: Option<Members<'a>>,
    bytes: &'a [u8],
}

impl TypedRow<'_> {
    fn array_index(&self) -> String {
        use std::fmt::Write;
        let mut label = String::new();
        let _ = crate::program_listing::array_element(
            self.store,
            self.ty,
            self.size,
            self.offset,
            |i| {
                let _ = write!(label, "[{i}]");
            },
        );
        label
    }

    fn value(&self, ty: &Ty, offset: u32, size: u32, bits: Option<(u8, u8)>) -> String {
        let Some(start) = offset.checked_sub(self.offset) else {
            return String::new();
        };
        let end = start.saturating_add(size);
        self.bytes
            .get(start as usize..end as usize)
            .and_then(|bytes| scalar(self.store, ty, bytes, bits))
            .map_or_else(String::new, |value| format!(" = {value}"))
    }

    fn field(&self, field: &Field, placement: Placement) -> String {
        let name = if field.name.is_empty() {
            "(anonymous)"
        } else {
            &field.name
        };
        let ty = short_name(self.store, &field.ty);
        let bits = field.bits.map(|b| (placement.first_bit, b.width));
        let width = bits.map_or_else(String::new, |(_, width)| format!(":{width}"));
        let value = self.value(&field.ty, placement.offset, placement.length, bits);
        // Keep the name and decoded value together even when the type
        // spelling needs to be elided in a narrow Listing pane.
        format!("{name}{value}  {ty}{width}")
    }

    fn detail(&self, members: Members<'_>) -> String {
        let (offset, end, indices) = members.part(self.offset);
        if self.offset != offset {
            return format!("{} + {:#x}", short_name(self.store, self.ty), self.offset);
        }
        match members {
            Members::Array { element, stride } => format!(
                "{}{}  {}",
                self.array_index(),
                self.value(element, offset, stride, None),
                short_name(self.store, element),
            ),
            Members::Fields { record, layout, .. } => {
                let Some((&first, more)) = indices.split_first() else {
                    return format!("padding  {} B", end - offset);
                };
                let p = layout.members[first].expect("indexed placement");
                let mut text = self.field(&record.fields[first], p);
                if !more.is_empty() {
                    text.push_str(&format!("  (+{})", more.len()));
                }
                text
            }
        }
    }

    fn cells(&self, expanded: bool) -> (String, String) {
        let name = short_name(self.store, self.ty);
        let head = format!("{name}  {} B", self.size);
        let mnemonic = if self.offset == 0 {
            mnemonic(self.store, self.ty).into()
        } else {
            format!("+{:#x}", self.offset)
        };
        let operands = if let Some(members) = self.members.filter(|_| expanded) {
            let detail = self.detail(members);
            if self.offset == 0 {
                format!("{head}  {detail}")
            } else {
                detail
            }
        } else if self.offset == 0 {
            format!("{head}{}", self.value(self.ty, 0, self.size, None))
        } else {
            head
        };
        (mnemonic, operands)
    }

    fn hover(&self, ui: &mut egui::Ui, expandable: bool, expanded: bool) {
        ui.set_max_width(430.0);
        ui.label(
            egui::RichText::new(crop(&self.store.describe_type(self.ty), 280))
                .monospace()
                .color(theme::syntax::Appearance::get(ui).color(theme::SYNTAX_TYPE)),
        );
        ui.monospace(format!(
            "{:#x}  ·  {} B  ·  +{:#x}",
            self.base, self.size, self.offset
        ));
        // Arrays of records share the member index of their element. Show
        // field offsets from the object's base at the hovered element.
        let (members, origin) = match self.members {
            Some(Members::Array { element, stride }) => {
                let index = self.offset / stride;
                ui.monospace(format!(
                    "{}  {}",
                    self.array_index(),
                    short_name(self.store, element)
                ));
                (Members::new(self.store, element, stride), index * stride)
            }
            other => (other, 0),
        };
        if let Some(Members::Fields {
            record,
            layout,
            order,
            ..
        }) = members
        {
            ui.separator();
            // For a large structure show the field under the row first.
            // All union alternatives at offset zero share one body row.
            let offset = |i: usize| layout.members[i].expect("indexed placement").offset;
            let field = order.partition_point(|&i| offset(i) <= self.offset - origin);
            let first = field.checked_sub(1).map_or(0, |last| {
                let start = offset(order[last]);
                order.partition_point(|&i| offset(i) < start)
            });
            let limit = (first + 8).min(order.len());
            for &index in &order[first..limit] {
                let mut p = layout.members[index].expect("indexed placement");
                p.offset += origin;
                let field = &record.fields[index];
                let at = if field.bits.is_some() {
                    format!("+{:#x}.{}", p.offset, p.first_bit)
                } else {
                    format!("+{:#x}", p.offset)
                };
                ui.monospace(format!("{at}  {}", crop(&self.field(field, p), 160)));
            }
            if limit - first < order.len() {
                ui.weak(format!(
                    "Showing {} of {} fields",
                    limit - first,
                    order.len()
                ));
            }
        }
        if expandable {
            ui.weak(if expanded {
                "Enter to collapse"
            } else {
                "Enter to expand"
            });
        }
        ui.weak("T to edit the type at the object’s base address");
    }
}

impl DesktopApp {
    pub(in crate::app) fn expandable_type(&self, base: u64) -> bool {
        if matches!(
            self.manual_data.at(base),
            Some((_, crate::listing_edits::data::Value::String(_)))
        ) {
            return false;
        }
        let store = self.types.store();
        store.memory_at(base).is_some_and(|(at, ty, size)| {
            at == base && Members::new(store, ty, size).is_some_and(Members::expandable)
        })
    }

    pub(super) fn typed_row(
        &self,
        ui: &mut egui::Ui,
        rect: egui::Rect,
        columns: &theme::ListingColumns,
        digits: usize,
        row: Row,
        selected: bool,
    ) -> (egui::Response, bool) {
        let Row::Typed { start, base, .. } = row else {
            unreachable!()
        };
        let response = theme::row_response(
            ui,
            ui.scope_id().with(("program-typed", start)),
            rect,
            selected,
            false,
        );
        let store = self.types.store();
        let Some((_, ty, size)) = store.memory_at(base) else {
            return (response, false);
        };
        let (_, to) = preview_range(&row).expect("typed span");
        // A user label can split an integer in two. Decode the value from
        // its complete cached storage even then, but paint only this row's
        // own bytes. Never request the rest of a large object here.
        let mut prefix = [0; theme::LISTING_BYTES + 1];
        let mut available = 0;
        for (index, slot) in prefix.iter_mut().enumerate() {
            if index as u64 >= u64::from(size) - (start - base) {
                break;
            }
            let Some(byte) = self.program.bytes.byte(start + index as u64) else {
                break;
            };
            *slot = byte;
            available = index + 1;
        }
        let bytes = &prefix[..available.min((to - start) as usize)];
        let line = TypedRow {
            store,
            ty,
            base,
            size,
            offset: (start - base) as u32,
            members: Members::new(store, ty, size),
            bytes: &prefix[..available],
        };
        let expandable = self.expandable_type(base);
        let expanded = expandable && self.program.members.contains(&base);
        let (mnemonic, mut operands) = self
            .defined_cells(start, expanded)
            .unwrap_or_else(|| line.cells(expanded));
        let note = self.listing_note(start);
        if note.xrefs != 0 {
            operands.push_str(&format!("  XREF[{}]", note.xrefs));
        }
        let page = self
            .program
            .current_rows(self.generation)
            .and_then(|r| r.byte_page(start));
        if page.is_none() {
            operands.push_str("  zero-filled");
        }
        if !selected {
            ui.painter().vline(
                rect.left() + 1.0,
                rect.y_range(),
                egui::Stroke::new(1.5, theme::SYNTAX_TYPE),
            );
        }
        let elided = theme::listing_cells(
            ui,
            rect,
            columns,
            &theme::ListingRow {
                address: start,
                address_digits: digits,
                bytes,
                mnemonic: &mnemonic,
                operands: &operands,
                callee: note.label,
                comment_color: self.note_color(start, crate::session::CommentKind::EndOfLine),
                comment: note.comment,
            },
        );
        let toggle = expandable
            && (response.double_clicked()
                || (start == base
                    && theme::listing_disclosure(
                        ui,
                        ui.scope_id().with(("program-typed-disclosure", start)),
                        rect,
                        columns,
                        expanded,
                    )));
        let response = response.on_hover_ui(|ui| {
            if let Some((item, _)) = self.manual_data.at(start) {
                ui.label(item.format.label());
                ui.monospace(format!("{base:#x}  ·  {size} B  ·  +{:#x}", start - base));
                if self.pointer_destination(start).is_some() {
                    ui.weak(if expandable && !expanded {
                        "Expand to follow individual pointers, or right-click to follow this one."
                    } else {
                        "Enter or double-click to follow. Alt+Left returns."
                    });
                }
            } else {
                line.hover(ui, expandable, expanded);
            }
            if elided.code {
                ui.monospace(&operands);
            }
            if elided.bytes && !bytes.is_empty() {
                ui.monospace(hex(bytes));
            }
            if let Some((page, _)) = page {
                if self.program.bytes.is_failed(page) {
                    ui.weak("Byte read failed");
                } else if bytes.is_empty() {
                    ui.weak("Byte preview unavailable");
                }
            } else {
                ui.weak("Zero-filled section tail");
            }
            if note.label.is_some() || note.xrefs != 0 || note.comment.is_some() {
                ui.label(self.mark_hover(start));
            }
        });
        (response, toggle)
    }

    /// Member expansion is independent of raw-byte expansion. The latter
    /// is still there after a definition is removed. Only base addresses
    /// are retained, so edits take effect immediately, even inside arrays.
    pub(in crate::app) fn toggle_program_row(&mut self, row: Row) {
        let Row::Typed { base, .. } = row else {
            self.toggle_bytes(row);
            return;
        };
        if !self.expandable_type(base) {
            return;
        }
        let selected_base = self
            .selected
            .and_then(|address| self.types.store().memory_at(address))
            .map(|(base, _, _)| base);
        let distance = self.program.drawn_distance(row.position());
        let mut position = row.position();
        if self.program.members.remove(&base) {
            position.address = base;
            if selected_base == Some(base) {
                self.set_selected_address(base);
                self.program.cursor = Some(Position::new(base, Rank::Body));
            }
        } else {
            if self.program.members.len() >= MAX_EXPANSIONS
                && let Some(old) = self
                    .program
                    .members
                    .iter()
                    .copied()
                    .filter(|&address| Some(address) != selected_base)
                    .max_by_key(|&address| address.abs_diff(base))
            {
                self.program.members.remove(&old);
            }
            self.program.members.insert(base);
        }
        self.program.window = None;
        self.program.reveal = None;
        match distance {
            Some(y) => self.program.pin = Some((position, y.max(0.0))),
            None => self.program.reveal = Some(Reveal::Row(position)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::type_store::{EnumValue, TypeRecord};

    #[test]
    fn expanded_nested_array_uses_the_exact_leaf_value_and_all_dimensions() {
        let mut store = TypeStore::new();
        let words = Ty::array(Ty::builtin(BuiltinId::UInt16), 3);
        let row = store
            .insert(TypeRecord::new("Words", Kind::typedef(words)))
            .unwrap();
        let ty = Ty::array(Ty::user(row), 2);
        let line = TypedRow {
            store: &store,
            ty: &ty,
            base: 0x1000,
            size: 12,
            offset: 10,
            members: Members::new(&store, &ty, 12),
            bytes: &[0x34, 0x12],
        };
        assert_eq!(line.members.unwrap().part(11), (10, 12, &[][..]));
        assert!(line.cells(true).1.starts_with("[1][2] = 4660"));
        assert!(Members::new(&store, &ty, 10).is_none());
    }

    #[test]
    fn scalar_previews_use_target_width_signedness_bit_order_and_aliases() {
        let mut store = TypeStore::new();
        let status = store
            .insert(TypeRecord::new(
                "Status",
                Kind::Enum {
                    size: 1,
                    signed: true,
                    values: vec![EnumValue {
                        name: "Error".into(),
                        value: -1,
                    }],
                },
            ))
            .unwrap();
        let alias = store
            .insert(TypeRecord::new("Alias", Kind::typedef(Ty::user(status))))
            .unwrap();
        let value = |ty: Ty, bytes: &[u8], bits| scalar(&store, &ty, bytes, bits).unwrap();
        assert_eq!(value(Ty::user(alias), &[0xff], None), "Error");
        assert_eq!(value(Ty::user(alias), &[0xf8], Some((3, 5))), "Error");
        assert_eq!(
            value(Ty::builtin(BuiltinId::UInt8), &[0xf8], Some((3, 5))),
            "31"
        );
        assert_eq!(
            value(Ty::builtin(BuiltinId::UInt64), &[255; 9], Some((1, 64))),
            u64::MAX.to_string()
        );
        assert_eq!(
            value(
                Ty::builtin(BuiltinId::Float),
                &(-1.25f32).to_le_bytes(),
                None
            ),
            "-1.25"
        );
        assert_eq!(
            value(Ty::pointer(Ty::user(alias)), &[0x34, 0x12, 0, 0], None),
            "0x1234"
        );
        assert!(scalar(&store, &Ty::user(alias), &[0x81], Some((4, 5))).is_none());
    }
}
