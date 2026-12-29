use super::*;
use crate::listing_edits::data::{MAX_DIMENSIONS, element_count, mapped};
use crate::type_store::Ty;

pub(super) fn dimensions(input: &str) -> Result<Vec<u32>, String> {
    if input.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut result = Vec::new();
    for part in input.split(['x', 'X', '×']) {
        if result.len() >= MAX_DIMENSIONS {
            return Err(format!("Use at most {MAX_DIMENSIONS} dimensions"));
        }
        result.push(
            part.trim()
                .parse::<u32>()
                .ok()
                .filter(|&n| n > 0)
                .ok_or("Enter positive decimal dimensions such as 2 × 3")?,
        );
    }
    Ok(result)
}

impl Draft {
    pub(super) fn scan_length(app: &DesktopApp, address: u64, encoding: Encoding) -> u64 {
        let available = app
            .info
            .as_ref()
            .and_then(|info| Span::new(address, 1).ok()?.section(&info.sections).ok())
            .map_or(1, |s| {
                s.file_size
                    .min(s.size)
                    .saturating_sub(address - s.address)
                    .min(MAX_BYTE_READ as u64)
            });
        let width = u64::from(encoding.width());
        if available < width {
            // Keep the exact short span so validation can explain the error.
            available
        } else {
            available - available % width
        }
    }

    pub(super) fn select_encoding(&mut self, app: &DesktopApp, encoding: Encoding) {
        // Recompute the suggestion from the section boundary. Rounding an
        // edited bound could silently hide an incomplete final code unit.
        if self.encoding != encoding
            && self.terminated
            && self.target.length.is_none()
            && let Ok(span) = parse_span(&self.start, &self.end)
            && span.start == self.target.address
            && span.length() == Self::scan_length(app, span.start, self.encoding)
            && let Some(end) = span
                .start
                .checked_add(Self::scan_length(app, span.start, encoding))
        {
            self.end = format!("{end:#x}");
        }
        self.encoding = encoding;
    }

    pub(in crate::app::listing_commands) fn preview_for(
        &self,
        requested: Formatted,
    ) -> Option<Formatted> {
        let (item, resolved, _) = self.preview.as_ref()?;
        (*item == requested).then_some(*resolved)
    }

    pub(in crate::app::listing_commands) fn accept_preview(
        &mut self,
        requested: Formatted,
        extent: Formatted,
        value: Value,
    ) {
        self.preview = Some((requested, extent, value));
        self.error.clear();
    }

    pub(super) fn needs_preview(&self) -> bool {
        matches!(self.action, Action::String | Action::Pointer)
            && !matches!(self.change(), Ok(Change::Formatted(item)) if self.preview_for(item).is_some())
    }

    pub(super) fn object_fields(&mut self, ui: &mut egui::Ui, app: &DesktopApp) {
        if self.action == Action::Array {
            ui.horizontal_wrapped(|ui| {
                ui.label("Element type");
                let base = Ty::Ref(self.array_element);
                if let Some(picked) =
                    crate::app::type_manager::choose_base(ui, &base, &base, app.types.store(), None)
                {
                    self.array_element = picked;
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.label("Dimensions");
                ui.add(
                    egui::TextEdit::singleline(&mut self.dimensions)
                        .desired_width(170.)
                        .char_limit(MAX_DIMENSIONS * 12)
                        .hint_text("Fill selection"),
                );
            });
            ui.weak("Leave blank for one dimension or enter counts in outermost-first order, e.g. 2 × 3. The complete array, including field padding, must fill the range.");
            if let Ok(span) = parse_span(&self.start, &self.end) {
                let bytes = span.length();
                match dimensions(&self.dimensions).and_then(|shape| element_count(&shape)) {
                    Ok(Some(count)) if bytes.is_multiple_of(u64::from(count)) => {
                        ui.label(format!(
                            "{bytes} bytes · {count} elements · required size {} bytes each",
                            bytes / u64::from(count)
                        ));
                    }
                    Ok(Some(_)) => {
                        ui.colored_label(
                            theme::ERROR,
                            "The selected bytes must divide evenly across all elements",
                        );
                    }
                    Ok(None) => {
                        ui.label(format!("{bytes} bytes · fill with whole elements"));
                    }
                    Err(error) => {
                        ui.colored_label(theme::ERROR, error);
                    }
                }
            }
            return;
        }
        if self.action == Action::String {
            let mut selected = self.encoding;
            egui::ComboBox::from_label("Encoding")
                .selected_text(self.encoding.name())
                .show_ui(ui, |ui| {
                    for encoding in Encoding::ALL {
                        ui.selectable_value(&mut selected, encoding, encoding.name());
                    }
                });
            ui.checkbox(&mut self.terminated, "Stop after the first complete NUL");
            self.select_encoding(app, selected);
            ui.weak(if self.terminated {
                "End limits the scan. The definition includes the terminator and leaves following bytes untouched."
            } else {
                "Use exactly the selected bytes, including embedded NULs."
            });
        } else {
            let previous = self.width;
            ui.horizontal_wrapped(|ui| {
                ui.label("Width");
                for width in [2u8, 4, 8] {
                    ui.selectable_value(&mut self.width, width, format!("{} bits", width * 8));
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut self.order, ByteOrder::Little, "Little-endian");
                ui.selectable_value(&mut self.order, ByteOrder::Big, "Big-endian");
            });
            let width = u64::from(self.width);
            if let Some(start) = strict_hex(self.start.trim()) {
                let mut count =
                    parse_span(&self.start, &self.end).map_or(1, |span| span.length() / width);
                let single = self.target.length.is_none()
                    && previous != self.width
                    && parse_span(&self.start, &self.end)
                        .is_ok_and(|s| s.length() == u64::from(previous));
                if single {
                    count = 1;
                }
                let changed = ui
                    .horizontal_wrapped(|ui| {
                        ui.label("Pointer count");
                        ui.add(
                            egui::DragValue::new(&mut count)
                                .range(1..=MAX_BYTE_READ as u64 / width)
                                // Drawing an invalid or short Hex selection must
                                // never silently extend or shrink the source span.
                                .clamp_existing_to_range(false),
                        )
                        .changed()
                    })
                    .inner;
                if changed || single {
                    self.end = count
                        .checked_mul(width)
                        .and_then(|length| start.checked_add(length))
                        .map_or_else(String::new, |end| format!("{end:#x}"));
                }
                if let Ok(span) = parse_span(&self.start, &self.end)
                    && !span.length().is_multiple_of(width)
                {
                    ui.colored_label(
                        theme::ERROR,
                        format!("Select a multiple of {width} bytes for whole pointers"),
                    );
                }
            }
            ui.weak("Absolute addresses. Only non-null mapped targets create references.");
            if self.order == ByteOrder::Big {
                ui.weak("The decompiler uses unsigned storage for big-endian values.");
            }
        }
        if self.needs_preview() {
            self.preview = None;
            return;
        }
        let Some((_, extent, value)) = &self.preview else {
            return;
        };
        let span = extent.span;
        ui.separator();
        ui.strong(format!(
            "{} bytes  ·  {:#x}..{:#x}",
            span.length(),
            span.start,
            span.end
        ));
        match value {
            Value::String(text) => {
                ui.monospace(format!("\"{}\"", text.text));
            }
            Value::Pointers { values } => {
                let height = ui.text_style_height(&egui::TextStyle::Monospace);
                egui::ScrollArea::vertical()
                    .id_salt("pointer-preview")
                    .max_height(150.)
                    .show_rows(ui, height, values.len(), |ui, rows| {
                        for index in rows {
                            let pc = span.start + index as u64 * u64::from(self.width);
                            let target = values[index];
                            let reason = if target == 0 {
                                "  null"
                            } else if app
                                .info
                                .as_ref()
                                .is_some_and(|i| mapped(&i.sections, target))
                            {
                                ""
                            } else {
                                "  unmapped"
                            };
                            ui.monospace(format!("{pc:#x} → {target:#x}{reason}"));
                        }
                    });
            }
        }
    }
}
