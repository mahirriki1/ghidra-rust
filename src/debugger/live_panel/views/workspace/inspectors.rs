use super::*;

impl Views {
    pub(super) fn stack(&mut self, ui: &mut Ui, v: &StopView, action: &mut Option<Inspect>) {
        header(ui, |ui| {
            theme::tab(ui, &mut self.threads, false, "Call stack")
                .on_hover_text("Stepping uses frame 0");
            theme::tab(ui, &mut self.threads, true, "Threads");
        });
        let threads = self.threads;
        let count = if threads {
            v.threads.len()
        } else {
            v.frames.len()
        };
        theme::rows::<()>(
            ui,
            ("live-stack", threads),
            count,
            24.,
            0.,
            None,
            |ui, i, rect| {
                let (id, name, detail, selected, cmd) = if threads {
                    let t = &v.threads[i];
                    (
                        t.id,
                        t.name.as_str(),
                        t.function.clone(),
                        t.id == v.thread,
                        Inspect::Thread(t.id),
                    )
                } else {
                    let f = &v.frames[i];
                    (
                        f.level,
                        f.function.as_str(),
                        f.address
                            .map_or_else(|| "?".into(), |pc| format!("{pc:08X}")),
                        f.level == v.frame,
                        Inspect::Frame(f.level),
                    )
                };
                let row = theme::row_response(
                    ui,
                    ui.scope_id().with(("frame", threads, i)),
                    rect,
                    selected,
                    false,
                );
                let label = format!("{id:02}  {name}");
                if row.clicked() {
                    *action = Some(cmd);
                }
                row.on_hover_text(format!(
                    "{label}  {detail}  {}",
                    if threads { "" } else { &v.frames[i].module }
                ));
                let left = rect.shrink2(egui::vec2(9., 0.));
                let width = left.width() * 0.5;
                let divider = left.right()
                    - width.min(detail.chars().count() as f32 * theme::glyph_width(ui));
                let font = egui::FontId::monospace(12.);
                ui.painter()
                    .with_clip_rect(left.with_max_x(divider - 6.))
                    .text(
                        left.left_center(),
                        egui::Align2::LEFT_CENTER,
                        label,
                        font.clone(),
                        theme::TEXT,
                    );
                ui.painter().with_clip_rect(left.with_min_x(divider)).text(
                    left.right_center(),
                    egui::Align2::RIGHT_CENTER,
                    detail,
                    font,
                    theme::MUTED,
                );
                None
            },
        );
    }

    pub(super) fn registers(&mut self, ui: &mut Ui, v: &StopView, action: &mut Option<Inspect>) {
        header(ui, |ui| {
            ui.strong("Registers");
            right(ui, |ui| {
                if Icon::Filter
                    .button(ui, "Changed registers only", true, self.changes)
                    .clicked()
                {
                    self.changes = !self.changes;
                }
            });
        });
        if let Some(flags) = v
            .registers
            .iter()
            .find(|r| r.name == "eflags")
            .and_then(|r| address(&r.value))
        {
            egui::Panel::bottom("live-flags")
                .exact_size(23.)
                .frame(surface())
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.;
                        ui.add_space(4.);
                        for (bit, flag) in [
                            (0, "CF"),
                            (2, "PF"),
                            (4, "AF"),
                            (6, "ZF"),
                            (7, "SF"),
                            (8, "TF"),
                            (9, "IF"),
                            (10, "DF"),
                            (11, "OF"),
                        ] {
                            let on = flags & (1 << bit) != 0;
                            ui.label(RichText::new(flag).monospace().size(11.).color(if on {
                                theme::WARNING
                            } else {
                                theme::MUTED
                            }))
                            .on_hover_text(format!("{flag} = {}", u8::from(on)));
                        }
                    });
                });
        }
        let previous = self.previous.as_ref().filter(|p| p.comparable(v));
        let entries: Vec<_> = v
            .registers
            .iter()
            .filter_map(|r| {
                let before = previous
                    .and_then(|p| p.registers.iter().find(|(name, _)| *name == r.name))
                    .map(|(_, s)| s.as_str())
                    .filter(|s| *s != r.value);
                (!self.changes || before.is_some()).then_some((r, before))
            })
            .collect();
        if self.changes && entries.is_empty() {
            ui.weak("No changed registers");
        }
        theme::rows::<()>(
            ui,
            ("live-registers", self.changes),
            entries.len(),
            24.,
            0.,
            None,
            |ui, i, rect| {
                let (r, old) = entries[i];
                let row = value_row(
                    ui,
                    rect,
                    &r.name.to_ascii_uppercase(),
                    &r.value,
                    old,
                    theme::TEXT,
                );
                if let Some(a) = address(&r.value) {
                    if row.clicked() {
                        *action = Some(Inspect::Memory(Some(a)));
                    }
                    row.context_menu(|ui| {
                        if ui.button("Show in memory").clicked() {
                            *action = Some(Inspect::Memory(Some(a)));
                            ui.close();
                        }
                        if ui.button("Show in disassembly").clicked() {
                            *action = Some(Inspect::Listing(a));
                            ui.close();
                        }
                        if ui
                            .add_enabled(
                                v.frame == 0 && REGS.contains(&r.name.as_str()),
                                egui::Button::new("Edit register…"),
                            )
                            .clicked()
                        {
                            self.destination = r.name.clone();
                            self.value = r.value.clone();
                            self.tab = Tab::Edits;
                            ui.close();
                        }
                    });
                }
                None
            },
        );
    }

    pub(super) fn watch_list(&mut self, ui: &mut Ui, v: &StopView, action: &mut Option<Inspect>) {
        header(ui, |ui| {
            ui.strong("Watches");
            right(ui, |ui| {
                if Icon::Add
                    .button(ui, "Add watch", true, self.add_watch)
                    .clicked()
                {
                    self.add_watch = !self.add_watch;
                }
            });
        });
        if self.add_watch {
            ui.horizontal(|ui| {
                let field = ui.add(
                    egui::TextEdit::singleline(&mut self.watch)
                        .desired_width((ui.available_width() - 37.).max(50.))
                        .char_limit(96)
                        .hint_text("RAX, [RBP - 8]"),
                );
                if Icon::Go
                    .button(
                        ui,
                        "Add watch (Enter)",
                        !self.watch.trim().is_empty(),
                        false,
                    )
                    .clicked()
                    || field.lost_focus()
                        && ui.input(|i| i.key_pressed(egui::Key::Enter))
                        && !self.watch.trim().is_empty()
                {
                    *action = Some(Inspect::Watch(self.watch.trim().into()));
                    self.add_watch = false;
                }
            });
        }
        let previous = self.previous.as_ref().filter(|p| p.comparable(v));
        theme::rows::<()>(
            ui,
            "live-watches",
            v.tools.watches.len(),
            24.,
            0.,
            None,
            |ui, i, rect| {
                let (name, value) = &v.tools.watches[i];
                let before = previous
                    .and_then(|p| p.watches.iter().find(|(n, _)| n == name)?.1)
                    .filter(|a| value.is_some_and(|b| *a != b))
                    .map(|a| format!("{a:#x}"));
                let label = value.map_or_else(|| "Unavailable".into(), |a| format!("{a:#x}"));
                let response = value_row(
                    ui,
                    rect,
                    name,
                    &label,
                    before.as_deref(),
                    theme::DATA_POINTER,
                );
                if response.clicked()
                    && let Some(a) = value
                {
                    *action = Some(Inspect::Memory(Some(*a)));
                }
                response.context_menu(|ui| {
                    if ui.button("Remove watch").clicked() {
                        *action = Some(Inspect::Unwatch(i));
                        ui.close();
                    }
                });
                None
            },
        );
    }

    pub(super) fn memory(&mut self, ui: &mut Ui, v: &StopView, action: &mut Option<Inspect>) {
        let origin = v.memory.as_ref().map(|p| p.address);
        let reset = self.memory_origin != origin;
        if reset {
            self.memory_origin = origin;
            self.address = origin.map_or_else(String::new, |a| format!("{a:08X}"));
        }
        header(ui, |ui| {
            ui.strong("Memory");
            right(ui, |ui| {
                if Icon::Follow
                    .button(
                        ui,
                        "Follow stack",
                        true,
                        v.memory.as_ref().is_some_and(|p| p.follow_stack),
                    )
                    .clicked()
                {
                    *action = Some(Inspect::Memory(None));
                }
                let next = origin.and_then(|a| a.checked_add(PAGE as u64));
                if theme::history_button_with_hint(ui, true, next.is_some(), "Next page").clicked()
                {
                    *action = Some(Inspect::Memory(next));
                }
                let field = ui.add(
                    address_field(&mut self.address)
                        .desired_width(126.)
                        .font(egui::TextStyle::Monospace)
                        .frame(egui::Frame::NONE)
                        .hint_text("Hex address"),
                );
                if field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    if let Some(a) = address(&self.address) {
                        *action = Some(Inspect::Memory(Some(a)));
                    } else {
                        self.error = Some("Invalid hex address".into());
                    }
                }
                let prev = origin.and_then(|a| a.checked_sub(PAGE as u64));
                if theme::history_button_with_hint(ui, false, prev.is_some(), "Previous page")
                    .clicked()
                {
                    *action = Some(Inspect::Memory(prev));
                }
            });
        });
        let Some(page) = &v.memory else {
            ui.weak("No stack address available for this frame.");
            return;
        };
        let glyph = theme::glyph_width(ui);
        let digits = theme::address_digits(page.address.saturating_add(PAGE as u64 - 1));
        let start = (digits + 4) as f32 * glyph;
        let columns = if ui.available_width() > start + glyph * 69. {
            16
        } else {
            8
        };
        let ascii = start + glyph * ((3 * columns + 2) as f32);
        theme::rows::<()>(
            ui,
            "live-hex",
            1 + PAGE / columns,
            22.,
            ascii + glyph * (columns + 2) as f32,
            reset.then_some(0),
            |ui, i, rect| {
                let paint = |x, text: &str, color, changed| {
                    let pos = rect.left_center() + egui::vec2(x, 0.);
                    if changed {
                        ui.painter().rect_filled(
                            egui::Rect::from_min_size(
                                pos - egui::vec2(1., 9.),
                                egui::vec2(glyph * text.len() as f32 + 2., 18.),
                            ),
                            0,
                            theme::CURRENT_LINE,
                        );
                    }
                    ui.painter().text(
                        pos,
                        egui::Align2::LEFT_CENTER,
                        text,
                        egui::FontId::monospace(13.),
                        color,
                    );
                };
                if i == 0 {
                    paint(10., "Address", theme::MUTED, false);
                    for j in 0..columns {
                        paint(
                            start + glyph * (3 * j) as f32,
                            &format!("{j:02X}"),
                            theme::MUTED,
                            false,
                        );
                    }
                    paint(ascii, "ASCII", theme::MUTED, false);
                    return None;
                }
                let offset = (i - 1) * columns;
                let addr = page.address.checked_add(offset as u64)?;
                paint(10., &format!("{addr:0digits$X}"), theme::MUTED, false);
                for j in 0..columns {
                    let k = offset + j;
                    if addr.checked_add(j as u64).is_none() {
                        break;
                    }
                    let changed = page.changed[k] && page.bytes[k].is_some();
                    let (hex, c, color) = match page.bytes[k] {
                        Some(b) => (
                            format!("{b:02X}"),
                            if (32..127).contains(&b) {
                                b as char
                            } else {
                                '.'
                            },
                            if changed { theme::WARNING } else { theme::TEXT },
                        ),
                        None => ("??".into(), '?', theme::BYTES_FAILED),
                    };
                    paint(start + glyph * (3 * j) as f32, &hex, color, changed);
                    paint(ascii + glyph * j as f32, &c.to_string(), color, changed);
                }
                if v.frame == 0
                    && let Some(byte) = page.bytes[offset]
                    && v.tools
                        .regions
                        .iter()
                        .any(|r| r.base <= addr && addr < r.end && r.permissions == "rw-p")
                {
                    ui.interact(
                        rect,
                        ui.scope_id().with(("memory-edit", addr)),
                        egui::Sense::click(),
                    )
                    .context_menu(|ui| {
                        if ui.button("Edit bytes at row start…").clicked() {
                            self.destination = format!("{addr:#x}");
                            self.value = format!("{byte:02X}");
                            self.tab = Tab::Edits;
                            ui.close();
                        }
                    });
                }
                None
            },
        );
    }
}

// A narrow pane can still fit both addresses when the debugger has padded
// a 64-bit value with leading zeros. Preserve the exact strings on hover.
fn compact_hex(value: &str) -> std::borrow::Cow<'_, str> {
    if value.len() > 10
        && value.starts_with("0x")
        && let Some(n) = address(value)
    {
        return format!("{n:08X}").into();
    }
    value.into()
}

fn value_row(
    ui: &mut Ui,
    rect: egui::Rect,
    name: &str,
    value: &str,
    before: Option<&str>,
    color: egui::Color32,
) -> egui::Response {
    let response = theme::row_response(ui, ui.scope_id().with(name), rect, false, false);
    let p = ui.painter();
    let font = egui::FontId::monospace(12.);
    let end = rect.right_center() - egui::vec2(11., 0.);
    let value_rect = p.with_clip_rect(rect.with_min_x(rect.left() + 54.)).text(
        end,
        egui::Align2::RIGHT_CENTER,
        compact_hex(value),
        font.clone(),
        if before.is_some() {
            theme::WARNING
        } else {
            theme::TEXT
        },
    );
    let mut boundary = value_rect.left() - 6.;
    if let Some(old) = before {
        p.circle_filled(rect.left_center() + egui::vec2(6., 0.), 1.7, theme::ACCENT);
        let label = format!("{} →", compact_hex(old));
        if boundary - rect.left() > 52. + theme::glyph_width(ui) * label.chars().count() as f32 {
            boundary = p
                .text(
                    egui::pos2(boundary, end.y),
                    egui::Align2::RIGHT_CENTER,
                    label,
                    font.clone(),
                    theme::MUTED,
                )
                .left()
                - 5.;
        }
    }
    p.with_clip_rect(rect.with_max_x(boundary.max(rect.left() + 51.)))
        .text(
            rect.left_center() + egui::vec2(13., 0.),
            egui::Align2::LEFT_CENTER,
            name,
            font,
            color,
        );
    response.on_hover_text(if let Some(old) = before {
        format!("{name}   {old} → {value}")
    } else {
        format!("{name}   {value}")
    })
}
