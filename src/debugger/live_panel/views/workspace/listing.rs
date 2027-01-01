use super::*;

impl Views {
    pub(super) fn disassembly(
        &mut self,
        ui: &mut Ui,
        view: &StopView,
        rip: u64,
        action: &mut Option<Inspect>,
    ) {
        let origin = view.listing.first().map(|r| r.address);
        let reset = self.origin != origin || self.selected.is_none();
        if reset {
            self.origin = origin;
            self.selected = origin;
        }
        if view.listing.is_empty() {
            ui.weak("No instructions available at this address.");
            return;
        }
        let digits = theme::address_digits(view.listing.last().unwrap().address);
        let glyph = theme::glyph_width(ui);
        let byte_column = if ui.available_width() > 550. {
            23
        } else if ui.available_width() > 360. {
            14
        } else {
            0
        };
        let op_x = 44. + (digits + byte_column + 3) as f32 * glyph;
        theme::rows::<()>(
            ui,
            "live-asm",
            view.listing.len(),
            25.,
            op_x + glyph
                * view
                    .listing
                    .iter()
                    .map(|i| i.text.len() + 7)
                    .max()
                    .unwrap_or(0) as f32,
            reset.then_some(0),
            |ui, i, rect| {
                let inst = &view.listing[i];
                let pc = inst.address;
                let current = pc == rip && view.frame == 0;
                let gutter = rect.with_max_x(rect.left() + 23.);
                let button = ui.interact(
                    gutter,
                    ui.scope_id().with(("point", i)),
                    egui::Sense::click(),
                );
                let row = ui.interact(
                    rect.with_min_x(gutter.right()),
                    ui.scope_id().with(("insn", i)),
                    egui::Sense::click(),
                );
                if row.clicked() || row.secondary_clicked() {
                    self.selected = Some(pc);
                }
                if button.clicked() {
                    *action = Some(toggle(view, pc));
                    self.selected = Some(pc);
                }
                row.context_menu(|ui| {
                    if ui
                        .add_enabled(pc != rip, egui::Button::new("Run to cursor"))
                        .clicked()
                    {
                        self.run_to = Some(pc);
                        ui.close();
                    }
                    if ui.button("Breakpoint options…").clicked() {
                        self.location = format!("{pc:#x}");
                        self.tab = Tab::Breakpoints;
                        ui.close();
                    }
                    if ui.button("Show in memory").clicked() {
                        *action = Some(Inspect::Memory(Some(pc)));
                        ui.close();
                    }
                    if static_link(ui) {
                        self.open_static = Some(pc);
                        ui.close();
                    }
                });
                let p = ui.painter();
                if current {
                    theme::paint_row_selection(ui, rect);
                } else if self.selected == Some(pc) || row.hovered() {
                    p.rect_filled(rect, 0, theme::HEADER);
                }
                if let Some(bp) = view
                    .breakpoints
                    .iter()
                    .find(|bp| bp.address == Some(pc) && !bp.rule.as_ref().is_some_and(watchpoint))
                {
                    if bp.enabled {
                        p.circle_filled(gutter.center(), 4.4, theme::ERROR);
                    } else {
                        p.circle_stroke(gutter.center(), 4.4, egui::Stroke::new(1.4, theme::ERROR));
                    }
                } else if button.hovered() {
                    p.circle_filled(gutter.center(), 4., theme::MUTED);
                }
                button.on_hover_text("Toggle breakpoint (F9)");
                let draw = |x, text: &str, color| {
                    p.text(
                        rect.left_center() + egui::vec2(x, 0.),
                        egui::Align2::LEFT_CENTER,
                        text,
                        egui::FontId::monospace(13.),
                        color,
                    );
                };
                if current {
                    draw(26., "→", theme::WARNING);
                }
                draw(
                    44.,
                    &format!("{pc:0digits$X}"),
                    if current { theme::WARNING } else { theme::BLUE },
                );
                if byte_column != 0 {
                    let mut shown = theme::listing_bytes(&inst.bytes).to_ascii_uppercase();
                    if shown.len() > byte_column {
                        shown.truncate(byte_column - 1);
                        shown.push('…');
                    }
                    draw(44. + glyph * (digits + 2) as f32, &shown, theme::MUTED);
                }
                let (op, args) = inst
                    .text
                    .split_once(char::is_whitespace)
                    .unwrap_or((&inst.text, ""));
                draw(op_x, op, theme::SYNTAX_KEYWORD);
                draw(
                    op_x + glyph * (op.len() + 1).max(7) as f32,
                    args.trim_start(),
                    theme::TEXT,
                );
                row.on_hover_ui(|ui| {
                    ui.monospace(format!("{pc:#x}  {:02X?}", inst.bytes));
                    ui.monospace(&inst.text);
                });
                None
            },
        );
    }
}
