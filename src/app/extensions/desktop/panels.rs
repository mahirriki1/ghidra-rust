//! First-party workspace views. Requests and result validation stay with the desktop.
use super::*;
use crate::decoder_ui::DecoderAction;

impl DesktopApp {
    pub(in crate::app) fn findcrypt_panel(&mut self, ui: &mut egui::Ui) {
        let context = ui.ctx().clone();
        let palette = self.preferences.appearance();
        let decode_enabled = self.action_enabled(Command::Decode);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(self.info.is_some(), egui::Button::new("Scan constants"))
                .clicked()
            {
                self.run_action(Command::FindCrypto, &context);
            }
            ui.weak(format!("{} candidates", self.crypto.len()))
                .on_hover_text("Constant matches do not prove algorithm use.");
        });
        let mut read = None;
        let glyph = theme::glyph_width(ui);
        let digits =
            theme::address_digits(self.crypto.iter().map(|hit| hit.address).max().unwrap_or(0));
        let widest = |text: fn(&CryptoMatch) -> &str, cap: usize| {
            self.crypto
                .iter()
                .map(|hit| text(hit).chars().count().min(cap))
                .max()
                .unwrap_or(0)
                .max(10) as f32
                + 2.0
        };
        let algorithm_x = (digits + 2) as f32 * glyph;
        let signature_x = algorithm_x + widest(|hit| &hit.algorithm, 32) * glyph;
        let size_x = signature_x + widest(|hit| &hit.signature, 64) * glyph;
        theme::column_header(
            ui,
            &[
                ("Address", 0.0),
                ("Algorithm", algorithm_x),
                ("Signature", signature_x),
                ("Bytes", size_x),
            ],
            0.0,
        );
        let selected = self.selected;
        theme::rows::<()>(
            ui,
            "crypto-list",
            self.crypto.len(),
            theme::ROW_HEIGHT,
            size_x + 10.0 * glyph,
            None,
            |ui, index, rect| {
                let hit = &self.crypto[index];
                let response = theme::row_response(
                    ui,
                    ui.scope_id().with(("crypto-row", index)),
                    rect,
                    selected == Some(hit.address),
                    false,
                )
                .on_hover_text(if decode_enabled {
                    "Click to load the matched bytes into Decode"
                } else {
                    "Show matched bytes in Hex"
                });
                let cell = |x: f32, width: f32| {
                    egui::Rect::from_x_y_ranges(
                        rect.left() + x..=rect.left() + x + width,
                        rect.y_range(),
                    )
                };
                theme::cell_text(
                    ui,
                    cell(0.0, algorithm_x),
                    RichText::new(format!("{:0digits$x}", hit.address)).monospace(),
                    theme::MUTED,
                );
                theme::cell_text(
                    ui,
                    cell(algorithm_x, signature_x - algorithm_x),
                    RichText::new(&hit.algorithm).monospace(),
                    palette.color(theme::SYNTAX_TYPE),
                );
                theme::cell_text(
                    ui,
                    cell(signature_x, size_x - signature_x),
                    RichText::new(&hit.signature).monospace(),
                    theme::TEXT,
                );
                theme::cell_text(
                    ui,
                    cell(size_x, 10.0 * glyph),
                    RichText::new(hit.length.to_string()).monospace(),
                    palette.color(theme::SYNTAX_CONSTANT),
                );
                if response.clicked() {
                    read = Some((hit.address, hit.length));
                }
                None
            },
        );
        if let Some((address, length)) = read {
            if decode_enabled {
                self.select_instruction(address);
                self.request(Request::Bytes { address, length }, &context);
            } else {
                self.navigate_hex_span(address, length as u64, &context);
            }
        }
    }

    pub(in crate::app) fn decode_panel(&mut self, ui: &mut egui::Ui) {
        let context = ui.ctx().clone();
        let action = ScrollArea::vertical()
            .id_salt("decoder-workspace-scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| self.decoder.show(ui))
            .inner;
        if let Some(action) = action {
            match action {
                DecoderAction::Read { address, length } => {
                    self.request(Request::Bytes { address, length }, &context)
                }
                DecoderAction::Annotate { annotation } => {
                    self.annotate_decoded(annotation);
                }
            }
        }
    }
}
