//! Compact Help dialogs and the shared shortcut reference.
use crate::theme;
use eframe::egui::{self, RichText};

// These keys belong to the active listing or debugger, never to the global registry.
const LOCAL_SHORTCUTS: &[(&str, &str)] = &[
    ("Up / Down", "Listing: previous / next row"),
    ("PageUp / PageDown", "Listing: previous / next page"),
    (
        "Home / End",
        "Listing: ends of function, section or expanded data",
    ),
    ("Ctrl+Home / End", "Program listing: first / last row"),
    ("Enter", "Listing: follow target or toggle data expansion"),
];

const ABOUT_SCOPE: &str = "Experimental · x86 / x86-64 / AArch64 / RV32 and RV64 ELF";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HelpDialog {
    Shortcuts,
    About,
}

impl HelpDialog {
    /// Returns whether the dialog should stay open. Modal owns Escape/focus,
    /// just like the existing browser and analysis dialogs.
    pub fn show(self, context: &egui::Context, mut shortcuts: Vec<(String, &'static str)>) -> bool {
        shortcuts.extend(
            LOCAL_SHORTCUTS
                .iter()
                .map(|&(keys, action)| (keys.to_owned(), action)),
        );
        #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
        shortcuts.extend([
            ("F5 / F6".into(), "Debugger: resume / pause"),
            ("F9".into(), "Debugger: toggle breakpoint"),
            ("F10 / F11".into(), "Debugger: step over / step into"),
            ("Shift+F11".into(), "Debugger: step out"),
            ("Shift+F5".into(), "Debugger: end session"),
        ]);
        let modal = egui::Modal::new(egui::Id::unique("help-dialog")).show(context, |ui| {
            let (key_width, width) = match self {
                Self::Shortcuts => shortcut_dimensions(ui, &shortcuts),
                Self::About => (0.0, text_width(ui, ABOUT_SCOPE)),
            };
            ui.set_width(width);
            let mut close = false;
            ui.horizontal(|ui| {
                if self == Self::About {
                    theme::brand_mark(ui);
                }
                ui.heading(match self {
                    Self::Shortcuts => "Keyboard shortcuts",
                    Self::About => "About Ghidra Rust",
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    close = ui.button("×").on_hover_text("Close (Escape)").clicked();
                });
            });
            ui.separator();
            match self {
                Self::Shortcuts => {
                    egui::ScrollArea::vertical()
                        .max_height(context.content_rect().height() * 0.7)
                        .show(ui, |ui| shortcut_table(ui, key_width, &shortcuts));
                }
                Self::About => {
                    ui.label(concat!("Version ", env!("CARGO_PKG_VERSION")));
                    ui.label(ABOUT_SCOPE);
                    ui.collapsing("License and dependency notices", |ui| {
                        ui.set_max_width(680.0);
                        let text = include_str!(concat!(env!("OUT_DIR"), "/notices.txt"));
                        let lines = embedded_lines(text);
                        let height = ui.text_style_height(&egui::TextStyle::Monospace);
                        egui::ScrollArea::both().max_height(320.0).show_rows(
                            ui,
                            height,
                            lines.len(),
                            |ui, range| {
                                for line in &lines[range] {
                                    ui.monospace(*line);
                                }
                            },
                        );
                    });
                    ui.horizontal(|ui| {
                        ui.hyperlink_to(
                            "LICENSE",
                            "https://github.com/mahirriki1/ghidra-rust/blob/main/LICENSE",
                        );
                        ui.hyperlink_to(
                            "NOTICE",
                            "https://github.com/mahirriki1/ghidra-rust/blob/main/NOTICE",
                        )
                        .on_hover_text("Ghidra and third-party attribution");
                    });
                }
            }
            close
        });
        !(modal.inner || modal.should_close())
    }
}

fn text_width(ui: &egui::Ui, text: &str) -> f32 {
    egui::WidgetText::from(text)
        .into_galley(
            ui,
            Some(egui::TextWrapMode::Extend),
            f32::INFINITY,
            egui::TextStyle::Body,
        )
        .size()
        .x
}

fn shortcut_dimensions(ui: &egui::Ui, shortcuts: &[(String, &str)]) -> (f32, f32) {
    let padding = ui.spacing().button_padding.x * 2.0;
    let key_width = shortcuts
        .iter()
        .map(|(keys, _)| keys.len())
        .max()
        .unwrap_or_default() as f32
        * theme::glyph_width(ui)
        + padding;
    let action_width = shortcuts
        .iter()
        .map(|(_, action)| text_width(ui, action))
        .fold(0.0_f32, f32::max)
        + padding;
    (key_width, key_width + action_width)
}

fn shortcut_table(ui: &mut egui::Ui, key_width: f32, shortcuts: &[(String, &str)]) {
    let header = ui.scope(|ui| {
        theme::column_header(ui, &[("Shortcut", 0.0), ("Action", key_width)], 0.0);
    });
    header
        .response
        .on_hover_text("Inactive while typing, in dialogs, or during file operations.");
    let (body, _) = ui.allocate_exact_size(
        egui::vec2(
            ui.available_width(),
            theme::ROW_HEIGHT * shortcuts.len() as f32,
        ),
        egui::Sense::hover(),
    );
    for (index, (keys, action)) in shortcuts.iter().enumerate() {
        let row = egui::Rect::from_min_size(
            body.min + egui::vec2(0.0, index as f32 * theme::ROW_HEIGHT),
            egui::vec2(body.width(), theme::ROW_HEIGHT),
        );
        let (key_cell, action_cell) = row.split_left_right_at_x(row.left() + key_width);
        theme::cell_text(ui, key_cell, keys.as_str(), theme::TEXT);
        theme::cell_text(
            ui,
            action_cell,
            RichText::new(*action).text_style(egui::TextStyle::Body),
            theme::TEXT,
        );
    }
}

fn embedded_lines(text: &'static str) -> &'static Vec<&'static str> {
    static LINES: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
    LINES.get_or_init(|| text.lines().collect())
}
