//! Apply colors to visible glyphs only. Cache keys, engine text, token ranges,
//! selection backgrounds and variable underlines remain unchanged.
use super::*;
use serde::{Deserialize, Serialize};

const BASE: [Color32; 7] = [
    TEXT,
    SYNTAX_KEYWORD,
    SYNTAX_TYPE,
    SYNTAX_FUNCTION,
    SYNTAX_VARIABLE,
    SYNTAX_CONSTANT,
    SYNTAX_COMMENT,
];
const LABELS: [&str; 7] = [
    "Text",
    "Keyword / mnemonic",
    "Type",
    "Function",
    "Variable",
    "Constant",
    "Comment",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Appearance {
    pub zoom: u16,
    pub previews: bool,
    pub breadcrumbs: bool,
    colors: [[u8; 3]; 7],
}

impl Default for Appearance {
    fn default() -> Self {
        Self {
            zoom: 100,
            previews: true,
            breadcrumbs: true,
            colors: BASE.map(|c| [c.r(), c.g(), c.b()]),
        }
    }
}

impl Appearance {
    pub fn validate(&self) -> Result<(), String> {
        if !(75..=200).contains(&self.zoom) {
            return Err("Desktop scale must be between 75% and 200%".into());
        }
        Ok(())
    }

    pub fn install(self, ctx: &egui::Context) {
        ctx.data_mut(|d| d.insert_temp(egui::Id::unique("syntax-palette"), self));
    }

    pub fn get(ui: &Ui) -> Self {
        ui.ctx()
            .data(|d| d.get_temp(egui::Id::unique("syntax-palette")))
            .unwrap_or_default()
    }

    pub fn color(self, base: Color32) -> Color32 {
        let Some(index) = BASE.iter().position(|&old| old == base) else {
            return base;
        };
        let [r, g, b] = self.colors[index];
        Color32::from_rgb(r, g, b)
    }

    pub fn tint(&self, job: &mut egui::text::LayoutJob) {
        if self.colors != Self::default().colors {
            for section in &mut job.sections {
                section.format.color = self.color(section.format.color);
            }
        }
    }

    pub fn editor(&mut self, ui: &mut Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.label("Desktop scale");
            ui.add(
                egui::Slider::new(&mut self.zoom, 75..=200)
                    .suffix("%")
                    .step_by(5.0),
            );
        });
        ui.checkbox(
            &mut self.previews,
            "Show function, variable and reference previews",
        );
        ui.checkbox(&mut self.breadcrumbs, "Show navigation breadcrumbs");
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            ui.strong("Syntax colors");
            if ui.button("Carbon").clicked() {
                self.colors = Self::default().colors;
            }
            if ui.button("High contrast").clicked() {
                self.colors = [
                    [255, 255, 255],
                    [255, 171, 247],
                    [255, 222, 112],
                    [122, 213, 255],
                    [255, 160, 128],
                    [199, 178, 255],
                    [161, 222, 177],
                ];
            }
            if ui.button("Ocean").clicked() {
                self.colors = [
                    [222, 236, 247],
                    [116, 214, 223],
                    [153, 186, 255],
                    [118, 221, 176],
                    [239, 183, 205],
                    [241, 205, 144],
                    [145, 172, 191],
                ];
            }
        });
        egui::Grid::new("syntax-edit")
            .num_columns(3)
            .show(ui, |ui| {
                for (label, color) in LABELS.into_iter().zip(&mut self.colors) {
                    ui.label(label);
                    ui.color_edit_button_srgb(color).on_hover_text(label);
                    let [r, g, b] = *color;
                    ui.monospace(format!("#{r:02X}{g:02X}{b:02X}"));
                    ui.end_row();
                }
            });
        egui::Frame::new()
            .fill(VIEW)
            .inner_margin(8.)
            .show(ui, |ui| {
                let mut job = egui::text::LayoutJob::default();
                for (text, color) in [
                    ("int ", 2),
                    ("count", 3),
                    (" = ", 0),
                    ("limit", 4),
                    (" + ", 0),
                    ("1", 5),
                    (";  ", 0),
                    ("// preview\n", 6),
                    ("return ", 1),
                    ("count", 4),
                    (";", 0),
                ] {
                    job.append(text, 0., mono_format(self.color(BASE[color])));
                }
                ui.label(job);
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_syntax_preserves_unicode_selection_and_underline() {
        let source = "return café;";
        let code = crate::highlight::HighlightedCode::new(source);
        let selected = 0..6;
        let mut job = code.selected_line_job(
            source,
            0..source.len(),
            13.,
            std::slice::from_ref(&selected),
        );
        crate::highlight::HighlightedCode::overlay_uses(
            &mut job,
            0..source.len(),
            std::slice::from_ref(&selected),
        );
        let mut preset = Appearance::default();
        preset.colors[1] = [30, 200, 80];
        preset.tint(&mut job);
        assert_eq!(job.text, source);
        let keyword = &job.sections[0].format;
        assert_eq!(keyword.color, Color32::from_rgb(30, 200, 80));
        assert_eq!(keyword.background, CURRENT_LINE);
        assert_eq!(keyword.underline.color, ACCENT);
    }
}
