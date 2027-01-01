//! Apply colors to visible glyphs only. Cache keys, engine text, token ranges,
//! selection backgrounds and variable underlines remain unchanged.
use super::*;
use serde::{Deserialize, Serialize};

mod editor;
pub(crate) use editor::{AppearanceEditor, Themes};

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
        ctx.data_mut(|d| {
            let key = egui::Id::unique("syntax-palette");
            if d.get_temp::<Self>(key) != Some(self) {
                d.insert_temp(key, self);
            }
        });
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
