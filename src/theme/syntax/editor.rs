//! The draft stays local until Apply and save. Named themes change syntax
//! colors only. Zoom and navigation preferences belong to the desktop.
use super::*;

const MAX_THEMES: usize = 8;
const MAX_NAME: usize = 40;
const BUILT_INS: [&str; 3] = ["Carbon", "High contrast", "Ocean"];
type Colors = [[u8; 3]; 7];

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NamedTheme {
    name: String,
    colors: Colors,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct Themes(
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_THEMES>")] Vec<NamedTheme>,
);

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name == name.trim()
        && name.chars().count() <= MAX_NAME
        && name
            .chars()
            .all(|c| crate::annotation_display::display_char(c) == c)
        && !BUILT_INS.iter().any(|base| base.eq_ignore_ascii_case(name))
}

impl Themes {
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.0.len() > MAX_THEMES
            || self.0.iter().enumerate().any(|(i, t)| {
                !valid_name(&t.name)
                    || self.0[..i]
                        .iter()
                        .any(|a| a.name.eq_ignore_ascii_case(&t.name))
            })
        {
            return Err("Invalid or duplicate syntax theme".into());
        }
        Ok(())
    }

    fn save(&mut self, name: &str, colors: Colors) -> Result<(), String> {
        if !valid_name(name) {
            return Err(
                "Use 1–40 visible characters without outer spaces or a built-in theme name.".into(),
            );
        }
        if let Some(t) = self
            .0
            .iter_mut()
            .find(|t| t.name.eq_ignore_ascii_case(name))
        {
            t.colors = colors;
        } else if self.0.len() < MAX_THEMES {
            self.0.push(NamedTheme {
                name: name.into(),
                colors,
            });
        } else {
            return Err("Remove a theme before adding a ninth.".into());
        }
        Ok(())
    }
}

fn format_rgb([r, g, b]: [u8; 3]) -> String {
    format!("#{r:02X}{g:02X}{b:02X}")
}

fn parse_rgb(text: &str) -> Option<[u8; 3]> {
    let hex = text.strip_prefix('#').unwrap_or(text);
    if hex.len() != 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let [_, r, g, b] = u32::from_str_radix(hex, 16).ok()?.to_be_bytes();
    Some([r, g, b])
}

pub(crate) struct AppearanceEditor {
    pub current: Appearance,
    pub themes: Themes,
    fields: [String; 7],
    name: String,
    error: Option<String>,
}

impl AppearanceEditor {
    pub(crate) fn new(current: Appearance, themes: Themes) -> Self {
        Self {
            current,
            themes,
            fields: current.colors.map(format_rgb),
            name: String::new(),
            error: None,
        }
    }

    fn choose(&mut self, colors: Colors) {
        self.current.colors = colors;
        self.fields = colors.map(format_rgb);
        self.name.clear();
        self.error = None;
    }

    pub(crate) fn defaults(&mut self) {
        self.current = Appearance::default();
        self.choose(self.current.colors);
    }

    pub(crate) fn valid(&self) -> bool {
        self.fields.iter().all(|field| parse_rgb(field).is_some())
    }

    fn saved(&mut self, ui: &mut Ui) {
        let mut choose = None;
        let mut remove = None;
        for (i, theme) in self.themes.0.iter().enumerate() {
            ui.push_id(i, |ui| {
                ui.horizontal(|ui| {
                    if ui
                        .small_button("Remove")
                        .on_hover_text(format!("Remove {}", theme.name))
                        .clicked()
                    {
                        remove = Some(i);
                    }
                    if ui
                        .add(
                            egui::Button::selectable(
                                theme.colors == self.current.colors,
                                &theme.name,
                            )
                            .truncate(),
                        )
                        .clicked()
                    {
                        choose = Some(i);
                    }
                });
            });
        }
        if let Some(i) = remove {
            self.themes.0.remove(i);
            self.name.clear();
            self.error = None;
        } else if let Some(i) = choose {
            self.choose(self.themes.0[i].colors);
            self.name.clone_from(&self.themes.0[i].name);
        }
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.name)
                    .hint_text("Theme name")
                    .char_limit(MAX_NAME)
                    .desired_width(180.),
            );
            let exists = self
                .themes
                .0
                .iter()
                .any(|t| t.name.eq_ignore_ascii_case(&self.name));
            if ui
                .add_enabled(
                    self.valid() && !self.name.is_empty(),
                    egui::Button::new(if exists { "Update theme" } else { "Add theme" }),
                )
                .clicked()
            {
                self.error = self.themes.save(&self.name, self.current.colors).err();
            }
        });
        if let Some(error) = &self.error {
            ui.colored_label(WARNING, error);
        }
    }

    pub(crate) fn show(&mut self, ui: &mut Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.label("Desktop scale");
            ui.add(
                egui::Slider::new(&mut self.current.zoom, 75..=200)
                    .suffix("%")
                    .step_by(5.0),
            );
        });
        ui.checkbox(
            &mut self.current.previews,
            "Show function, variable and reference previews",
        );
        ui.checkbox(&mut self.current.breadcrumbs, "Show navigation breadcrumbs");
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            ui.strong("Syntax colors");
            if ui.button(BUILT_INS[0]).clicked() {
                self.choose(Appearance::default().colors);
            }
            if ui.button(BUILT_INS[1]).clicked() {
                self.choose([
                    [255, 255, 255],
                    [255, 171, 247],
                    [255, 222, 112],
                    [122, 213, 255],
                    [255, 160, 128],
                    [199, 178, 255],
                    [161, 222, 177],
                ]);
            }
            if ui.button(BUILT_INS[2]).clicked() {
                self.choose([
                    [222, 236, 247],
                    [116, 214, 223],
                    [153, 186, 255],
                    [118, 221, 176],
                    [239, 183, 205],
                    [241, 205, 144],
                    [145, 172, 191],
                ]);
            }
        });
        self.saved(ui);
        egui::Grid::new("syntax-edit")
            .num_columns(3)
            .show(ui, |ui| {
                for (i, label) in LABELS.into_iter().enumerate() {
                    let caption = ui.label(label);
                    let rgb = &mut self.current.colors[i];
                    let field = &mut self.fields[i];
                    if ui
                        .color_edit_button_srgb(rgb)
                        .labelled_by(caption.id)
                        .on_hover_text(label)
                        .changed()
                    {
                        *field = format_rgb(*rgb);
                    }
                    let text = ui
                        .add(
                            egui::TextEdit::singleline(field)
                                .id_salt(("syntax-rgb", i))
                                .font(egui::TextStyle::Monospace)
                                .char_limit(7)
                                .desired_width(82.),
                        )
                        .labelled_by(caption.id);
                    if text.changed()
                        && let Some(next) = parse_rgb(field)
                    {
                        *rgb = next;
                    }
                    ui.end_row();
                }
            });
        if !self.valid() {
            ui.colored_label(
                WARNING,
                "Use six hexadecimal digits for each RGB color, such as #80CFB1.",
            );
        }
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
                    job.append(text, 0., mono_format(self.current.color(BASE[color])));
                }
                ui.label(job);
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn editing_named_colors_is_bounded_and_keeps_non_color_settings() {
        let mut draft = AppearanceEditor::new(Appearance::default(), Themes::default());
        draft.current.zoom = 135;
        draft.current.previews = false;
        let mut other = draft.current.colors;
        other[3] = parse_rgb("#8b0FBA").unwrap();
        assert_eq!(parse_rgb("8B0fba"), Some([139, 15, 186]));
        for bad in ["#fff", " 00000", "+abcde", "fféffa", "ff0a1100", "##3070B0"] {
            assert_eq!(parse_rgb(bad), None);
        }
        for bad in [
            "",
            " Abc",
            "CArbon",
            "Ocean",
            "high contrast",
            "ab\nc",
            "a\u{202e}b",
        ] {
            assert!(draft.themes.save(bad, other).is_err());
        }
        for i in 0..MAX_THEMES {
            draft.themes.save(&format!("Custom {i}"), other).unwrap();
        }
        assert!(draft.themes.save("ninth", other).is_err());
        draft.themes.save("CUSTOM 0", draft.current.colors).unwrap();
        let encoded = serde_json::to_vec(&draft.themes).unwrap();
        let saved: Themes = serde_json::from_slice(&encoded).unwrap();
        saved.validate().unwrap();
        assert_eq!(saved.0[0].colors, draft.current.colors);
        draft.choose(saved.0[1].colors);
        assert_eq!(draft.current.zoom, 135);
        assert!(!draft.current.previews);
        assert_eq!(draft.fields[3], "#8B0FBA");
        draft.fields[4] = "#001".into();
        assert!(!draft.valid());
        draft.defaults();
        assert!(draft.valid());
        assert_eq!(draft.themes.0.len(), MAX_THEMES);
        assert_eq!(draft.current, Appearance::default());
        let mut extra = serde_json::to_value(saved).unwrap();
        let first = extra[0].clone();
        extra.as_array_mut().unwrap().push(first);
        assert!(serde_json::from_value::<Themes>(extra).is_err());
    }
}
