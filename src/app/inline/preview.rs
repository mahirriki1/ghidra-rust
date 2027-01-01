//! Deliberately small markup grammar. No HTML, resource loads or external URLs.
use super::{Color, RichText, Ui, rgb};
use crate::model::BinaryInfo;

pub(super) fn verified(token: &str, info: &BinaryInfo) -> Option<u64> {
    let digits = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))?;
    if digits.is_empty() || digits.len() > 16 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let address = u64::from_str_radix(digits, 16).ok()?;
    let i = info
        .sections
        .partition_point(|s| s.address <= address)
        .checked_sub(1)?;
    let section = &info.sections[i];
    (address - section.address < section.size).then_some(address)
}

pub(super) fn show(
    ui: &mut Ui,
    text: &str,
    info: Option<&BinaryInfo>,
    color: Color,
) -> Option<u64> {
    let mut jump = None;
    let mut remaining = 512usize;
    let mut bold = false;
    let mut code = false;
    let color = color.map_or(ui.visuals().text_color(), rgb);
    if text.is_empty() {
        ui.weak("Nothing to preview");
    }
    for line in text.lines() {
        if remaining == 0 {
            ui.weak("Preview truncated");
            break;
        }
        remaining -= 1;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 0.;
            ui.set_min_height(ui.text_style_height(&eframe::egui::TextStyle::Body));
            let mut rest = line;
            while !rest.is_empty() && remaining > 0 {
                remaining -= 1;
                if let Some(tail) = rest.strip_prefix('`') {
                    code = !code;
                    rest = tail;
                    continue;
                }
                if !code && let Some(tail) = rest.strip_prefix("**") {
                    bold = !bold;
                    rest = tail;
                    continue;
                }
                let word = |ch: char| ch.is_alphanumeric() || ch == '_';
                let first = rest.chars().next().unwrap();
                let end = if word(first) {
                    rest.find(|c| !word(c)).unwrap_or(rest.len())
                } else {
                    first.len_utf8()
                };
                let token = &rest[..end];
                rest = &rest[end..];
                if !code && let Some(address) = info.and_then(|info| verified(token, info)) {
                    if ui.link(token).clicked() {
                        jump = Some(address);
                    }
                } else {
                    let clean = token
                        .chars()
                        .map(crate::annotation_display::display_char)
                        .collect::<String>();
                    let mut label = RichText::new(clean).color(color);
                    if code {
                        label = label.code();
                    } else if bold {
                        label = label.strong();
                    }
                    ui.label(label);
                }
            }
            if !rest.is_empty() {
                ui.weak("… Preview truncated");
            }
        });
    }
    jump
}
