//! Preserve incomplete numeric edits separately from the last valid model
//! value. In particular, typing "0x10" must never silently commit just the 0.
use crate::theme;
use eframe::egui::{TextEdit, TextStyle, Ui};
use std::ops::RangeInclusive;

const MAX_CHARS: usize = 32;

#[derive(Default)]
pub(super) struct NumberInput {
    text: Option<String>,
    pub(super) invalid: bool,
}

impl NumberInput {
    fn parse(text: &str, range: RangeInclusive<u32>) -> Option<u32> {
        if text.len() > MAX_CHARS {
            return None;
        }
        let text = text.trim();
        let hex = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"));
        let digits = hex.unwrap_or(text);
        if digits.starts_with('+') {
            return None;
        }
        let number = u32::from_str_radix(digits, if hex.is_some() { 16 } else { 10 }).ok()?;
        range.contains(&number).then_some(number)
    }

    pub(super) fn edit(
        &mut self,
        ui: &mut Ui,
        value: &mut u32,
        range: RangeInclusive<u32>,
        hex_display: bool,
        width: f32,
    ) -> bool {
        let text = self.text.get_or_insert_with(|| {
            if hex_display {
                format!("{value:#x}")
            } else {
                value.to_string()
            }
        });
        let input = ui
            .add(
                TextEdit::singleline(text)
                    .font(TextStyle::Monospace)
                    .text_color(if self.invalid {
                        theme::ERROR
                    } else {
                        theme::TEXT
                    })
                    .desired_width(width)
                    // Reserve one extra character to detect truncated pastes.
                    .char_limit(MAX_CHARS + 1),
            )
            .on_hover_text(format!(
                "{} to {} in decimal or 0x-prefixed hexadecimal.",
                range.start(),
                range.end()
            ));
        let was_invalid = self.invalid;
        if input.changed() || was_invalid {
            let parsed = Self::parse(text, range);
            self.invalid = parsed.is_none();
            if let Some(parsed) = parsed {
                *value = parsed;
            }
        }
        if !input.has_focus() && !self.invalid {
            self.text = None;
        }
        input.changed() || was_invalid != self.invalid
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::type_store::MAX_TYPE_SIZE;

    #[test]
    fn numbers_require_a_complete_in_range_value() {
        let parse = |s: &str| NumberInput::parse(s, 0..=MAX_TYPE_SIZE);
        assert_eq!(parse("010"), Some(10));
        assert_eq!(parse("0X1f"), Some(31));
        assert_eq!(parse("0"), Some(0));
        assert_eq!(NumberInput::parse("0", 1..=8), None);
        assert_eq!(NumberInput::parse("0x40", 1..=64), Some(64));
        assert_eq!(NumberInput::parse("8", 0..=7), None);
        for input in [
            "",
            "0x",
            "0x10g",
            "12x",
            "0x+2",
            "-1",
            "10.5",
            "0x100000000",
        ] {
            assert_eq!(parse(input), None, "{input}");
        }
        assert_eq!(parse(&(MAX_TYPE_SIZE + 1).to_string()), None);
        assert_eq!(parse(&"0".repeat(MAX_CHARS + 1)), None);
    }
}
