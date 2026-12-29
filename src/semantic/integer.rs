//! Integer display is permitted only for a complete numeric print mark
//! that agrees with the value and width of the engine constant.
use super::SemanticInfo;
use serde::{Deserialize, Serialize};

pub const MAX_INTEGERS: usize = 8192;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct IntegerToken {
    pub start: usize,
    pub end: usize,
    pub value: u64,
    pub bytes: u8,
}

impl IntegerToken {
    pub(crate) fn valid_span(self, text: &str) -> bool {
        let continuation =
            |b: &u8| !b.is_ascii() || b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_');
        text.get(self.start..self.end)
            .is_some_and(|s| self.matches(s))
            && !text.as_bytes()[..self.start]
                .last()
                .is_some_and(continuation)
            && !text.as_bytes().get(self.end).is_some_and(continuation)
    }

    pub(crate) fn signed(self) -> i64 {
        let shift = 64 - u32::from(self.bytes) * 8;
        ((self.value << shift) as i64) >> shift
    }

    pub(crate) fn matches(self, printed: &str) -> bool {
        if !matches!(self.bytes, 1 | 2 | 4 | 8) || printed.len() > 70 || !printed.is_ascii() {
            return false;
        }
        let mask = u64::MAX >> (64 - u32::from(self.bytes) * 8);
        if self.value > mask {
            return false;
        }
        let digits = printed.trim_end_matches(['u', 'U', 'l', 'L']);
        if !matches!(
            &printed[digits.len()..],
            "" | "U" | "L" | "LL" | "UL" | "ULL" | "u" | "l" | "ll" | "ul" | "ull"
        ) {
            return false;
        }
        let (negative, digits) = digits
            .strip_prefix('-')
            .map_or((false, digits), |s| (true, s));
        let (base, digits) = if let Some(hex) = digits.strip_prefix("0x") {
            (16, hex)
        } else if let Some(binary) = digits.strip_prefix("0b") {
            (2, binary)
        } else if digits.starts_with('0') {
            (8, digits)
        } else {
            (10, digits)
        };
        if !digits.as_bytes().first().is_some_and(u8::is_ascii_hexdigit) {
            return false;
        }
        let Ok(magnitude) = u64::from_str_radix(digits, base) else {
            return false;
        };
        if negative {
            self.signed() < 0 && self.signed().unsigned_abs() == magnitude
        } else {
            magnitude == self.value
        }
    }
}

impl SemanticInfo {
    pub fn integer_at(&self, byte: usize) -> Option<IntegerToken> {
        self.integers
            .get(self.integers.partition_point(|t| t.end <= byte))
            .copied()
            .filter(|t| t.start <= byte && byte < t.end)
    }

    pub(super) fn validate_integers(&self, text: &str) -> Result<(), String> {
        let mut previous = 0;
        let mut tokens = self.tokens.iter().peekable();
        let mut globals = self.globals.iter().peekable();
        for &integer in &self.integers {
            let IntegerToken { start, end, .. } = integer;
            while tokens.peek().is_some_and(|t| t.end <= start) {
                tokens.next();
            }
            while globals.peek().is_some_and(|t| t.end <= start) {
                globals.next();
            }
            if start < previous
                || start >= end
                || !integer.valid_span(text)
                || tokens.peek().is_some_and(|t| t.start < end)
                || globals.peek().is_some_and(|t| t.start < end)
            {
                return Err("Invalid, mismatched or overlapping integer print mark".into());
            }
            previous = end;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::semantic::{SemanticToken, TokenKind};

    #[test]
    fn validate_width_signed_minimum_ranges_and_non_numeric_fragments() {
        let one = IntegerToken {
            start: 0,
            end: 3,
            value: 255,
            bytes: 1,
        };
        for value in ["-1", "255", "0xffU", "0377", "0b11111111"] {
            assert!(one.matches(value), "{value}");
        }
        for value in [
            "0xfffoo", "false", "+255", "-257", "256", "255.0", "255e0", "0xFFUU", "'ÿ'",
        ] {
            assert!(!one.matches(value), "{value}");
        }
        let min = IntegerToken {
            bytes: 8,
            value: 1 << 63,
            ..one
        };
        assert!(min.matches("-9223372036854775808LL"));
        for bytes in [0, 3, 9, 255] {
            assert!(!IntegerToken { bytes, ..one }.matches("-1"));
        }
        let mut info = SemanticInfo {
            integers: vec![one],
            ..Default::default()
        };
        info.validate_integers("255;").unwrap();
        assert_eq!(info.integer_at(2), Some(one));
        assert!(info.integer_at(3).is_none());
        assert!(info.validate_integers("25é;").is_err());
        assert!(info.validate_integers("2550").is_err());
        assert!(info.validate_integers("255α").is_err());
        assert!(
            !IntegerToken {
                start: 2,
                end: 5,
                ..one
            }
            .valid_span("α255")
        );
        assert!(info.validate_integers("255.0").is_err());
        info.integers.push(one);
        assert!(info.validate_integers("255;").is_err());
        info.integers.pop();
        info.tokens.push(SemanticToken {
            start: 2,
            end: 3,
            kind: TokenKind::Local { local: None },
        });
        assert!(info.validate_integers("255;").is_err());
    }

    #[test]
    fn integer_metadata_has_a_decode_limit_and_defaults_to_empty() {
        let old: SemanticInfo = serde_json::from_str("{}").unwrap();
        assert!(old.integers.is_empty());
        let excessive = SemanticInfo {
            integers: vec![
                IntegerToken {
                    start: 0,
                    end: 1,
                    value: 1,
                    bytes: 1
                };
                MAX_INTEGERS + 1
            ],
            ..Default::default()
        };
        assert!(
            serde_json::from_slice::<SemanticInfo>(&serde_json::to_vec(&excessive).unwrap())
                .is_err()
        );
    }
}
