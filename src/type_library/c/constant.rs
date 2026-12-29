//! Integer constant expressions for enum members, array bounds and bit
//! widths. Model 32/64-bit arithmetic, including unsigned promotion, without
//! evaluating arbitrary C. No calls, casts, initializers, sizeof or macros.
use super::{Parser, lex::identifier};

const MAX_EXPRESSION_DEPTH: usize = 24;

#[derive(Clone, Copy, Debug)]
pub(super) struct Integer {
    pub value: i128,
    bits: u32,
    unsigned: bool,
}

impl Integer {
    fn fits(value: i128, bits: u32, unsigned: bool) -> bool {
        if unsigned {
            (0..1_i128 << bits).contains(&value)
        } else {
            let half = 1_i128 << (bits - 1);
            (-half..half).contains(&value)
        }
    }

    pub fn enumerator(value: i128) -> Self {
        for (bits, unsigned) in [(32, false), (32, true), (64, false), (64, true)] {
            if Self::fits(value, bits, unsigned) {
                return Self {
                    value,
                    bits,
                    unsigned,
                };
            }
        }
        unreachable!("checked enumerator range")
    }

    /// Fixed-base enum constants retain the declared type. Every integer
    /// narrower than int promotes to signed int on the supported ABIs.
    pub(super) fn fixed(value: i128, size: u8, signed: bool) -> Result<Self, String> {
        let bits = u32::from(size) * 8;
        if !Self::fits(value, bits, !signed) {
            return Err("An enumerator does not fit its integer base".into());
        }
        Ok(Self {
            value,
            bits: bits.max(32),
            unsigned: bits >= 32 && !signed,
        })
    }

    fn literal(s: &str, long_bits: u32) -> Result<Self, String> {
        Self::parse_literal(s, long_bits, 32)
    }

    pub(super) fn preprocessor(s: &str) -> Result<Self, String> {
        Self::parse_literal(s, 64, 64)
    }

    pub(super) fn truth(value: bool) -> Self {
        Self {
            value: i128::from(value),
            bits: 64,
            unsigned: false,
        }
    }

    fn parse_literal(s: &str, long_bits: u32, int_bits: u32) -> Result<Self, String> {
        if s.starts_with('\'') {
            return Ok(Self {
                value: s.as_bytes()[1] as i128,
                bits: int_bits,
                unsigned: false,
            });
        }
        let digits = s.trim_end_matches(['U', 'u', 'L', 'l']);
        let suffix = s[digits.len()..].to_ascii_lowercase();
        if !matches!(
            suffix.as_str(),
            "" | "u" | "l" | "ul" | "lu" | "ll" | "ull" | "llu"
        ) {
            return Err("Invalid integer suffix".into());
        }
        let (radix, number) = if digits.starts_with("0x") || digits.starts_with("0X") {
            (16, &digits[2..])
        } else if digits.starts_with("0b") || digits.starts_with("0B") {
            (2, &digits[2..])
        } else if digits.starts_with('0') {
            (8, digits)
        } else {
            (10, digits)
        };
        let value = u64::from_str_radix(number, radix)
            .map_err(|_| format!("Invalid or overflowing integer literal {s}"))?
            as i128;
        let unsigned = suffix.contains('u');
        let minimum = if suffix.contains("ll") {
            64
        } else if suffix.contains('l') {
            long_bits
        } else {
            int_bits
        };
        for bits in [32, 64] {
            if bits < minimum {
                continue;
            }
            if !unsigned && Self::fits(value, bits, false) {
                return Ok(Self {
                    value,
                    bits,
                    unsigned: false,
                });
            }
            if (unsigned || radix != 10) && Self::fits(value, bits, true) {
                return Ok(Self {
                    value,
                    bits,
                    unsigned: true,
                });
            }
        }
        Err(
            "Decimal constant exceeds signed 64 bits. Use a ULL suffix for an unsigned value."
                .into(),
        )
    }

    pub(super) fn cast(self, value: i128) -> Result<Self, String> {
        let value = if self.unsigned {
            value.rem_euclid(1_i128 << self.bits)
        } else if Self::fits(value, self.bits, false) {
            value
        } else {
            return Err("Signed integer overflow in constant expression".into());
        };
        Ok(Self { value, ..self })
    }

    /// The usual arithmetic conversions also apply to the two alternatives
    /// in an integer conditional, including the unevaluated alternative.
    pub(super) fn common(self, rhs: Self) -> Self {
        let bits = self.bits.max(rhs.bits);
        let unsigned = (self.bits == bits && self.unsigned) || (rhs.bits == bits && rhs.unsigned);
        Self {
            value: 0,
            bits,
            unsigned,
        }
    }

    pub(super) fn binary(self, op: &str, rhs: Self) -> Result<Self, String> {
        if matches!(op, "<<" | ">>") {
            if !(0..self.bits as i128).contains(&rhs.value) || self.value < 0 {
                return Err(
                    "Invalid or implementation-dependent shift in constant expression".into(),
                );
            }
            return self.cast(if op == "<<" {
                self.value << rhs.value
            } else {
                self.value >> rhs.value
            });
        }
        let common = self.common(rhs);
        let Self { bits, unsigned, .. } = common;
        let a = common.cast(self.value)?.value;
        let b = common.cast(rhs.value)?.value;
        let result = match op {
            "==" => return Ok(Self::truth(a == b)),
            "!=" => return Ok(Self::truth(a != b)),
            ">" => return Ok(Self::truth(a > b)),
            ">=" => return Ok(Self::truth(a >= b)),
            "<" => return Ok(Self::truth(a < b)),
            "<=" => return Ok(Self::truth(a <= b)),
            "+" => a + b,
            "-" => a - b,
            "*" if unsigned => (a as u64).wrapping_mul(b as u64) as i128,
            "*" => a * b,
            "/" | "%" if b == 0 => return Err("Division by zero in constant expression".into()),
            "/" | "%" if !unsigned && b == -1 && a == -(1_i128 << (bits - 1)) => {
                return Err("Signed division overflow in constant expression".into());
            }
            "/" => a / b,
            "%" => a % b,
            "|" => a | b,
            "&" => a & b,
            "^" => a ^ b,
            _ => unreachable!("supported operator"),
        };
        common.cast(result)
    }
}

impl Parser<'_> {
    pub(super) fn constant(&mut self) -> Result<i128, String> {
        Ok(self.expression(0, 0)?.value)
    }

    fn expression(&mut self, minimum: u8, depth: usize) -> Result<Integer, String> {
        if depth >= MAX_EXPRESSION_DEPTH {
            return Err(self.error("Integer expression is nested too deeply"));
        }
        let start = self.token();
        let mut left = match start.text {
            "(" => {
                self.advance();
                let x = self.expression(0, depth + 1)?;
                self.expect(")")?;
                x
            }
            "-" | "+" | "~" => {
                self.advance();
                let v = self.expression(7, depth + 1)?;
                v.cast(match start.text {
                    "-" => -v.value,
                    "~" => !v.value,
                    _ => v.value,
                })
                .map_err(|e| self.at(start.site, &e))?
            }
            s if s.starts_with('\'') || s.as_bytes().first().is_some_and(u8::is_ascii_digit) => {
                self.advance();
                Integer::literal(s, self.abi.organization().long_size() * 8)
                    .map_err(|e| self.at(start.site, &e))?
            }
            s if identifier(s) => {
                let value = self.constants.get(s).copied().ok_or_else(|| self.error(&format!(
                    "Unknown constant {s}. Use an earlier enumerator or an integer literal. Macros and sizeof are not evaluated."
                )))?;
                self.advance();
                value
            }
            _ => return Err(self.error("Expected an integer constant expression")),
        };
        loop {
            let op = self.token();
            let precedence = match op.text {
                "|" => 1,
                "^" => 2,
                "&" => 3,
                "<<" | ">>" => 4,
                "+" | "-" => 5,
                "*" | "/" | "%" => 6,
                _ => break,
            };
            if precedence < minimum {
                break;
            }
            self.advance();
            let right = self.expression(precedence + 1, depth + 1)?;
            left = left
                .binary(op.text, right)
                .map_err(|e| self.at(op.site, &e))?;
        }
        Ok(left)
    }
}
