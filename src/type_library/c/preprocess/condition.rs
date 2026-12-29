//! #if expressions use the declaration reader's checked integer operations,
//! promoted to intmax_t/uintmax_t, plus short-circuiting logical operators.
use super::lex;
use crate::type_library::c::constant::Integer;

pub(super) fn test(tokens: &[String]) -> Result<bool, String> {
    let mut expr = Expression(tokens);
    let value = expr.parse(0, 0, true)?;
    if !expr.0.is_empty() {
        return Err("Unsupported trailing tokens in #if".into());
    }
    Ok(value.value != 0)
}

struct Expression<'a>(&'a [String]);
impl<'a> Expression<'a> {
    fn next(&mut self) -> Result<&'a str, String> {
        let (word, rest) = self.0.split_first().ok_or("Missing operand in #if")?;
        self.0 = rest;
        Ok(word.as_str())
    }

    fn parse(&mut self, min: u8, depth: usize, evaluate: bool) -> Result<Integer, String> {
        if depth > 32 {
            return Err("Preprocessor expression is nested too deeply".into());
        }
        let mut lhs = match self.next()? {
            "(" => {
                let v = self.parse(0, depth + 1, evaluate)?;
                if self.next()? != ")" {
                    return Err("Missing ')' in #if".into());
                }
                v
            }
            op @ ("+" | "-" | "!" | "~") => {
                let v = self.parse(11, depth + 1, evaluate)?;
                match op {
                    "!" => Integer::truth(v.value == 0),
                    "-" if evaluate => v.cast(-v.value)?,
                    "~" if evaluate => v.cast(!v.value)?,
                    _ => v,
                }
            }
            "defined" => return Err("Macro-generated defined operators are unsupported".into()),
            word if lex::identifier(word) => Integer::truth(false),
            word if word.starts_with('\'') || word.as_bytes()[0].is_ascii_digit() => {
                Integer::preprocessor(word)?
            }
            _ => return Err("Expected an integer constant expression in #if".into()),
        };
        while let Some(op) = self.0.first().map(String::as_str) {
            let precedence = match op {
                "||" => 1,
                "&&" => 2,
                "|" => 3,
                "^" => 4,
                "&" => 5,
                "==" | "!=" => 6,
                "<" | ">" | "<=" | ">=" => 7,
                "<<" | ">>" => 8,
                "+" | "-" => 9,
                "*" | "/" | "%" => 10,
                _ => break,
            };
            if precedence < min {
                break;
            }
            self.next()?;
            let skip = (op == "&&" && lhs.value == 0) || (op == "||" && lhs.value != 0);
            let rhs = self.parse(precedence + 1, depth + 1, evaluate && !skip)?;
            lhs = match op {
                "&&" => Integer::truth(lhs.value != 0 && rhs.value != 0),
                "||" => Integer::truth(lhs.value != 0 || rhs.value != 0),
                _ if evaluate => lhs.binary(op, rhs)?,
                // A skipped operand still has a type. Do not evaluate
                // division, overflow or shifts to determine that type.
                "==" | "!=" | "<" | ">" | "<=" | ">=" => Integer::truth(false),
                "<<" | ">>" => lhs,
                _ => lhs.common(rhs),
            };
        }
        if min == 0 && self.0.first().is_some_and(|op| op == "?") {
            self.next()?;
            let yes = self.parse(0, depth + 1, evaluate && lhs.value != 0)?;
            if self.next()? != ":" {
                return Err("Missing ':' in #if conditional".into());
            }
            let no = self.parse(0, depth + 1, evaluate && lhs.value == 0)?;
            let common = yes.common(no);
            lhs = if evaluate {
                common.cast(if lhs.value != 0 { yes.value } else { no.value })?
            } else {
                common
            };
        }
        Ok(lhs)
    }
}
