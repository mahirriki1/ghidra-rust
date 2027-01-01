//! Restricted macro tokenization and substitution. Keep token boundaries
//! across expansion. Never rescan expanded text for directives or comments.
use super::{Abi, condition, identifier};
use crate::type_library::c::{MAX_HEADER_BYTES, MAX_TOKEN_BYTES, MAX_TOKENS};
use std::collections::BTreeMap;

const MAX_MACROS: usize = 2048;
const MAX_BODY: usize = 256;
const MAX_ARGS: usize = 32;
const MAX_RESCAN: usize = 24;

pub(super) struct Work {
    tokens: usize,
    bytes: usize,
}
impl Default for Work {
    fn default() -> Self {
        Self {
            tokens: MAX_TOKENS * 4,
            bytes: MAX_HEADER_BYTES * 4,
        }
    }
}
impl Work {
    fn copy(&mut self, text: &str) -> Result<String, String> {
        const LIMIT: &str = "Macro expansion exceeds the batch work limit";
        self.tokens = self.tokens.checked_sub(1).ok_or(LIMIT)?;
        self.bytes = self.bytes.checked_sub(text.len()).ok_or(LIMIT)?;
        Ok(text.to_owned())
    }

    fn words(&mut self, mut line: &str) -> Result<Vec<String>, String> {
        let mut words = Vec::new();
        while !line.is_empty() {
            let c = line.as_bytes()[0];
            if c.is_ascii_whitespace() {
                line = line.trim_ascii_start();
                continue;
            }
            let n = if c.is_ascii_alphanumeric() || c == b'_' {
                split_name(line).0.len()
            } else if line.starts_with("...")
                || (c == b'\''
                    && line.as_bytes().get(2) == Some(&b'\'')
                    && line.as_bytes()[1].is_ascii_graphic()
                    && line.as_bytes()[1] != b'\\')
            {
                3
            } else if ["<<", ">>", "&&", "||", "<=", ">=", "==", "!=", "++", "--"]
                .iter()
                .any(|op| line.starts_with(op))
            {
                2
            } else if b"{}()[];,=?:*+-/%|&^~<>!".contains(&c) {
                1
            } else {
                return Err("Unsupported preprocessing token. Strings, token pasting and stringification are unavailable".into());
            };
            if n > MAX_TOKEN_BYTES {
                return Err("Preprocessor identifier or literal is too long".into());
            }
            let (word, rest) = line.split_at(n);
            if matches!(
                word,
                "_Pragma" | "__pragma" | "__has_include" | "__has_include_next"
            ) {
                return Err("Compiler directives and include probes are unsupported".into());
            }
            words.push(self.copy(word)?);
            line = rest;
        }
        Ok(words)
    }
}

pub(super) fn split_name(s: &str) -> (&str, &str) {
    let n = s
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    s.split_at(n)
}

pub(super) fn strip_comments(text: &str, block: &mut bool) -> Result<String, &'static str> {
    let mut out = String::new();
    let mut text = text;
    while !text.is_empty() {
        if *block {
            let Some((_, tail)) = text.split_once("*/") else {
                break;
            };
            *block = false;
            text = tail;
        } else if text.starts_with("//") {
            break;
        } else if let Some(tail) = text.strip_prefix("/*") {
            *block = true;
            text = tail;
            out.push(' ');
        } else if let Some(quote @ ('"' | '\'')) = text.chars().next() {
            let mut chars = text[1..].chars();
            loop {
                match chars.next() {
                    Some('\\') if chars.next().is_some() => (),
                    Some(c) if c == quote => break,
                    None => return Err("Unterminated quoted preprocessing token"),
                    _ => (),
                }
            }
            out.push_str(&text[..text.len() - chars.as_str().len()]);
            text = chars.as_str();
        } else {
            let ch = text.chars().next().expect("nonempty");
            out.push(ch);
            text = &text[ch.len_utf8()..];
        }
    }
    Ok(out)
}

#[derive(PartialEq)]
struct Definition {
    parameters: Option<Vec<String>>,
    body: Vec<String>,
    target: bool,
}

pub(super) struct Macros(BTreeMap<String, Definition>);
impl Macros {
    pub fn target(abi: Abi) -> Self {
        use Abi::*;
        let mut definitions = BTreeMap::new();
        let mut set = |name: &str, value: u32| {
            definitions.insert(
                name.to_owned(),
                Definition {
                    parameters: None,
                    body: vec![value.to_string()],
                    target: true,
                },
            );
        };
        let model = abi.organization();
        set("__CHAR_BIT__", 8);
        set("__ORDER_LITTLE_ENDIAN__", 1234);
        set("__ORDER_BIG_ENDIAN__", 4321);
        set("__BYTE_ORDER__", 1234);
        set("__SIZEOF_POINTER__", model.pointer_size());
        set("__SIZEOF_SIZE_T__", model.pointer_size());
        set("__SIZEOF_PTRDIFF_T__", model.pointer_size());
        set("__SIZEOF_WCHAR_T__", model.wchar_size());
        set("__SIZEOF_SHORT__", model.short_size());
        set("__SIZEOF_INT__", model.int_size());
        set("__SIZEOF_LONG__", model.long_size());
        set("__SIZEOF_LONG_LONG__", model.long_long_size());
        set("__SIZEOF_FLOAT__", model.float_size());
        set("__SIZEOF_DOUBLE__", model.double_size());
        set("__SIZEOF_LONG_DOUBLE__", model.long_double().0);
        if model.long_size() == 8 {
            set("__LP64__", 1);
            set("_LP64", 1);
        }
        match abi {
            X86Windows | X64Windows | Aarch64Windows => {
                set("_WIN32", 1);
                if model.pointer_size() == 8 {
                    set("_WIN64", 1);
                }
            }
            X86Darwin | X64Darwin | Aarch64Apple => {
                set("__APPLE__", 1);
                set("__MACH__", 1);
            }
            X86Gcc | X64Gcc | Aarch64Default | Riscv32D | Riscv64D => {
                set("__linux__", 1);
                set("__ELF__", 1);
            }
        }
        match abi {
            X86Gcc | X86Darwin => set("__i386__", 1),
            X64Gcc | X64Darwin => set("__x86_64__", 1),
            Aarch64Apple => {
                set("__aarch64__", 1);
                set("__arm64__", 1);
            }
            Aarch64Default => set("__aarch64__", 1),
            X86Windows => set("_M_IX86", 600),
            X64Windows => {
                set("_M_X64", 100);
                set("_M_AMD64", 100);
            }
            Aarch64Windows => set("_M_ARM64", 1),
            Riscv32D | Riscv64D => {
                set("__riscv", 1);
                set("__riscv_xlen", model.pointer_size() * 8);
                set("__riscv_flen", 64);
                set("__riscv_float_abi_double", 1);
                set("__riscv_compressed", 1);
            }
        }
        Self(definitions)
    }

    pub fn defined(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }

    pub fn remove(&mut self, name: &str) -> Result<(), String> {
        if self.0.get(name).is_some_and(|d| d.target) {
            return Err("Target macros cannot be removed".into());
        }
        self.0.remove(name);
        Ok(())
    }

    pub fn define(&mut self, text: &str, work: &mut Work) -> Result<(), String> {
        let (name, rest) = split_name(text);
        let name = identifier(name)?;
        if matches!(name, "defined" | "_Pragma" | "__pragma") {
            return Err("Reserved macro name".into());
        }
        let (parameters, body) = if let Some(formals) = rest.strip_prefix('(') {
            let (names, body) = formals
                .split_once(')')
                .ok_or("Missing ')' in macro definition")?;
            let mut params = vec![];
            if !names.trim_ascii().is_empty() {
                for item in names.split(',') {
                    let param = identifier(item.trim_ascii())?.to_owned();
                    if params.len() == MAX_ARGS || params.contains(&param) {
                        return Err("Too many or duplicate macro parameters".into());
                    }
                    params.push(param);
                }
            }
            (Some(params), body)
        } else {
            (None, rest)
        };
        let body = work.words(body)?;
        if body.len() > MAX_BODY {
            return Err("Macro body exceeds 256 tokens".into());
        }
        let replacement = Definition {
            parameters,
            body,
            target: false,
        };
        if let Some(prev) = self.0.get(name) {
            if prev != &replacement {
                return Err(format!(
                    "Conflicting definition of {name}. Use #undef for non-target macros before redefining them"
                ));
            }
        } else if self.0.len() >= MAX_MACROS {
            return Err("Too many active macros".into());
        } else {
            self.0.insert(name.into(), replacement);
        }
        Ok(())
    }

    pub fn condition(&self, text: &str, work: &mut Work) -> Result<bool, String> {
        let words = work.words(text)?;
        // The operand of defined must not be expanded.
        let mut iter = words.into_iter().peekable();
        let mut expression = Vec::new();
        while let Some(word) = iter.next() {
            if word != "defined" {
                expression.push(word);
                continue;
            }
            let parens = iter.next_if(|s| s == "(").is_some();
            let name = iter.next().ok_or("Missing defined operand")?;
            let value = self.defined(identifier(&name)?);
            if parens && iter.next().as_deref() != Some(")") {
                return Err("Missing ')' after defined".into());
            }
            expression.push(if value { "1".into() } else { "0".into() });
        }
        condition::test(&self.expand(expression, work, 0)?)
    }

    pub fn expand_line(&self, line: &str, work: &mut Work) -> Result<Vec<String>, String> {
        self.expand(work.words(line)?, work, 0)
    }

    fn expand(
        &self,
        mut words: Vec<String>,
        work: &mut Work,
        depth: usize,
    ) -> Result<Vec<String>, String> {
        // Rescan at token boundaries, including a possible invocation formed
        // by an object macro followed by the caller's argument list. Cyclic
        // expansion is rejected rather than leaving ambiguous tokens behind.
        for round in depth..MAX_RESCAN {
            let mut output = vec![];
            let mut at = 0;
            let mut changed = false;
            while let Some(word) = words.get(at) {
                at += 1;
                let Some(def) = self.0.get(word) else {
                    output.push(work.copy(word)?);
                    continue;
                };
                let actual = if let Some(params) = &def.parameters {
                    if words.get(at).map(String::as_str) != Some("(") {
                        output.push(work.copy(word)?);
                        continue;
                    }
                    let parts = arguments(&words, &mut at, params.len())?;
                    let mut values = Vec::with_capacity(parts.len());
                    for arg in parts {
                        let copied = arg.iter().map(|s| work.copy(s)).collect::<Result<_, _>>()?;
                        values.push(self.expand(copied, work, round + 1)?);
                    }
                    values
                } else {
                    vec![]
                };
                changed = true;
                for token in &def.body {
                    if let Some(index) = def
                        .parameters
                        .as_ref()
                        .and_then(|p| p.iter().position(|s| s == token))
                    {
                        for value in &actual[index] {
                            output.push(work.copy(value)?);
                        }
                    } else {
                        output.push(work.copy(token)?);
                    }
                }
            }
            if !changed {
                return Ok(output);
            }
            words = output;
        }
        Err("Recursive or deeply nested macro expansion".into())
    }
}

fn arguments<'a>(
    words: &'a [String],
    at: &mut usize,
    count: usize,
) -> Result<Vec<&'a [String]>, String> {
    let mut parts = vec![];
    *at += 1;
    let mut start = *at;
    let mut level = 0;
    while let Some(word) = words.get(*at) {
        let end = *at;
        *at += 1;
        match word.as_str() {
            "(" => level += 1,
            ")" if level > 0 => level -= 1,
            "," | ")" if level == 0 => {
                if end > start || count != 0 || !parts.is_empty() || word == "," {
                    parts.push(&words[start..end]);
                }
                if parts.len() > count {
                    break;
                }
                if word == ")" {
                    if parts.len() == count {
                        return Ok(parts);
                    }
                    break;
                }
                start = *at;
            }
            _ => (),
        }
    }
    Err("Invalid macro arguments. Check the argument count and keep invocations on one logical line".into())
}
