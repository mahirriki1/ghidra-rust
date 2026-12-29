//! Optional in-memory preprocessing of a single translation unit. The only
//! include namespace is the supplied table of basenames. No compiler, search
//! path, filesystem or environment is consulted.
mod condition;
mod tokens;

use super::{Abi, Header, MAX_HEADER_BYTES, MAX_TOKENS, Site, Warnings, lex};
use crate::type_store::sources;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use tokens::{Macros, Work};

const MAX_INCLUDE_DEPTH: usize = 16;
const MAX_INCLUDES: usize = 128;
const MAX_CONDITIONS: usize = 32;
const MAX_LINE_BYTES: usize = 16 * 1024;
const MAX_DIRECTIVES: usize = 8192;

pub(super) struct Expansion {
    pub header: Header,
    pub lines: Vec<Site>,
    pub digest: String,
}

#[derive(Clone, Copy)]
struct Branch {
    parent: bool,
    active: bool,
    taken: bool,
    saw_else: bool,
}

struct Unit<'a> {
    headers: &'a [Header],
    names: BTreeMap<&'a str, usize>,
    once: BTreeSet<usize>,
    visited: BTreeSet<usize>,
    work: Work,
    macros: Macros,
    output: Expansion,
    includes: usize,
    bytes: usize,
    directives: usize,
    remaining: usize,
}

pub(super) fn run(
    headers: &[Header],
    abi: Abi,
    warnings: &mut Warnings,
) -> Result<Expansion, String> {
    let mut names = BTreeMap::new();
    // Include the target and *ordered* original inputs. A declaration may
    // depend on a guard, macro or packing decision in another file.
    let mut hash = Sha256::new();
    hash.update(b"ghidra-rust-c-preprocessor-v1\0");
    hash.update(serde_json::to_vec(&abi).map_err(|e| e.to_string())?);
    for (i, h) in headers.iter().enumerate() {
        if names.insert(h.name.as_str(), i).is_some() {
            return Err(format!("Duplicate selected header name: {}", h.name));
        }
        for value in [&h.name, &h.text] {
            hash.update((value.len() as u64).to_le_bytes());
            hash.update(value.as_bytes());
        }
    }
    let mut unit = Unit {
        headers,
        names,
        once: BTreeSet::new(),
        visited: BTreeSet::new(),
        macros: Macros::target(abi),
        work: Work::default(),
        output: Expansion {
            header: Header {
                name: headers[0].name.clone(),
                text: String::new(),
            },
            lines: Vec::new(),
            digest: format!("{:x}", hash.finalize()),
        },
        includes: MAX_INCLUDES,
        bytes: MAX_HEADER_BYTES * 4,
        directives: MAX_DIRECTIVES,
        remaining: MAX_TOKENS,
    };
    unit.file(0, 0)?;
    for (file, header) in headers.iter().enumerate() {
        if !unit.visited.contains(&file) {
            warnings.add(Site { file, line: 1, column: 1 }, &header.name,
                "This selected header was not included by the root. It is included in the batch digest only.");
        }
    }
    Ok(unit.output)
}

impl Unit<'_> {
    fn file(&mut self, file: usize, depth: usize) -> Result<(), String> {
        if self.once.contains(&file) {
            return Ok(());
        }
        if depth >= MAX_INCLUDE_DEPTH || self.includes == 0 {
            return Err(
                "Repeated or deeply nested #include exceeds the selected-header limit".into(),
            );
        }
        self.includes -= 1;
        let header = &self.headers[file];
        self.visited.insert(file);
        self.bytes = self
            .bytes
            .checked_sub(header.text.len())
            .ok_or("Included C input exceeds the batch work limit")?;
        let text = header.text.strip_prefix('\u{feff}').unwrap_or(&header.text);
        let mut input = text.split_inclusive('\n').enumerate().peekable();
        let mut comment = false;
        let mut branches = Vec::new();
        let mut site = Site {
            file,
            line: 1,
            column: 1,
        };
        while let Some((line, first)) = input.next() {
            site.line = line as u32 + 1;
            let fail = |e: &str| site.error(&header.name, e);
            let mut current = first;
            let mut joined = String::new();
            loop {
                let body = current.strip_suffix('\n').unwrap_or(current);
                let body = body.strip_suffix('\r').unwrap_or(body);
                if body.contains(['\0', '\r']) || body.contains("??/") {
                    return Err(fail(
                        "NULs, bare carriage returns and trigraph splices are unsupported",
                    ));
                }
                if joined.len() + body.len() > MAX_LINE_BYTES {
                    return Err(fail("Logical preprocessor line exceeds 16 KiB"));
                }
                if let Some(prefix) = body.strip_suffix('\\') {
                    joined.push_str(prefix);
                    current = input
                        .next()
                        .ok_or_else(|| fail("Unfinished line continuation"))?
                        .1;
                } else {
                    joined.push_str(body);
                    break;
                }
            }
            let line = tokens::strip_comments(&joined, &mut comment).map_err(|s| fail(s))?;
            let line = line.trim_ascii();
            if let Some(directive) = line.strip_prefix('#') {
                self.directives = self
                    .directives
                    .checked_sub(1)
                    .ok_or_else(|| fail("Too many preprocessor directives"))?;
                let (op, rest) = tokens::split_name(directive.trim_ascii_start());
                let include = self
                    .directive(op, rest.trim_ascii(), site, &mut branches)
                    .map_err(|s| fail(&s))?;
                if let Some(next) = include {
                    self.file(next, depth + 1)?;
                }
            } else if !line.is_empty() && active(&branches) {
                let words = self
                    .macros
                    .expand_line(line, &mut self.work)
                    .map_err(|s| fail(&s))?;
                self.emit(site, &words, false).map_err(|s| fail(&s))?;
            }
        }
        if comment || !branches.is_empty() {
            return Err(site.error(
                &header.name,
                if comment {
                    "Unterminated comment"
                } else {
                    "Missing #endif"
                },
            ));
        }
        Ok(())
    }

    fn emit(&mut self, site: Site, words: &[String], pack: bool) -> Result<(), String> {
        if words.is_empty() {
            return Ok(());
        }
        self.remaining = self
            .remaining
            .checked_sub(words.len())
            .ok_or("Preprocessed token limit exceeded")?;
        let text = &mut self.output.header.text;
        if pack {
            text.push_str("#pragma ");
        }
        for (i, word) in words.iter().enumerate() {
            if i != 0 {
                text.push(' ');
            }
            text.push_str(word);
            if text.len() >= MAX_HEADER_BYTES {
                return Err("Expanded C declarations exceed 2 MiB".into());
            }
        }
        text.push('\n');
        self.output.lines.push(site);
        Ok(())
    }

    fn directive(
        &mut self,
        op: &str,
        tail: &str,
        site: Site,
        branches: &mut Vec<Branch>,
    ) -> Result<Option<usize>, String> {
        let enabled = active(branches);
        match op {
            "if" | "ifdef" | "ifndef" => {
                if branches.len() >= MAX_CONDITIONS {
                    return Err("Conditional nesting limit exceeded".into());
                }
                let take = enabled
                    && match op {
                        "if" => self.macros.condition(tail, &mut self.work)?,
                        _ => self.macros.defined(identifier(tail)?) == (op == "ifdef"),
                    };
                branches.push(Branch {
                    parent: enabled,
                    active: take,
                    taken: take,
                    saw_else: false,
                });
            }
            "elif" | "else" => {
                let branch = branches.last_mut().ok_or("Unmatched #elif or #else")?;
                if branch.saw_else || (op == "else" && !tail.is_empty()) {
                    return Err("Invalid #elif or #else after a branch".into());
                }
                branch.saw_else = op == "else";
                branch.active = branch.parent
                    && !branch.taken
                    && (branch.saw_else || self.macros.condition(tail, &mut self.work)?);
                branch.taken |= branch.active;
            }
            "endif" => {
                if !tail.is_empty() || branches.pop().is_none() {
                    return Err("Invalid or unmatched #endif".into());
                }
            }
            _ if !enabled => (),
            "include" => {
                let name = tail
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .or_else(|| tail.strip_prefix('<').and_then(|s| s.strip_suffix('>')))
                    .ok_or("Expected a literal selected basename after #include")?;
                sources::check_name(name)?;
                if name.contains(['"', '<', '>']) {
                    return Err("Invalid include name".into());
                }
                let file = self.names.get(name).ok_or_else(|| {
                    format!("Missing selected header {name}. No filesystem search is performed.")
                })?;
                return Ok(Some(*file));
            }
            "define" => self.macros.define(tail, &mut self.work)?,
            "undef" => self.macros.remove(identifier(tail)?)?,
            "pragma" if tail == "once" => {
                self.once.insert(site.file);
            }
            "pragma" if tokens::split_name(tail).0 == "pack" => {
                let words = self.macros.expand_line(tail, &mut self.work)?;
                if words.first().map(String::as_str) != Some("pack") {
                    return Err("Invalid #pragma pack".into());
                }
                self.emit(site, &words, true)?;
            }
            "error" => return Err("Active #error in the selected headers".into()),
            "" if tail.is_empty() => (),
            _ => {
                return Err(format!(
                    "Unsupported preprocessing directive #{}",
                    op.chars().take(48).collect::<String>()
                ));
            }
        }
        Ok(None)
    }
}

fn identifier(s: &str) -> Result<&str, String> {
    if lex::identifier(s) && s.len() <= super::MAX_TOKEN_BYTES {
        Ok(s)
    } else {
        Err("Expected one macro identifier".into())
    }
}

fn active(branches: &[Branch]) -> bool {
    branches.last().is_none_or(|b| b.active)
}
