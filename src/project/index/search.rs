//! Per-function ASCII-folded trigram filters are hints, never matches.
//! Verify candidates against one bounded, validated result at a time.
use super::{ProjectIndex, SavedFunction, cancelled};
use crate::headless::CancellationToken;
use crate::model::{
    CodeMapping, Instruction, MAX_BYTE_READ, MAX_SEARCH_PATTERN_BYTES, MAX_SEARCH_RESULTS,
};
use crate::search::{CompiledPattern, compile_text_literal};
use crate::search_text::{MAX_SEARCH_RESULT_BYTES, MAX_SEARCH_SNIPPET_BYTES, snippet};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Source {
    #[default]
    Both,
    Disassembly,
    Pseudocode,
}

#[derive(Clone, Debug, Default)]
pub struct Search {
    pub query: String,
    pub source: Source,
    pub case_sensitive: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Hit {
    pub owner: u64,
    /// Exact instruction or one unambiguous engine mapping covering the
    /// complete match. Unmapped pseudocode opens the owner without a PC.
    pub pc: Option<u64>,
    pub source: Source,
    /// One-based line within the source for this function.
    pub line: usize,
    pub snippet: String,
}

#[derive(Default, Debug)]
pub struct SearchResult {
    pub hits: Vec<Hit>,
    pub truncated: bool,
    pub checked: usize,
    pub decoded: usize,
}

#[derive(Default, Serialize, Deserialize)]
struct Trigrams([u64; 16]);

impl Trigrams {
    fn add(&mut self, text: &str) {
        for triple in text.as_bytes().windows(3) {
            let value = u32::from_le_bytes([
                triple[0].to_ascii_lowercase(),
                triple[1].to_ascii_lowercase(),
                triple[2].to_ascii_lowercase(),
                0,
            ]);
            let bit = (value.wrapping_mul(0x9e37_79b1) >> 22) as usize;
            self.0[bit / 64] |= 1u64 << (bit % 64);
        }
    }
    fn contains(&self, query: &Self) -> bool {
        self.0
            .iter()
            .zip(&query.0)
            .all(|(word, mask)| word & mask == *mask)
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Filter {
    assembly: Trigrams,
    code: Trigrams,
}

fn instruction_text<'a>(instruction: &Instruction, text: &'a mut String) -> &'a str {
    text.clear();
    text.push_str(&instruction.mnemonic);
    if !instruction.operands.is_empty() {
        text.push(' ');
        text.push_str(&instruction.operands);
    }
    text
}

fn instructions(saved: &SavedFunction) -> impl Iterator<Item = &Instruction> {
    saved.view.blocks.iter().flat_map(|b| &b.instructions)
}

impl Filter {
    pub(super) fn for_function(saved: &SavedFunction) -> Self {
        let mut filter = Self::default();
        let mut buffer = String::new();
        for instruction in instructions(saved) {
            filter
                .assembly
                .add(instruction_text(instruction, &mut buffer));
        }
        if let Some(code) = &saved.decompiled {
            filter.code.add(code);
        }
        filter
    }
}

fn mapped_pc(mappings: &[CodeMapping], start: usize, length: usize) -> Option<u64> {
    let index = mappings.partition_point(|mapping| mapping.end <= start);
    let span = mappings.get(index)?;
    if span.start <= start
        && start + length <= span.end
        && let [pc] = span.addresses.as_slice()
    {
        return Some(*pc);
    }
    None
}

impl Search {
    fn pattern(&self) -> Result<CompiledPattern, String> {
        if self.query.is_empty()
            || self.query.len() > MAX_SEARCH_PATTERN_BYTES
            || self.query.contains(['\r', '\n'])
        {
            return Err(format!(
                "Enter a single-line literal of 1 to {MAX_SEARCH_PATTERN_BYTES} bytes"
            ));
        }
        compile_text_literal(
            self.query.as_bytes().to_vec(),
            vec![255; self.query.len()],
            self.case_sensitive,
        )
    }
}

// Use the same Shift-And matcher as program text search. Reset between
// lines, but keep the state across chunks of a long pseudocode line.
fn find(
    text: &str,
    pattern: &CompiledPattern,
    token: &CancellationToken,
) -> Result<Option<usize>, String> {
    let mut state = [0; 4];
    let mut end = 0;
    for chunk in text.as_bytes().chunks(MAX_BYTE_READ) {
        cancelled(token)?;
        for &byte in chunk {
            end += 1;
            if pattern.feed(&mut state, byte) {
                let start = end - pattern.len();
                if text.is_char_boundary(start) && text.is_char_boundary(end) {
                    return Ok(Some(start));
                }
            }
        }
    }
    Ok(None)
}

impl SearchResult {
    fn add(&mut self, hit: Hit) -> bool {
        // Charge vector growth as well as each snippet's reserved capacity.
        let per_hit = size_of::<Hit>() * 2 + MAX_SEARCH_SNIPPET_BYTES;
        if self.hits.len() >= MAX_SEARCH_RESULTS.min(MAX_SEARCH_RESULT_BYTES / per_hit) {
            self.truncated = true;
            return false;
        }
        self.hits.push(hit);
        true
    }
}

impl ProjectIndex {
    /// One result per matching instruction or pseudocode line. Literal search
    /// is Unicode exact with optional ASCII case folding.
    pub fn search(
        &self,
        search: &Search,
        token: &CancellationToken,
        mut notify: impl FnMut(usize),
    ) -> Result<SearchResult, String> {
        let pattern = search.pattern()?;
        let mut query = Trigrams::default();
        query.add(&search.query);
        let mut buffer = String::new();
        let mut result = SearchResult::default();
        let mut decoder = super::pages::Decoder::new(self, token);
        cancelled(token)?;
        for page in &self.pages {
            cancelled(token)?;
            let mut file = self.open_page(page, &mut decoder)?;
            for i in 0..file.rows().len() {
                cancelled(token)?;
                let row = &file.rows()[i];
                result.checked += 1;
                let assembly =
                    search.source != Source::Pseudocode && row.filter.assembly.contains(&query);
                let code = search.source != Source::Disassembly
                    && row.code
                    && row.filter.code.contains(&query);
                if !assembly && !code {
                    continue;
                }
                let owner = row.address;
                let Some(saved) = file.read_function(&self.program, i, &mut decoder)? else {
                    continue;
                };
                result.decoded += 1;
                if assembly {
                    for (line, instruction) in instructions(&saved).enumerate() {
                        let text = instruction_text(instruction, &mut buffer);
                        if let Some(start) = find(text, &pattern, token)?
                            && !result.add(Hit {
                                owner,
                                pc: Some(instruction.address),
                                source: Source::Disassembly,
                                line: line + 1,
                                snippet: snippet(text, start..start + pattern.len()),
                            })
                        {
                            return Ok(result);
                        }
                    }
                }
                if code && let Some(text) = &saved.decompiled {
                    let mut offset = 0;
                    for (line, content) in text.split('\n').enumerate() {
                        if line.is_multiple_of(64) {
                            cancelled(token)?;
                        }
                        if let Some(start) = find(content, &pattern, token)?
                            && !result.add(Hit {
                                owner,
                                pc: mapped_pc(&saved.mappings, offset + start, pattern.len()),
                                source: Source::Pseudocode,
                                line: line + 1,
                                snippet: snippet(content, start..start + pattern.len()),
                            })
                        {
                            return Ok(result);
                        }
                        offset += content.len() + 1;
                    }
                }
            }
            notify(result.checked);
        }
        Ok(result)
    }
}
