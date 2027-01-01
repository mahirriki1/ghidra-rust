//! Analyst-owned listing definitions, independent of the evictable function
//! views. Only boundaries and decisions are durable. Instruction text and bytes
//! always come from a worker decoding the current immutable image.

pub mod data;
mod impact;
pub(crate) use impact::{Impact, Scope};
mod transaction;
pub(crate) use transaction::{Change, Edit, Prepared, ranges};

use crate::model::{
    BinaryInfo, CallAnalysis, CodeMapping, FunctionInfo, FunctionView, Instruction, MAX_BYTE_READ,
    MAX_GRAPH_INSTRUCTIONS, MAX_INSTRUCTION_BYTES, Request, Response, SectionInfo, function_at,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

// Shared across runs, never per range. The worker still decodes at most
// MAX_GRAPH_INSTRUCTIONS per edit, and all text shares MAX_TEXT.
pub const MAX_INSTRUCTIONS: usize = 16 * MAX_GRAPH_INSTRUCTIONS;
pub const MAX_PARTS: usize = 128;
pub(crate) const MAX_RANGES: usize = 4096;
pub(crate) const MAX_DOCUMENT: usize = crate::replay_frames::DOCUMENT;
const MAX_TEXT: usize = 2 * 1024 * 1024;
pub(crate) const HISTORY_LIMIT: usize = 32;
const HISTORY_BYTES: usize = 4 * 1024 * 1024;

/// Charge both directions. Moving a small edit can produce a larger inverse
/// so retire distant records first even when no new action was recorded.
pub(crate) fn trim_history<T>(
    undo: &mut std::collections::VecDeque<T>,
    redo: &mut std::collections::VecDeque<T>,
    newest_redo: bool,
    size: fn(&T) -> usize,
) {
    let mut bytes = undo.iter().chain(redo.iter()).map(size).sum::<usize>();
    while undo.len() + redo.len() > HISTORY_LIMIT || bytes > HISTORY_BYTES {
        let remove_redo = redo.len() > undo.len() || redo.len() == undo.len() && !newest_redo;
        let retired = if remove_redo {
            redo.pop_front()
        } else {
            undo.pop_front()
        };
        if let Some(edit) = retired {
            bytes -= size(&edit);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Span {
    pub start: u64,
    /// Exclusive, including for the last part of a function.
    pub end: u64,
}

impl Span {
    pub fn new(start: u64, length: u64) -> Result<Self, String> {
        let end = start.checked_add(length).ok_or("Address range overflows")?;
        if start == end {
            return Err("Select at least one byte".into());
        }
        Ok(Self { start, end })
    }

    pub(crate) fn length(self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    pub(crate) fn contains(self, pc: u64) -> bool {
        self.start <= pc && pc < self.end
    }

    fn overlaps(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }

    pub(crate) fn section(self, sections: &[SectionInfo]) -> Result<&SectionInfo, String> {
        let n = sections.partition_point(|s| s.address <= self.start);
        n.checked_sub(1)
            .and_then(|i| sections.get(i))
            .filter(|s| {
                s.address <= self.start && self.start < self.end && self.end - s.address <= s.size
            })
            .ok_or_else(|| {
                format!(
                    "Select a nonempty range in one mapped section at {:#x}",
                    self.start
                )
            })
    }

    fn executable(self, info: &BinaryInfo) -> Result<(), String> {
        let s = self.section(&info.sections)?;
        let (width, _) = crate::architecture::properties(&info.architecture)
            .ok_or("Unknown instruction architecture")?;
        if !s.executable || !s.backs(self.start, self.length()) || width == 4 && self.end > 1 << 32
        {
            return Err(format!(
                "{:#x}..{:#x} must be entirely in one file-backed executable section",
                self.start, self.end
            ));
        }
        Ok(())
    }

    fn aligned(self, info: &BinaryInfo) -> Result<(), String> {
        self.executable(info)?;
        let alignment = crate::architecture::alignment_at(info, self.start)
            .ok_or("Unknown instruction architecture or mode")?;
        if !self.start.is_multiple_of(alignment) || !self.end.is_multiple_of(alignment) {
            return Err(format!(
                "{} requires {alignment}-byte aligned instruction boundaries at {:#x}..{:#x}",
                info.architecture, self.start, self.end
            ));
        }
        Ok(())
    }
}

/// A restricted linear sweep, a single instruction of unknown length, or
/// graph recovery for the initial body of a new function.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum Selection {
    One {
        address: u64,
    },
    Ranges {
        #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_PARTS>")]
        ranges: Vec<Span>,
    },
    Flow {
        entry: u64,
    },
}

impl Selection {
    pub(crate) fn validate(&self, info: &BinaryInfo) -> Result<(), String> {
        match self {
            Self::One { address } | Self::Flow { entry: address } => {
                let alignment = crate::architecture::alignment_at(info, *address)
                    .ok_or("Unknown instruction architecture or mode")?;
                Span::new(*address, alignment)?.aligned(info)
            }
            Self::Ranges { ranges } => {
                if ranges.is_empty() || ranges.len() > MAX_PARTS {
                    return Err(format!("Select 1–{MAX_PARTS} ranges"));
                }
                let mut remaining = MAX_BYTE_READ as u64;
                let mut end = 0;
                for &range in ranges {
                    range.aligned(info)?;
                    if range.start < end {
                        return Err(format!(
                            "Ranges overlap or are out of order at {:#x}",
                            range.start
                        ));
                    }
                    remaining = remaining
                        .checked_sub(range.length())
                        .ok_or_else(|| format!("Select at most {MAX_BYTE_READ} bytes"))?;
                    end = range.end;
                }
                Ok(())
            }
        }
    }

    /// A valid reply covers exactly the requested selection. An auto body
    /// can have holes, but must include the requested entry as an instruction.
    pub(crate) fn check(
        &self,
        info: &BinaryInfo,
        instructions: &[Instruction],
    ) -> Result<(), String> {
        self.validate(info)?;
        if instructions.is_empty() || instructions.len() > MAX_GRAPH_INSTRUCTIONS {
            return Err("Missing or oversized disassembly".into());
        }
        check_instructions(info, instructions)?;
        match self {
            Self::One { address }
                if instructions.len() == 1 && instructions[0].address == *address =>
            {
                Ok(())
            }
            Self::Flow { entry }
                if instructions
                    .binary_search_by_key(entry, |i| i.address)
                    .is_ok() =>
            {
                Ok(())
            }
            Self::Ranges { ranges } => {
                let mut input = instructions.iter();
                for span in ranges {
                    let mut pc = span.start;
                    while pc < span.end {
                        let i = input
                            .next()
                            .filter(|i| i.address == pc)
                            .ok_or("Disassembly did not cover the complete selection")?;
                        pc += i.bytes.len() as u64;
                    }
                    if pc != span.end {
                        return Err(format!(
                            "End {:#x} cuts through an instruction ending at {pc:#x}",
                            span.end
                        ));
                    }
                }
                if input.next().is_some() {
                    return Err("Disassembly exceeded the requested ranges".into());
                }
                Ok(())
            }
            _ => Err("Disassembly did not match the requested start".into()),
        }
    }
}

fn check_unit(info: &BinaryInfo, pc: u64, len: usize) -> Result<Span, String> {
    if !(1..=MAX_INSTRUCTION_BYTES).contains(&len)
        || (crate::architecture::properties(&info.architecture).is_some_and(|(_, n)| n == 4)
            && len != 4)
        || ((crate::architecture::is_riscv(&info.architecture)
            || crate::architecture::is_arm(&info.architecture))
            && !matches!(len, 2 | 4))
        || (matches!(info.architecture.as_str(), "x86" | "x86-64") && len > 15)
    {
        return Err(format!("Invalid instruction length at {pc:#x}"));
    }
    let span = Span::new(pc, len as u64)?;
    span.aligned(info)?;
    Ok(span)
}

pub(crate) fn instruction_at(decoded: &[Instruction], pc: u64) -> Option<&Instruction> {
    decoded
        .binary_search_by_key(&pc, |i| i.address)
        .ok()
        .map(|index| &decoded[index])
}

fn check_instructions(info: &BinaryInfo, instructions: &[Instruction]) -> Result<(), String> {
    let mut end = 0;
    let mut text = MAX_TEXT;
    for i in instructions {
        if i.address < end
            || !crate::architecture::valid_encoding(info, i.address, &i.bytes)
            || i.mnemonic.is_empty()
            || i.mnemonic.len() > 128
            || i.operands.len() > 4096
            || i.mnemonic
                .chars()
                .chain(i.operands.chars())
                .any(char::is_control)
        {
            return Err(format!(
                "Invalid or overlapping instruction at {:#x}",
                i.address
            ));
        }
        text = text
            .checked_sub(i.mnemonic.len() + i.operands.len())
            .ok_or("Manual disassembly exceeds its text budget")?;
        end = check_unit(info, i.address, i.bytes.len())?.end;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Part {
    entry: u64,
    span: Span,
}

/// The same canonical, bounded document goes to the worker and the project.
/// Lengths are flat to give the entire document one instruction budget.
/// Runs are (start, instruction count), in strictly increasing address order.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_RANGES>")]
    runs: Vec<(u64, u16)>,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_INSTRUCTIONS>")]
    lengths: Vec<u8>,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_RANGES>")]
    cleared: Vec<Span>,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_RANGES>")]
    bodies: Vec<Part>,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_RANGES>")]
    removed: Vec<u64>,
    // Preserve the hashes of pre-format records by omitting an empty list.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::bounded::vec::<_, _, MAX_RANGES>"
    )]
    formats: Vec<data::Formatted>,
}

#[derive(Debug, Default)]
struct Index {
    record: Record,
    units: BTreeMap<u64, u64>,
    bodies: BTreeMap<u64, Vec<Span>>,
    digest: String,
    // Undo holds only these canonical bytes, never the rebuilt interval indexes.
    encoded: Arc<[u8]>,
}

/// An immutable project snapshot. Cheap clones share all indexes.
#[derive(Clone, Debug, Default)]
pub struct Definitions(Arc<Index>);

#[derive(Default)]
pub(crate) struct Decoded {
    pub(crate) instructions: Vec<Instruction>,
    pub(crate) data: data::Values,
}

impl Definitions {
    pub fn is_empty(&self) -> bool {
        self.0.digest.is_empty()
    }

    pub(crate) fn digest(&self) -> &str {
        &self.0.digest
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>, String> {
        if self.is_empty() {
            return serde_json::to_vec(&self.0.record).map_err(|e| e.to_string());
        }
        Ok(self.0.encoded.to_vec())
    }

    pub(crate) fn decode(bytes: &[u8], info: &BinaryInfo) -> Result<Self, String> {
        if bytes.len() > MAX_DOCUMENT {
            return Err("Listing definitions exceed the project byte limit".into());
        }
        let record = serde_json::from_slice(bytes)
            .map_err(|e| format!("Invalid listing definitions: {e}"))?;
        let defs = Self::build(record, info)?;
        if defs.is_empty() || defs.0.encoded.as_ref() != bytes {
            return Err("Missing or noncanonical listing definitions".into());
        }
        Ok(defs)
    }

    pub(crate) fn build(record: Record, info: &BinaryInfo) -> Result<Self, String> {
        if record == Record::default() {
            return Ok(Self::default());
        }
        if record.runs.len() > MAX_RANGES
            || record.cleared.len() > MAX_RANGES
            || record.bodies.len() > MAX_RANGES
            || record.removed.len() > MAX_RANGES
            || record.formats.len() > MAX_RANGES
            || record.lengths.len() > MAX_INSTRUCTIONS
        {
            return Err(format!(
                "Listing limit reached ({MAX_INSTRUCTIONS} instructions, {MAX_RANGES} ranges per kind)"
            ));
        }
        let bytes = serde_json::to_vec(&record).map_err(|e| e.to_string())?;
        if bytes.len() > MAX_DOCUMENT {
            return Err(format!(
                "Listing definitions exceed the {} KiB project limit",
                MAX_DOCUMENT / 1024
            ));
        }
        let mut units = BTreeMap::new();
        let mut lengths = record.lengths.iter();
        let mut end = None;
        for &(start, count) in &record.runs {
            if count == 0 || end.is_some_and(|end| end >= start) {
                return Err(
                    "Manual instruction runs overlap, are empty or are not canonical".into(),
                );
            }
            let mut pc = start;
            for _ in 0..count {
                let length = *lengths.next().ok_or("Missing manual instruction lengths")?;
                let next = check_unit(info, pc, length.into())?.end;
                units.insert(pc, next);
                pc = next;
            }
            end = Some(pc);
        }
        if lengths.next().is_some() {
            return Err("Unexpected extra instruction lengths".into());
        }
        let mut end = 0;
        for &span in &record.cleared {
            if span.section(&info.sections)?.executable {
                span.executable(info)?;
            } else if matches!(
                crate::architecture::properties(&info.architecture),
                Some((4, _))
            ) && span.end > 1 << 32
            {
                return Err("Cleared data exceeds the 32-bit address space".into());
            }
            if span.start < end
                || units
                    .range(..span.end)
                    .next_back()
                    .is_some_and(|(_, &e)| e > span.start)
            {
                return Err(format!(
                    "Cleared range overlaps another definition at {:#x}",
                    span.start
                ));
            }
            end = span.end;
        }
        data::check_formats(&record.formats, info)?;
        for item in &record.formats {
            let span = item.span;
            if span.section(&info.sections)?.executable {
                let i = record.cleared.partition_point(|s| s.end <= span.start);
                if !record
                    .cleared
                    .get(i)
                    .is_some_and(|s| s.start <= span.start && s.end >= span.end)
                {
                    return Err(
                        "Executable data needs a cleared range covering the full object".into(),
                    );
                }
            }
        }
        if !record.removed.is_sorted_by(|a, b| a < b)
            || record
                .removed
                .iter()
                .any(|&pc| !crate::call_analysis::code_address(info, pc))
        {
            return Err("Invalid removed function entries".into());
        }
        let mut bodies = BTreeMap::<u64, Vec<Span>>::new();
        let mut counts = BTreeMap::<u64, usize>::new();
        end = 0;
        for &Part { entry, span } in &record.bodies {
            span.aligned(info)?;
            if span.start < end {
                return Err(format!("Function bodies overlap at {:#x}", span.start));
            }
            end = span.end;
            let parts = bodies.entry(entry).or_default();
            if parts.len() >= MAX_PARTS {
                return Err(format!(
                    "Function {entry:#x} exceeds {MAX_PARTS} body ranges"
                ));
            }
            parts.push(span);
            let count = counts.entry(entry).or_default();
            let mut pc = span.start;
            while pc < span.end {
                pc = *units.get(&pc).ok_or_else(|| {
                    format!("Function {entry:#x} needs a complete instruction at {pc:#x}")
                })?;
                *count += 1;
            }
            if pc != span.end || *count > MAX_GRAPH_INSTRUCTIONS {
                return Err(format!(
                    "Function {entry:#x} cuts an instruction or exceeds {MAX_GRAPH_INSTRUCTIONS} instructions"
                ));
            }
        }
        for (&entry, spans) in &bodies {
            if !units.contains_key(&entry)
                || !spans.iter().any(|s| s.contains(entry))
                || record.removed.binary_search(&entry).is_ok()
            {
                return Err(format!(
                    "Body must contain its active entry instruction at {entry:#x}"
                ));
            }
        }
        Ok(Self(Arc::new(Index {
            record,
            units,
            bodies,
            digest: format!("{:x}", Sha256::digest(&bytes)),
            encoded: bytes.into(),
        })))
    }

    pub(crate) fn formats(&self) -> &[data::Formatted] {
        &self.0.record.formats
    }

    pub(crate) fn sync_request(&self, sha256: &str) -> Option<Request> {
        (!self.is_empty()).then(|| Request::SyncListing {
            binary_sha256: sha256.to_owned(),
            context: self.digest().to_owned(),
            listing: self.0.record.clone(),
        })
    }

    pub(crate) fn accept(&self, info: &BinaryInfo, reply: Response) -> Result<Decoded, String> {
        let Response::ListingSynced {
            binary_sha256,
            context,
            instructions,
            data,
        } = reply
        else {
            return Err("Unexpected listing synchronization response".into());
        };
        if binary_sha256 != info.sha256 || context != self.digest() || self.is_empty() {
            return Err("Listing acknowledgement belongs to a different image or edit".into());
        }
        self.check_decoded(info, &instructions)?;
        Ok(Decoded {
            instructions,
            data: data.check(self.formats(), info)?,
        })
    }

    pub(crate) fn check_decoded(
        &self,
        info: &BinaryInfo,
        instructions: &[Instruction],
    ) -> Result<(), String> {
        check_instructions(info, instructions)?;
        if !self.units().map(|s| (s.start, s.length())).eq(instructions
            .iter()
            .map(|i| (i.address, i.bytes.len() as u64)))
        {
            return Err("Decoded instructions differ from the saved listing boundaries".into());
        }
        Ok(())
    }

    pub(crate) fn units(&self) -> impl Iterator<Item = Span> + '_ {
        self.0
            .units
            .iter()
            .map(|(&start, &end)| Span { start, end })
    }

    pub(crate) fn body_units(&self, entry: u64) -> impl Iterator<Item = u64> + '_ {
        self.body(entry)
            .into_iter()
            .flatten()
            .flat_map(|span| self.0.units.range(span.start..span.end).map(|(&pc, _)| pc))
    }

    /// A range may reuse a whole instruction, never an offcut or a different
    /// instruction covering some of the same bytes.
    pub(crate) fn check_overlap(&self, span: Span) -> Result<(), String> {
        if let Some((&start, &end)) = self.0.units.range(..span.end).next_back()
            && end > span.start
            && (start != span.start || end != span.end)
        {
            return Err(format!(
                "Selection overlaps the instruction at {start:#x}..{end:#x}. Clear that whole instruction first"
            ));
        }
        Ok(())
    }

    pub(crate) fn unit_at(&self, pc: u64) -> Option<Span> {
        let (&start, &end) = self.0.units.range(..=pc).next_back()?;
        (end > pc).then_some(Span { start, end })
    }

    pub(crate) fn body(&self, entry: u64) -> Option<&[Span]> {
        self.0.bodies.get(&entry).map(Vec::as_slice)
    }

    /// During an explicit "recover body" preview, lift only this function's
    /// previous bounds. Its instructions remain defined, so the sweep must
    /// still agree with them. Refresh and discovery always use the full index.
    pub(crate) fn for_body_preview(&self, info: &BinaryInfo, entry: u64) -> Result<Self, String> {
        if self.body(entry).is_none() {
            return Ok(self.clone());
        }
        let mut record = self.0.record.clone();
        record.bodies.retain(|part| part.entry != entry);
        Self::build(record, info)
    }

    pub(crate) fn entries(&self) -> impl Iterator<Item = u64> + '_ {
        self.0.bodies.keys().copied()
    }

    pub(crate) fn owner(&self, pc: u64) -> Option<u64> {
        let parts = &self.0.record.bodies;
        let part = parts.get(parts.partition_point(|p| p.span.end <= pc))?;
        part.span.contains(pc).then_some(part.entry)
    }

    pub(crate) fn suppresses(&self, start: u64, end: u64) -> bool {
        let spans = &self.0.record.cleared;
        spans
            .get(spans.partition_point(|s| s.end <= start))
            .is_some_and(|s| s.start < end)
    }

    /// Only an exact instruction start proves a code destination. An
    /// immediate or displacement byte lies in the body but is not a PC.
    pub(crate) fn instruction_owner(&self, pc: u64) -> Option<u64> {
        self.0.units.get(&pc)?;
        self.owner(pc)
    }

    pub(crate) fn cleared(&self, pc: u64) -> Option<Span> {
        let spans = &self.0.record.cleared;
        spans
            .get(spans.partition_point(|s| s.end <= pc))
            .copied()
            .filter(|s| s.contains(pc))
    }

    /// Either find the instruction or clip a gap to its two neighbours.
    pub(crate) fn instruction_bounds(
        &self,
        pc: u64,
        low: &mut u64,
        high: &mut u64,
    ) -> Option<Span> {
        if let Some((&start, &end)) = self.0.units.range(..=pc).next_back() {
            if end > pc {
                return Some(Span { start, end });
            }
            *low = (*low).max(end);
        }
        if let Some((&next, _)) = self.0.units.range(pc..).next() {
            *high = (*high).min(next);
        }
        None
    }

    pub(crate) fn cleared_bounds(&self, pc: u64, low: &mut u64, high: &mut u64) -> bool {
        let spans = &self.0.record.cleared;
        let i = spans.partition_point(|s| s.end <= pc);
        if let Some(span) = spans.get(i) {
            if span.contains(pc) {
                *low = (*low).max(span.start);
                *high = (*high).min(span.end);
                return true;
            }
            *high = (*high).min(span.start);
        }
        if i > 0 {
            *low = (*low).max(spans[i - 1].end);
        }
        false
    }

    pub(crate) fn removed(&self, pc: u64) -> bool {
        self.0.record.removed.binary_search(&pc).is_ok()
    }

    /// A manual instruction alone is not permission to invent a function.
    pub(crate) fn allows_entry(&self, pc: u64) -> bool {
        self.is_empty()
            || self.body(pc).is_some()
            || (!self.removed(pc) && self.cleared(pc).is_none() && self.unit_at(pc).is_none())
    }

    pub(crate) fn allows_pc(&self, entry: u64, pc: u64) -> bool {
        if self.is_empty() {
            return true;
        }
        if self.body(entry).is_some() {
            return self.instruction_owner(pc) == Some(entry);
        }
        self.owner(pc).is_none()
            && self.cleared(pc).is_none()
            && self.unit_at(pc).is_none_or(|s| s.start == pc)
    }

    pub(crate) fn allows_instruction(&self, entry: u64, pc: u64, end: u64) -> bool {
        if pc >= end {
            return false;
        }
        if self.is_empty() {
            return true;
        }
        if let Some((&start, &limit)) = self.0.units.range(..end).next_back()
            && limit > pc
        {
            return start == pc && limit == end && self.allows_pc(entry, pc);
        }
        let cleared = &self.0.record.cleared;
        self.body(entry).is_none()
            && cleared
                .get(cleared.partition_point(|s| s.end <= pc))
                .is_none_or(|s| s.start >= end)
    }

    pub(crate) fn validate_image(&self, info: &BinaryInfo) -> Result<(), String> {
        if !self.is_empty() {
            Self::build(self.0.record.clone(), info)?;
            self.validate_inventory(&info.functions)?;
        }
        Ok(())
    }

    pub(crate) fn validate_discovery(
        &self,
        snapshot: &crate::discovery::DiscoverySnapshot,
    ) -> Result<(), String> {
        // A failed seed can be the legitimate target of an incoming call
        // to a removed entry. It cannot own any evidence or be scheduled.
        if !self.is_empty()
            && snapshot
                .pending
                .iter()
                .chain(&snapshot.done)
                .chain(&snapshot.limited)
                .any(|&pc| !self.allows_entry(pc))
        {
            return Err("Saved discovery conflicts with a listing definition".into());
        }
        self.validate_evidence(&snapshot.report)
    }

    pub(crate) fn validate_inventory(&self, functions: &[FunctionInfo]) -> Result<(), String> {
        if self.is_empty() {
            return Ok(());
        }
        // Range queries are cheaper than testing every inventory row on each
        // discovery batch. A part may hold only its own entry.
        for span in self.0.record.cleared.iter().copied().chain(self.units()) {
            let n = functions.partition_point(|f| f.address < span.start);
            if let Some(f) = functions.get(n..).and_then(|tail| {
                tail.iter()
                    .take_while(|f| f.address < span.end)
                    .find(|f| self.body(f.address).is_none())
            }) {
                return Err(format!(
                    "Range contains function {:#x}. Remove it first",
                    f.address
                ));
            }
        }
        if let Some(entry) = self
            .0
            .record
            .removed
            .iter()
            .find(|&&e| function_at(functions, e).is_some())
        {
            return Err(format!(
                "Removed function {entry:#x} reappeared in the inventory"
            ));
        }
        if let Some(entry) = self
            .entries()
            .find(|&e| function_at(functions, e).is_none())
        {
            return Err(format!("Missing manual function {entry:#x}"));
        }
        Ok(())
    }

    pub(crate) fn validate_view(&self, view: &FunctionView) -> Result<(), String> {
        if self.is_empty() {
            return Ok(());
        }
        let entry = view.address;
        if !self.allows_entry(entry)
            || view.blocks.iter().any(|block| {
                !self.allows_pc(entry, block.address)
                    || block.instructions.iter().any(|i| {
                        i.address
                            .checked_add(i.bytes.len() as u64)
                            .is_none_or(|end| !self.allows_instruction(entry, i.address, end))
                    })
            })
            || view.calls.iter().any(|c| {
                !self.allows_pc(entry, c.address)
                    || c.inferred
                        .is_some_and(|hint| !self.allows_entry(hint.target))
            })
        {
            return Err(format!(
                "Function {entry:#x} conflicts with the edited listing"
            ));
        }
        Ok(())
    }

    pub(crate) fn validate_mappings(
        &self,
        entry: u64,
        mappings: &[CodeMapping],
    ) -> Result<(), String> {
        if !self.is_empty()
            && (!self.allows_entry(entry)
                || mappings
                    .iter()
                    .flat_map(|m| &m.addresses)
                    .any(|&pc| !self.allows_pc(entry, pc)))
        {
            return Err("Decompiler result conflicts with the edited listing".into());
        }
        Ok(())
    }

    /// A later graph or listing page may carry a different spelling, but
    /// it cannot replace the bytes verified by SyncListing on this worker.
    pub(crate) fn validate_live_view(
        &self,
        view: &FunctionView,
        decoded: &[Instruction],
    ) -> Result<(), String> {
        self.validate_live_bytes(view, |i| {
            instruction_at(decoded, i.address).is_some_and(|unit| unit.bytes == i.bytes)
        })
    }

    pub(crate) fn validate_live_bytes(
        &self,
        view: &FunctionView,
        verified: impl Fn(&Instruction) -> bool,
    ) -> Result<(), String> {
        self.validate_view(view)?;
        if !self.0.units.is_empty() {
            for i in view.blocks.iter().flat_map(|block| &block.instructions) {
                if self.0.units.contains_key(&i.address) && !verified(i) {
                    return Err(format!(
                        "Instruction bytes at {:#x} differ from the verified listing",
                        i.address
                    ));
                }
            }
        }
        Ok(())
    }

    pub(crate) fn validate_evidence(&self, report: &CallAnalysis) -> Result<(), String> {
        if self.is_empty() {
            return Ok(());
        }
        let conflict = |owner, pc| !self.allows_entry(owner) || !self.allows_pc(owner, pc);
        if report
            .references
            .iter()
            .any(|r| conflict(r.caller, r.address))
            || report
                .data
                .iter()
                .flat_map(|d| &d.references)
                .any(|r| conflict(r.function, r.address))
            || report
                .addresses
                .iter()
                .flat_map(|d| &d.references)
                .any(|r| conflict(r.function, r.address))
        {
            return Err("Reference source conflicts with the edited listing".into());
        }
        Ok(())
    }

    /// Project migration and fresh worker installation start from loader
    /// entries, excluding only explicit removals. Other conflicts must fail.
    pub(crate) fn project_inventory(
        &self,
        functions: &mut Vec<FunctionInfo>,
        saved: &[FunctionInfo],
    ) -> Result<(), String> {
        if self.is_empty() {
            return Ok(());
        }
        functions.retain(|f| !self.removed(f.address));
        let missing: BTreeSet<_> = self
            .entries()
            .filter(|&entry| function_at(functions, entry).is_none())
            .collect();
        functions.extend(missing.into_iter().map(|address| FunctionInfo {
            address,
            name: function_at(saved, address).map_or_else(
                || format!("FUN_{address:08x}"),
                |f| crate::model::inventory_spelling(&f.name).to_owned(),
            ),
        }));
        functions.sort_unstable_by_key(|f| f.address);
        crate::model::validate_functions(functions, crate::model::MAX_FUNCTION_NAME_BYTES, true)?;
        self.validate_inventory(functions)
    }
}

#[cfg(test)]
mod tests;
