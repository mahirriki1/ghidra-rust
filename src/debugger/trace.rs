//! Immutable stop samples. A trace carries observations, never a launch target,
//! file capability, or commands for a live debugger.
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub mod coverage;
pub mod store;

pub const MAX_STOPS: usize = 4096;
pub const MAX_TRACE_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_HEADER_BYTES: usize = 4096;
pub const MAX_STOP_BYTES: usize = 256 * 1024;
pub const MAX_RANGES: usize = 4;
pub const MAX_RANGE_BYTES: usize = 256;
pub const MAX_REGISTERS: usize = 128;
pub const MAX_FRAMES: usize = 64;
pub const MAX_MODULES: usize = 256;
pub const MAX_TEXT: usize = 512;
const MAX_INSTRUCTION: usize = 15;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryRange {
    /// None follows the current thread's stack pointer at each stop.
    pub address: Option<u64>,
    pub length: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceConfig {
    pub max_stops: usize,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_RANGES>")]
    pub ranges: Vec<MemoryRange>,
}

impl Default for TraceConfig {
    fn default() -> Self {
        Self {
            max_stops: 512,
            ranges: Vec::new(),
        }
    }
}

impl TraceConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=MAX_STOPS).contains(&self.max_stops) {
            return Err(format!("Choose a stop limit from 1 to {MAX_STOPS}"));
        }
        if self.ranges.len() > MAX_RANGES {
            return Err(format!("Choose up to {MAX_RANGES} memory ranges"));
        }
        for (index, range) in self.ranges.iter().enumerate() {
            if self.ranges[..index].contains(range) {
                return Err("Choose each memory range only once".into());
            }
            if !(1..=MAX_RANGE_BYTES).contains(&range.length)
                || range
                    .address
                    .is_some_and(|a| a.checked_add(range.length as u64).is_none())
            {
                return Err(format!(
                    "Choose a valid range of 1 to {MAX_RANGE_BYTES} bytes"
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TraceFormat {
    Elf,
    Pe,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceHeader {
    pub sha256: String,
    pub image_size: u64,
    pub format: TraceFormat,
    pub pid: u32,
    pub started_ms: u64,
    pub config: TraceConfig,
    pub attached: bool,
}

impl TraceHeader {
    fn validate(&self) -> Result<(), String> {
        self.config.validate()?;
        if self.pid == 0
            || !(1..=crate::analysis::MAX_IMAGE_BYTES).contains(&self.image_size)
            || self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || json_len(self)? > MAX_HEADER_BYTES
        {
            return Err("Invalid trace header or binary identity".into());
        }
        Ok(())
    }

    pub fn same_image(&self, other: &Self) -> bool {
        self.sha256 == other.sha256
            && self.image_size == other.image_size
            && self.format == other.format
    }
}

/// A relocation hint for the main image only. A loaded hint is not evidence
/// of an instruction until checked against a fresh static analysis.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ImagePc {
    ElfOffset(u64),
    PeEntryDelta(i64),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceMemory {
    pub address: u64,
    /// A failed or short read stays unavailable, distinct from zero bytes.
    pub bytes: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceFrame {
    pub level: u32,
    pub address: Option<u64>,
    pub function: String,
    pub module: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceModule {
    pub base: u64,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedStop {
    pub seq: u64,
    pub stop: u64,
    pub elapsed_us: u64,
    pub tid: u32,
    pub rip: u64,
    pub reason: String,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_REGISTERS>")]
    pub registers: Vec<(String, String)>,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_FRAMES>")]
    pub frames: Vec<TraceFrame>,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_MODULES>")]
    pub modules: Vec<TraceModule>,
    pub modules_truncated: bool,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_RANGES>")]
    pub memory: Vec<TraceMemory>,
    pub instruction: String,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_INSTRUCTION>")]
    pub bytes: Vec<u8>,
    pub image: Option<ImagePc>,
    pub function_delta: Option<u64>,
    /// Set only for a successful, uninterrupted machine instruction step.
    pub stepped_from_previous: bool,
}

fn display_character(c: char) -> bool {
    !c.is_control() && !matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

pub(crate) fn bounded_text(s: &str) -> String {
    s[..s.floor_char_boundary(MAX_TEXT)]
        .chars()
        .map(|c| if display_character(c) { c } else { ' ' })
        .collect()
}

fn valid_text(s: &str) -> bool {
    s.len() <= MAX_TEXT && s.chars().all(display_character)
}

fn json_len(item: &impl Serialize) -> Result<usize, String> {
    serde_json::to_vec(item)
        .map(|v| v.len())
        .map_err(|e| e.to_string())
}

impl RecordedStop {
    fn validate(&self, header: &TraceHeader, previous: Option<&Self>) -> Result<(), String> {
        if self.tid == 0
            || self.stop == 0
            || self.seq != previous.map_or(1, |p| p.seq + 1)
            || self.seq > header.config.max_stops as u64
            || previous.is_some_and(|p| self.stop <= p.stop || self.elapsed_us < p.elapsed_us)
            || header
                .started_ms
                .checked_add(self.elapsed_us / 1000)
                .is_none()
            || (self.stepped_from_previous
                && !previous
                    .is_some_and(|p| p.tid == self.tid && p.stop.checked_add(1) == Some(self.stop)))
        {
            return Err("Invalid stop sequence, timestamp or step provenance".into());
        }
        let size = self.bytes.len() as u64;
        if self.bytes.len() > MAX_INSTRUCTION
            || self.rip.checked_add(size).is_none()
            || self.function_delta.is_some_and(|delta| delta > self.rip)
            || !match (header.format, self.image) {
                (_, None) => true,
                (TraceFormat::Elf, Some(ImagePc::ElfOffset(offset))) => {
                    size != 0
                        && offset
                            .checked_add(size)
                            .is_some_and(|end| end <= header.image_size)
                }
                (TraceFormat::Pe, Some(ImagePc::PeEntryDelta(delta))) => {
                    size != 0 && delta.unsigned_abs() <= u64::from(u32::MAX)
                }
                _ => false,
            }
        {
            return Err("Invalid instruction or main image offset in trace".into());
        }
        // These fields are comparison keys. Accepting duplicates would let a
        // later row hide an earlier value in the snapshot viewer.
        let mut registers = std::collections::BTreeSet::new();
        if self.reason.is_empty()
            || !valid_text(&self.reason)
            || !valid_text(&self.instruction)
            || self.registers.len() > MAX_REGISTERS
            || self.registers.iter().any(|(k, v)| {
                k.is_empty()
                    || k.len() > 32
                    || !valid_text(k)
                    || !valid_text(v)
                    || !registers.insert(k.as_str())
            })
            || self.frames.len() > MAX_FRAMES
            || self
                .frames
                .iter()
                .any(|f| !valid_text(&f.function) || !valid_text(&f.module))
            || self.frames.windows(2).any(|w| w[0].level >= w[1].level)
            || self.modules.len() > MAX_MODULES
            || self.modules.iter().any(|m| !valid_text(&m.name))
            || self.modules.windows(2).any(|m| m[0].base >= m[1].base)
        {
            return Err("Invalid trace registers, stack, modules or text".into());
        }
        let register = |name: &str| {
            self.registers
                .iter()
                .find(|(key, _)| key == name)
                .and_then(|(_, value)| u64::from_str_radix(value.strip_prefix("0x")?, 16).ok())
        };
        if registers.contains("rip") && register("rip") != Some(self.rip) {
            return Err("Recorded instruction pointer disagrees with the register snapshot".into());
        }
        let stack = register("rsp");
        if self.memory.len() != header.config.ranges.len()
            || self.memory.iter().zip(&header.config.ranges).any(|(m, r)| {
                r.address.or(stack) != Some(m.address)
                    || m.bytes.as_ref().is_some_and(|b| {
                        b.len() != r.length || m.address.checked_add(r.length as u64).is_none()
                    })
            })
        {
            return Err("Trace memory does not match the selected ranges".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trace {
    pub header: TraceHeader,
    pub stops: Vec<Arc<RecordedStop>>,
}

impl Trace {
    pub(crate) fn new(header: TraceHeader) -> Result<Self, String> {
        header.validate()?;
        Ok(Self {
            header,
            stops: Vec::new(),
        })
    }

    /// The supervisor accounts for only the new stop. Keep the previous
    /// snapshot and byte counter intact if any admission check fails.
    pub(crate) fn push(&mut self, stop: RecordedStop, used: &mut usize) -> Result<(), String> {
        if self.stops.len() == self.header.config.max_stops {
            return Err("Recording reached the stop limit".into());
        }
        stop.validate(&self.header, self.stops.last().map(AsRef::as_ref))?;
        *used = account(*used, &stop)?;
        self.stops.push(Arc::new(stop));
        Ok(())
    }

    pub fn validate(&self) -> Result<(), String> {
        self.header.validate()?;
        if self.stops.is_empty() || self.stops.len() > self.header.config.max_stops {
            return Err("Invalid trace stop count".into());
        }
        let mut used = 0;
        let mut previous = None;
        for stop in &self.stops {
            stop.validate(&self.header, previous)?;
            used = account(used, stop)?;
            previous = Some(stop.as_ref());
        }
        Ok(())
    }
}

fn account(used: usize, stop: &RecordedStop) -> Result<usize, String> {
    let length = json_len(stop)?;
    if length > MAX_STOP_BYTES {
        return Err("Snapshot exceeds the 256 KiB stop limit".into());
    }
    used.checked_add(length)
        .filter(|&n| n <= MAX_TRACE_BYTES)
        .ok_or_else(|| "Recording reached the 32 MiB trace limit".into())
}

#[cfg(test)]
pub(super) fn sample_trace() -> Trace {
    let header = TraceHeader {
        sha256: "ab".repeat(32),
        image_size: 8192,
        format: TraceFormat::Elf,
        pid: 42,
        started_ms: 1_800_000_000_000,
        config: TraceConfig {
            max_stops: 512,
            ranges: vec![MemoryRange {
                address: None,
                length: 2,
            }],
        },
        attached: false,
    };
    let stops = (1..=3)
        .map(|seq| {
            let rip = 0x401000 + seq;
            Arc::new(RecordedStop {
                seq,
                stop: seq + 3,
                elapsed_us: (seq - 1) * 1000,
                tid: 1,
                rip,
                reason: if seq == 1 { "Entry" } else { "Step" }.into(),
                registers: vec![
                    ("rax".into(), format!("{seq:#x}")),
                    ("rsp".into(), "0x7000".into()),
                ],
                frames: vec![TraceFrame {
                    level: 0,
                    address: Some(rip),
                    function: "main".into(),
                    module: "sample".into(),
                }],
                modules: vec![TraceModule {
                    base: 0x400000,
                    name: "/fixture/sample".into(),
                }],
                modules_truncated: false,
                memory: vec![TraceMemory {
                    address: 0x7000,
                    bytes: (seq != 3).then_some(vec![0, seq as u8]),
                }],
                instruction: "nop".into(),
                bytes: vec![0x90],
                image: Some(ImagePc::ElfOffset(0x1000 + seq)),
                function_delta: Some(seq),
                stepped_from_previous: seq > 1,
            })
        })
        .collect();
    Trace { header, stops }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_order_and_false_continuity_are_rejected() {
        let trace = sample_trace();
        trace.validate().unwrap();
        for edit in [
            |s: &mut RecordedStop| s.seq += 1,
            |s: &mut RecordedStop| s.stop -= 1,
            |s: &mut RecordedStop| s.stop += 1,
            |s: &mut RecordedStop| s.elapsed_us = 1,
            |s: &mut RecordedStop| s.tid += 1,
            |s: &mut RecordedStop| s.image = Some(ImagePc::PeEntryDelta(0)),
            |s: &mut RecordedStop| s.image = Some(ImagePc::ElfOffset(8192)),
            |s: &mut RecordedStop| s.memory[0].bytes = Some(vec![0]),
            |s: &mut RecordedStop| s.memory[0].address += 1,
            |s: &mut RecordedStop| s.registers.push(("rip".into(), "0x1".into())),
            |s: &mut RecordedStop| s.reason.push('\n'),
            |s: &mut RecordedStop| s.registers.push(s.registers[0].clone()),
            |s: &mut RecordedStop| s.modules.push(s.modules[0].clone()),
        ] {
            let mut corrupt = trace.clone();
            edit(Arc::make_mut(&mut corrupt.stops[2]));
            assert!(corrupt.validate().is_err());
        }
        let mut gap = trace;
        let last = Arc::make_mut(&mut gap.stops[2]);
        last.stepped_from_previous = false;
        last.stop += 1;
        last.tid += 1;
        gap.validate().unwrap();
    }

    #[test]
    fn failed_admission_preserves_last_record_and_budget() {
        let mut sample = sample_trace();
        let stop = sample.stops.pop().unwrap();
        let before = sample.clone();
        let mut used = MAX_TRACE_BYTES - 1;
        assert!(sample.push((*stop).clone(), &mut used).is_err());
        assert_eq!(used, MAX_TRACE_BYTES - 1);
        assert_eq!(sample, before);
        used = 0;
        sample.header.config.max_stops = sample.stops.len();
        assert!(sample.push((*stop).clone(), &mut used).is_err());
        assert_eq!(used, 0);
        assert_eq!(sample.stops, before.stops);
    }

    #[test]
    fn capture_never_expands_memory_ranges_or_truncates_utf8_mid_character() {
        let mut trace = sample_trace();
        let range = &mut trace.header.config.ranges[0];
        range.address = Some(u64::MAX);
        assert!(trace.header.config.validate().is_err());
        trace.header.config.ranges[0].address = Some(0x8000);
        assert!(trace.validate().is_err());
        let text = bounded_text(&format!("\t{}é", "a".repeat(MAX_TEXT - 2)));
        assert_eq!(text.len(), MAX_TEXT - 1);
        assert!(valid_text(&text));
    }
}
