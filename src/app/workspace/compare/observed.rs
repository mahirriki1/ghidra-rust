//! Compare only instructions observed in two current worker graphs. Hold
//! their existing cache charges during verification, then keep weak references
//! for freshness. A report must never pin two potentially large graphs.
use super::*;
use crate::result_store::Stored;
use std::sync::Weak;

const MAX_ROWS: usize = 4_096;
const NEED_VIEWS: &str = "Open one function in each program, then compare again.";
const SAVED: &str = "Refresh both functions before comparing saved analysis.";
const INVALID: &str = "An observed instruction is not backed by executable file bytes.";
const MISMATCH: &str = "Observed instruction bytes differ from the retained image.";
const CHANGED: &str = "An open function changed. Compare again.";

struct Span {
    offset: u64,
    end: u64,
    row: usize,
}

struct Input {
    architecture: String,
    graph: Shared<PreparedGraph>,
    spans: Vec<Span>,
    verified: usize,
}

pub(super) struct Capture(Result<Input, &'static str>);

impl Capture {
    pub fn new(app: &DesktopApp, info: &BinaryInfo) -> Self {
        let Some(graph) = app
            .graph
            .as_ref()
            .filter(|g| !g.listing().is_empty() && app.result_scope == Some(g.address()))
        else {
            return Self(Err(NEED_VIEWS));
        };
        if app.cached_graph {
            return Self(Err(SAVED));
        }
        if graph.listing().len() > MAX_ROWS {
            return Self(Err(
                "Open function comparison is limited to 4,096 instructions per side.",
            ));
        }
        Self(Ok(Input {
            architecture: info.architecture.clone(),
            graph: graph.clone(),
            spans: Vec::new(),
            verified: 0,
        }))
    }

    pub fn capture(&mut self, info: &BinaryInfo, batch: usize) -> bool {
        let Ok(input) = &mut self.0 else { return true };
        let listing = input.graph.listing();
        let end = (input.spans.len() + batch).min(listing.len());
        for row in input.spans.len()..end {
            let Some(span) = listing.get(row).and_then(|inst| span(info, inst, row)) else {
                self.0 = Err(INVALID);
                return true;
            };
            input.spans.push(span);
        }
        end == listing.len()
    }

    pub fn prepare(&mut self) {
        if let Ok(input) = &mut self.0 {
            input.spans.sort_unstable_by_key(|s| s.offset);
        }
    }

    /// Check every covered part, including instructions crossing a read page.
    pub fn verify(&mut self, offset: u64, bytes: &[u8]) {
        let Ok(input) = &mut self.0 else { return };
        let end = offset + bytes.len() as u64;
        let listing = input.graph.listing();
        for span in &input.spans[input.verified..] {
            if span.offset >= end {
                break;
            }
            let start = offset.max(span.offset);
            let stop = end.min(span.end);
            if start < stop {
                let actual = &bytes[(start - offset) as usize..(stop - offset) as usize];
                let expected = &listing.get(span.row).expect("captured immutable row").bytes;
                if actual
                    != &expected[(start - span.offset) as usize..(stop - span.offset) as usize]
                {
                    self.0 = Err(MISMATCH);
                    return;
                }
            }
        }
        while input
            .spans
            .get(input.verified)
            .is_some_and(|s| s.end <= end)
        {
            input.verified += 1;
        }
    }
}

fn span(info: &BinaryInfo, inst: &Instruction, row: usize) -> Option<Span> {
    let range = instruction_span(info, inst)?;
    Some(Span {
        offset: range.start,
        end: range.end,
        row,
    })
}

pub(super) fn instruction_span(
    info: &BinaryInfo,
    inst: &Instruction,
) -> Option<std::ops::Range<u64>> {
    if !(1..=MAX_INSTRUCTION_BYTES).contains(&inst.bytes.len())
        || !crate::call_analysis::code_address(info, inst.address)
    {
        return None;
    }
    let idx = info.sections.partition_point(|s| s.address <= inst.address);
    let section = info.sections.get(idx.checked_sub(1)?)?;
    let len = inst.bytes.len() as u64;
    if !section.backs(inst.address, len) {
        return None;
    }
    let offset = section.file_offset_at(inst.address)?;
    let end = offset.checked_add(len)?;
    (end <= info.file_len).then_some(offset..end)
}

pub(super) struct Site {
    pub address: u64,
    pub bytes: Vec<u8>,
    pub text: String,
}

impl Site {
    fn from_instruction(i: &Instruction) -> Self {
        let text = format!("{} {}", crop(&i.mnemonic, 32), crop(&i.operands, 96));
        Self {
            address: i.address,
            bytes: i.bytes.clone(),
            text: crop(&theme::display_label(text.trim_end()), 128),
        }
    }
}

pub(super) struct Difference {
    pub offset: i128,
    pub sides: [Option<Site>; 2],
}

#[derive(Default)]
pub(super) struct Report {
    pub reason: Option<&'static str>,
    pub entries: [u64; 2],
    pub unchanged: usize,
    pub rows: Vec<Difference>,
    graphs: [Weak<Stored<PreparedGraph>>; 2],
}

impl Report {
    fn unavailable(reason: &'static str) -> Self {
        Self {
            reason: Some(reason),
            ..Default::default()
        }
    }

    pub fn current(&self, app: &DesktopApp, ids: [u64; 2]) -> bool {
        self.reason.is_none()
            && ids.into_iter().enumerate().all(|(side, id)| {
                app.program_by_id(id).is_some_and(|program| {
                    !program.cached_graph
                        && program.result_scope == Some(self.entries[side])
                        && program
                            .graph
                            .as_ref()
                            .is_some_and(|g| Weak::ptr_eq(&self.graphs[side], &Arc::downgrade(g)))
                })
            })
    }

    pub fn expire(&mut self, app: &DesktopApp, ids: [u64; 2]) {
        if self.reason.is_none() && !self.current(app, ids) {
            *self = Self::unavailable(CHANGED);
        }
    }
}

pub(super) fn compare(
    left: Capture,
    right: Capture,
    cancel: &AtomicBool,
) -> Result<Report, String> {
    let (a, b) = match (left.0, right.0) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(reason), _) | (_, Err(reason)) => return Ok(Report::unavailable(reason)),
    };
    if a.architecture != b.architecture {
        return Ok(Report::unavailable(
            "Choose programs with the same architecture.",
        ));
    }
    let mut report = Report {
        entries: [a.graph.address(), b.graph.address()],
        graphs: [Arc::downgrade(&a.graph), Arc::downgrade(&b.graph)],
        ..Default::default()
    };
    let mut by_offset = BTreeMap::<i128, [Option<&Instruction>; 2]>::new();
    let sources = [a, b];
    for (side, input) in sources.iter().enumerate() {
        let listing = input.graph.listing();
        if input.verified != listing.len() {
            return Ok(Report::unavailable(INVALID));
        }
        for instruction in listing.iter() {
            if cancel.load(Ordering::Relaxed) {
                return Err("Comparison canceled".into());
            }
            let delta = i128::from(instruction.address) - i128::from(report.entries[side]);
            if by_offset.entry(delta).or_default()[side]
                .replace(instruction)
                .is_some()
            {
                return Ok(Report::unavailable(INVALID));
            }
        }
    }
    for (offset, sides) in by_offset {
        if cancel.load(Ordering::Relaxed) {
            return Err("Comparison canceled".into());
        }
        if matches!(sides, [Some(x), Some(y)] if x.bytes == y.bytes) {
            report.unchanged += 1;
        } else {
            report.rows.push(Difference {
                offset,
                sides: sides.map(|side| side.map(Site::from_instruction)),
            });
        }
    }
    Ok(report)
}
