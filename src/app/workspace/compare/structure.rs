//! Compare only worker-computed, resident CFGs. Verify instruction spans in
//! the same bounded file pass used for image differences. The finished report
//! keeps address pairs and weak identities, never a second copy of the graphs.
use super::*;
use crate::result_store::Stored;
use std::{collections::BTreeSet, ops::Range, sync::Weak};

mod shape;

const MAX_INSTRUCTIONS: usize = 32_768;
const MAX_CONTROLS: usize = 65_536;
const MAX_TEXT: usize = 2 * 1024 * 1024;
const CHANGED: &str = "Function results changed. Compare again.";
const MISMATCH: &str = "A graph contains an instruction that disagrees with the retained image.";

type Graph = Shared<PreparedGraph>;

struct Span {
    file: Range<u64>,
    graph: usize,
    row: usize,
}

pub(super) struct Capture {
    architecture: String,
    graphs: Vec<Graph>,
    names: Vec<String>,
    epoch: u64,
    skipped: usize,
    graph: usize,
    row: usize,
    text: usize,
    spans: Vec<Span>,
    verified: usize,
    error: Option<&'static str>,
}

impl Capture {
    pub(super) fn new(app: &DesktopApp, info: &BinaryInfo) -> Self {
        let mut seen = BTreeSet::new();
        let mut graphs = Vec::new();
        let mut names = Vec::new();
        let mut instructions = 0;
        let mut controls = 0;
        let mut skipped = 0;
        let displayed = app
            .graph
            .as_ref()
            .filter(|g| app.result_scope == Some(g.address()))
            .map(|g| {
                (
                    g.clone(),
                    if app.cached_graph {
                        ResultOrigin::Saved
                    } else {
                        ResultOrigin::Computed
                    },
                )
            });
        let resident = app
            .results
            .snapshot()
            .into_iter()
            .filter_map(|hit| hit.graph);
        for (graph, origin) in displayed.into_iter().chain(resident) {
            if !seen.insert(graph.address()) {
                continue;
            }
            let view = graph.view();
            let rows = graph.listing().len();
            let flow = view.edges.len() + view.calls.len();
            let Some(entry) = function_at(&info.functions, view.address) else {
                skipped += 1;
                continue;
            };
            if origin != ResultOrigin::Computed
                || !view.warnings.is_empty()
                || rows < 4
                || instructions + rows > MAX_INSTRUCTIONS
                || controls + flow > MAX_CONTROLS
                || graphs.len() >= crate::project::MAX_SAVED_FUNCTIONS
            {
                skipped += 1;
                continue;
            }
            names.push(format!(
                "{:#x}  {}",
                entry.address,
                theme::display_label(&crop(&entry.name, 128))
            ));
            graphs.push(graph);
            instructions += rows;
            controls += flow;
        }
        Self {
            architecture: info.architecture.clone(),
            graphs,
            names,
            epoch: app.results.graph_epoch(),
            skipped,
            graph: 0,
            row: 0,
            text: 0,
            spans: Vec::with_capacity(instructions),
            verified: 0,
            error: None,
        }
    }

    pub(super) fn capture(&mut self, info: &BinaryInfo, batch: usize) -> bool {
        for _ in 0..batch {
            let Some(graph) = self.graphs.get(self.graph) else {
                return true;
            };
            let listing = graph.listing();
            let Some(insn) = listing.get(self.row) else {
                self.error = Some(MISMATCH);
                return true;
            };
            let Some(file) = observed::instruction_span(info, insn) else {
                self.error = Some(MISMATCH);
                return true;
            };
            self.text = self
                .text
                .saturating_add(insn.mnemonic.len())
                .saturating_add(insn.operands.len());
            if self.text > MAX_TEXT {
                self.error =
                    Some("Structural comparison exceeds 2 MiB of instruction text per side.");
                return true;
            }
            self.spans.push(Span {
                file,
                graph: self.graph,
                row: self.row,
            });
            self.row += 1;
            if self.row == listing.len() {
                self.graph += 1;
                self.row = 0;
            }
        }
        self.graph == self.graphs.len()
    }

    pub(super) fn prepare(&mut self) {
        self.spans.sort_unstable_by_key(|s| s.file.start);
    }

    pub(super) fn verify(&mut self, offset: u64, bytes: &[u8]) {
        if self.error.is_some() {
            return;
        }
        let end = offset + bytes.len() as u64;
        for span in &self.spans[self.verified..] {
            if span.file.start >= end {
                break;
            }
            let a = span.file.start.max(offset);
            let b = span.file.end.min(end);
            if a >= b {
                continue;
            }
            let actual = &bytes[(a - offset) as usize..(b - offset) as usize];
            let instruction = self.graphs[span.graph]
                .listing()
                .get(span.row)
                .expect("captured row");
            let expected =
                &instruction.bytes[(a - span.file.start) as usize..(b - span.file.start) as usize];
            if expected != actual {
                self.error = Some(MISMATCH);
                return;
            }
        }
        while self
            .spans
            .get(self.verified)
            .is_some_and(|s| s.file.end <= end)
        {
            self.verified += 1;
        }
    }
}

pub(super) struct Pair {
    pub entries: [u64; 2],
    pub captions: [String; 2],
    pub blocks: usize,
    pub identical: usize,
    pub sites: Vec<[u64; 2]>,
    graphs: [Weak<Stored<PreparedGraph>>; 2],
}

impl Pair {
    pub(super) fn matches(&self, query: &str, changed: bool) -> bool {
        (!changed || self.identical < self.sites.len())
            && (query.is_empty()
                || self
                    .captions
                    .iter()
                    .any(|s| s.to_lowercase().contains(query)))
    }

    fn resolve(&self, app: &DesktopApp, ids: [u64; 2]) -> Option<[Graph; 2]> {
        let get = |side: usize| {
            let program = app.program_by_id(ids[side])?;
            let entry = self.entries[side];
            let current = program
                .graph
                .as_ref()
                .filter(|g| {
                    !program.cached_graph
                        && program.result_scope == Some(entry)
                        && g.address() == entry
                })
                .cloned()
                .or_else(|| {
                    program
                        .results
                        .preview(entry)?
                        .graph
                        .filter(|(_, origin)| *origin == ResultOrigin::Computed)
                        .map(|(g, _)| g)
                })?;
            Weak::ptr_eq(&self.graphs[side], &Arc::downgrade(&current)).then_some(current)
        };
        Some([get(0)?, get(1)?])
    }
}

#[derive(Default)]
pub(super) struct Report {
    pub pairs: Vec<Pair>,
    pub examined: [usize; 2],
    pub skipped: [usize; 2],
    pub ambiguous: usize,
    pub reason: Option<&'static str>,
    epochs: [u64; 2],
}

impl Report {
    fn unavailable(reason: &'static str) -> Self {
        Self {
            reason: Some(reason),
            ..Self::default()
        }
    }

    fn current(&self, app: &DesktopApp, ids: [u64; 2]) -> bool {
        self.reason.is_none()
            && ids.into_iter().enumerate().all(|(side, id)| {
                app.program_by_id(id)
                    .is_some_and(|p| p.results.graph_epoch() == self.epochs[side])
            })
    }

    pub(super) fn expire(&mut self, app: &DesktopApp, ids: [u64; 2]) {
        if self.reason.is_none() && !self.pairs.is_empty() && !self.current(app, ids) {
            *self = Self::unavailable(CHANGED);
        }
    }

    pub(super) fn review(
        &self,
        app: &mut DesktopApp,
        ids: [u64; 2],
        side: usize,
        row: usize,
        ctx: &egui::Context,
    ) -> Result<(), String> {
        if side > 1 || !self.current(app, ids) {
            return Err(CHANGED.into());
        }
        let pair = self.pairs.get(row).ok_or(CHANGED)?;
        let graphs = pair.resolve(app, ids).ok_or(CHANGED)?;
        app.review_structure(ids, side, graphs, &pair.sites, ctx)
    }
}

struct Candidate {
    caption: String,
    graph: Graph,
    order: Vec<u64>,
}

pub(super) fn compare(sides: [Capture; 2], cancel: &AtomicBool) -> Result<Report, String> {
    if sides[0].architecture != sides[1].architecture {
        return Ok(Report::unavailable(
            "Structural comparison requires matching architectures.",
        ));
    }
    let mut report = Report::default();
    let mut slots = BTreeMap::<shape::Key, [Vec<Candidate>; 2]>::new();
    for (side, capture) in sides.into_iter().enumerate() {
        if let Some(reason) = capture.error {
            return Ok(Report::unavailable(reason));
        }
        if capture.verified != capture.spans.len() || capture.graph != capture.graphs.len() {
            return Ok(Report::unavailable(MISMATCH));
        }
        report.epochs[side] = capture.epoch;
        report.skipped[side] = capture.skipped;
        for (graph, caption) in capture.graphs.into_iter().zip(capture.names) {
            if cancel.load(Ordering::Relaxed) {
                return Err("Comparison canceled".into());
            }
            let Some((key, order)) = shape::key(graph.view()) else {
                report.skipped[side] += 1;
                continue;
            };
            report.examined[side] += 1;
            slots.entry(key).or_default()[side].push(Candidate {
                caption,
                graph,
                order,
            });
        }
    }
    for [mut left, mut right] in slots.into_values() {
        if cancel.load(Ordering::Relaxed) {
            return Err("Comparison canceled".into());
        }
        if left.is_empty() || right.is_empty() {
            continue;
        }
        if left.len() != 1 || right.len() != 1 {
            report.ambiguous += 1;
            continue;
        }
        let a = left.pop().unwrap();
        let b = right.pop().unwrap();
        let sites: Vec<_> = a
            .order
            .into_iter()
            .zip(b.order)
            .map(|(left, right)| [left, right])
            .collect();
        fn instruction(graph: &Graph, pc: u64) -> &[u8] {
            let listing = graph.listing();
            listing
                .position(pc)
                .and_then(|row| listing.get(row))
                .expect("verified instruction")
                .bytes
                .as_slice()
        }
        let identical = sites
            .iter()
            .filter(|p| instruction(&a.graph, p[0]) == instruction(&b.graph, p[1]))
            .count();
        report.pairs.push(Pair {
            entries: [a.graph.address(), b.graph.address()],
            captions: [a.caption, b.caption],
            blocks: a.graph.view().blocks.len(),
            identical,
            sites,
            graphs: [Arc::downgrade(&a.graph), Arc::downgrade(&b.graph)],
        });
    }
    report.pairs.sort_unstable_by_key(|pair| pair.entries);
    Ok(report)
}
