//! Count sampled stops in a fresh worker's instruction graphs. The trace supplies
//! observations and relocation hints only. It never supplies a path or a graph.
use super::{ImagePc, RecordedStop, Trace, TraceFormat};
use crate::{
    client::WorkerClient,
    headless::{CancellationToken, Options, exchange_until},
    listing_edits::Definitions,
    model::{
        BinaryInfo, EdgeKind, FunctionView, ListingBinding, MAX_ANALYSIS_FUNCTIONS,
        MAX_FUNCTION_NAME_BYTES, MAX_LISTING_FUNCTIONS, Request, Response, SectionInfo,
        WORKER_REQUEST_TIMEOUT, function_at,
    },
    project::{EmbeddedBinary, validate_info, validate_view},
    session::BinaryProtection,
    type_replay::Replay,
    type_store::history::ProjectTypes,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::Arc,
    time::Instant,
};

/// All addresses are static. Counts refer to stops, including repeated stops
/// at a single RIP. They cannot establish total executions or function calls.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Coverage {
    pub instructions: BTreeMap<u64, u64>,
    /// (Function, basic block) → samples.
    pub blocks: BTreeMap<(u64, u64), u64>,
    pub functions: BTreeMap<u64, u64>,
    /// (Terminal instruction, destination) → single-step CFG transitions,
    /// including fallthrough. Continuing between two stops contributes none.
    pub branches: BTreeMap<(u64, u64), u64>,
    /// (Function, instruction) for each stop, in trace order.
    pub locations: Vec<Option<(u64, u64)>>,
    /// Verified basic block per sample, and the destination of the observed
    /// single-step transition leaving that sample, when present.
    pub block_at: Vec<Option<u64>>,
    pub branch_to: Vec<Option<u64>>,
    pub matched: usize,
    /// Function inventory or candidate limit, unavailable graph, or graph warning.
    pub limited: bool,
}

/// Run on a background thread. A project backed by a private extracted image
/// must pass its lease along with the bound static source.
pub fn analyze(
    trace: &Trace,
    source: &BinaryProtection,
    lease: Option<EmbeddedBinary>,
    cancel: &CancellationToken,
) -> Result<Coverage, String> {
    analyze_pair(trace, None, source, lease, cancel).map(|(current, _)| current)
}

/// Compare recordings against one worker snapshot and the same candidate
/// graphs. Unrelated images cannot be compared by their numeric addresses.
pub fn analyze_pair(
    trace: &Trace,
    baseline: Option<&Trace>,
    source: &BinaryProtection,
    lease: Option<EmbeddedBinary>,
    cancel: &CancellationToken,
) -> Result<(Coverage, Option<Coverage>), String> {
    let executable = std::env::current_exe().map_err(|e| e.to_string())?;
    analyze_pair_with_executable(trace, baseline, source, lease, cancel, &executable)
}

/// Integration tests supply a trusted worker executable instead of the test harness.
#[doc(hidden)]
pub fn analyze_with_executable(
    trace: &Trace,
    source: &BinaryProtection,
    lease: Option<EmbeddedBinary>,
    cancel: &CancellationToken,
    executable: &Path,
) -> Result<Coverage, String> {
    analyze_pair_with_executable(trace, None, source, lease, cancel, executable)
        .map(|(current, _)| current)
}

#[doc(hidden)]
pub fn analyze_pair_with_executable(
    trace: &Trace,
    baseline: Option<&Trace>,
    source: &BinaryProtection,
    lease: Option<EmbeddedBinary>,
    cancel: &CancellationToken,
    executable: &Path,
) -> Result<(Coverage, Option<Coverage>), String> {
    verify(
        trace,
        baseline,
        source,
        lease,
        cancel,
        executable,
        &Listing::default(),
    )
}

/// Desktop checks replay the committed project, never a saved graph or
/// instructions from the trace. Standalone callers use the loader's listing.
#[derive(Default)]
pub(crate) struct Listing {
    pub(crate) definitions: Definitions,
    types: Option<Replay>,
}

impl Listing {
    pub(crate) fn snapshot(definitions: &Definitions, types: &ProjectTypes, image: &str) -> Self {
        // Keep only the immutable replay bytes needed for formatted data.
        // The verification job has no use for type edit history or sources.
        Self {
            definitions: definitions.clone(),
            types: if definitions.formats().is_empty() {
                None
            } else {
                Replay::new(types, image, &[])
            },
        }
    }
}

pub(crate) fn verify(
    trace: &Trace,
    baseline: Option<&Trace>,
    source: &BinaryProtection,
    lease: Option<EmbeddedBinary>,
    cancel: &CancellationToken,
    executable: &Path,
    listing: &Listing,
) -> Result<(Coverage, Option<Coverage>), String> {
    let deadline = Instant::now() + WORKER_REQUEST_TIMEOUT;
    if baseline.is_some_and(|other| !trace.header.same_image(&other.header)) {
        return Err("Coverage comparison requires recordings of the same binary".into());
    }
    source
        .ensure_bound(&trace.header.sha256)
        .map_err(|_| "Open the same binary as the recording to verify coverage")?;
    for recording in std::iter::once(trace).chain(baseline) {
        check_active(cancel, deadline)?;
        recording.validate()?;
    }
    check_active(cancel, deadline)?;
    let mut worker = WorkerClient::start_using_executable_options(
        eframe::egui::Context::default(),
        source.path(),
        executable,
        None,
        false,
    )?;
    if let Some(lease) = lease {
        worker.retain_source(Arc::new(lease));
    }
    let result = collect(
        trace,
        baseline,
        source,
        &mut worker,
        cancel,
        deadline,
        listing,
    );
    worker.stop_and_wait()?;
    result
}

fn check_active(cancel: &CancellationToken, deadline: Instant) -> Result<(), String> {
    if cancel.is_cancelled() || Instant::now() >= deadline {
        return Err("Coverage cancelled or timed out".into());
    }
    Ok(())
}

fn collect(
    trace: &Trace,
    baseline: Option<&Trace>,
    source: &BinaryProtection,
    worker: &mut WorkerClient,
    cancel: &CancellationToken,
    deadline: Instant,
    listing: &Listing,
) -> Result<(Coverage, Option<Coverage>), String> {
    let opened = worker.protection();
    if !source.same_source(&opened) {
        return Err("Static image was replaced. Reopen it to verify coverage".into());
    }
    let options = Options {
        cancellation: cancel.clone(),
        ..Default::default()
    };
    // One absolute deadline covers opening and all subsequent graph batches.
    let mut request = |message| {
        check_active(cancel, deadline)?;
        exchange_until(worker, message, deadline, &options).map_err(|e| e.message)
    };
    let Response::Opened { mut info, .. } = request(Request::Open {
        loader: Default::default(),
        path: opened
            .path()
            .to_str()
            .ok_or("Expected a UTF-8 binary path")?
            .into(),
        debug: crate::debug_info::DebugOptions {
            enabled: false,
            companion_path: None,
            skip: Vec::new(),
        },
    })?
    else {
        return Err("Unexpected coverage worker open reply".into());
    };
    let ranges = validate_info(&info, MAX_FUNCTION_NAME_BYTES, true)?;
    source.verify_identity(&info)?;
    let format = match trace.header.format {
        TraceFormat::Elf => "ELF",
        TraceFormat::Pe => "PE",
    };
    if info.sha256 != trace.header.sha256
        || info.file_len != trace.header.image_size
        || info.format != format
        || info.architecture != "x86-64"
    {
        return Err("Coverage requires the exact recorded x86-64 image".into());
    }
    let definitions = &listing.definitions;
    let decoded = if let Some(sync) = definitions.sync_request(&info.sha256) {
        let decoded = definitions.accept(&info, request(sync)?)?;
        // Use the same projected entry set as the new worker. This excludes
        // removed functions and admits manually created ones.
        definitions.project_inventory(&mut info.functions, &[])?;
        if !definitions.formats().is_empty() {
            let mut replay = listing
                .types
                .clone()
                .ok_or("Missing storage types for the formatted listing")?;
            loop {
                let reply = request(replay.request())?;
                if replay.accept(reply)?.is_some() {
                    break;
                }
            }
        }
        decoded.instructions
    } else {
        Vec::new()
    };
    // Compare against the independently verified retained bytes, even if a
    // worker returned plausible metadata. Drop the copy before fetching CFGs.
    let (mut evidence, candidates) = {
        check_active(cancel, deadline)?;
        let snapshot = source.verified_snapshot()?;
        if snapshot.len() as u64 != info.file_len {
            return Err("Coverage worker reported a different image length".into());
        }
        Evidence::plan(trace, baseline, &info, &snapshot, definitions)
    };
    let mut next = 0;
    while next < candidates.len() {
        let entries = &candidates[next..candidates.len().min(next + MAX_LISTING_FUNCTIONS)];
        let sent = ListingBinding {
            generation: 1,
            token: next as u64 + 1,
        };
        let Response::Listing { binding, outcomes } = request(Request::Listing {
            binding: sent,
            entries: entries.to_vec(),
        })?
        else {
            return Err("Unexpected coverage worker graph reply".into());
        };
        // A listing reply may process only a nonempty prefix.
        if binding != sent || outcomes.is_empty() || outcomes.len() > entries.len() {
            return Err("Invalid coverage graph batch".into());
        }
        next += outcomes.len();
        for (outcome, &entry) in outcomes.into_iter().zip(entries) {
            if outcome.entry != entry || outcome.view.as_ref().is_some_and(|v| v.address != entry) {
                return Err("Coverage worker answered a different function".into());
            }
            if let Some(view) = outcome.view {
                validate_view(&view, &ranges, &info)?;
                definitions.validate_live_view(&view, &decoded)?;
                evidence.observe(&view);
            } else {
                evidence.limited = true;
            }
        }
    }
    check_active(cancel, deadline)?;
    Ok((
        evidence.count(&evidence.current),
        evidence
            .baseline
            .as_ref()
            .map(|other| evidence.count(other)),
    ))
}

/// Virtual sections are ordered and disjoint after validate_info. File ranges
/// can overlap. Among ranges starting before an instruction ends, exactly one
/// may extend past its start. Keep the two largest ends for each prefix so a
/// nested alias invalidates only the instructions it actually touches.
#[derive(Clone, Copy)]
struct Prefix<'a> {
    start: u64,
    farthest: &'a SectionInfo,
    second_end: u64,
}

struct FileSpans<'a>(Vec<Prefix<'a>>);

impl<'a> FileSpans<'a> {
    fn new(info: &'a BinaryInfo) -> Self {
        let mut spans: Vec<_> = info
            .sections
            .iter()
            .filter(|s| s.file_size != 0)
            .map(|s| Prefix {
                start: s.file_offset,
                farthest: s,
                second_end: 0,
            })
            .collect();
        spans.sort_unstable_by_key(|span| span.start);
        let end = |s: &SectionInfo| s.file_offset.saturating_add(s.file_size);
        for i in 1..spans.len() {
            let previous = spans[i - 1];
            let next = &mut spans[i];
            if end(previous.farthest) >= end(next.farthest) {
                next.second_end = previous.second_end.max(end(next.farthest));
                next.farthest = previous.farthest;
            } else {
                next.second_end = end(previous.farthest);
            }
        }
        Self(spans)
    }

    fn resolve(&self, info: &BinaryInfo, file: &[u8], stop: &RecordedStop) -> Option<u64> {
        let offset = match stop.image? {
            ImagePc::ElfOffset(offset) => offset,
            ImagePc::PeEntryDelta(delta) => {
                let pc = info.entry.checked_add_signed(delta)?;
                crate::file_offsets::offset_of(&info.sections, pc)?
            }
        };
        let len = stop.bytes.len() as u64;
        let end = offset.checked_add(len)?;
        let i = self.0.partition_point(|span| span.start < end);
        let span = self.0.get(i.checked_sub(1)?)?;
        let section = span.farthest;
        let pc = section
            .address
            .checked_add(offset.checked_sub(section.file_offset)?)?;
        (section.executable
            && span.second_end <= offset
            && section.backs(pc, len)
            && file.get(usize::try_from(offset).ok()?..usize::try_from(end).ok()?)? == stop.bytes)
            .then_some(pc)
    }
}

enum Site {
    Pending,
    Found {
        function: u64,
        block: u64,
        bytes: Vec<u8>,
    },
    Ambiguous,
}

struct Samples<'a> {
    trace: &'a Trace,
    pcs: Vec<Option<u64>>,
}

impl Samples<'_> {
    fn step(&self, i: usize) -> Option<(u64, u64)> {
        // Trace validation already requires sequential stops of the same thread.
        // A transition between two loads of the image has no shared load bias.
        let previous = i.checked_sub(1)?;
        let before = &self.trace.stops[previous];
        let after = &self.trace.stops[i];
        let (from, to) = (self.pcs[previous]?, self.pcs[i]?);
        (after.stepped_from_previous
            && i128::from(before.rip) - i128::from(from) == i128::from(after.rip) - i128::from(to))
        .then_some((from, to))
    }
}

// Only retain sites and potential transitions present in the recordings.
// No graph survives its batch. Both maps are bounded by the number of stops.
struct Evidence<'a> {
    current: Samples<'a>,
    baseline: Option<Samples<'a>>,
    sites: BTreeMap<u64, Site>,
    edges: BTreeMap<(u64, u64), bool>,
    limited: bool,
}

impl<'a> Evidence<'a> {
    fn plan(
        trace: &'a Trace,
        baseline: Option<&'a Trace>,
        info: &BinaryInfo,
        file: &[u8],
        definitions: &Definitions,
    ) -> (Self, Vec<u64>) {
        let spans = FileSpans::new(info);
        let map = |trace: &'a Trace| Samples {
            trace,
            pcs: trace
                .stops
                .iter()
                .map(|s| spans.resolve(info, file, s))
                .collect(),
        };
        let current = map(trace);
        let baseline = baseline.map(map);
        let mut sites = BTreeMap::new();
        let mut edges = BTreeMap::new();
        let mut entries = BTreeSet::new();
        let mut limited = info.functions_truncated;
        // Alternate in sequence order under a single worker-query budget.
        let count = current
            .pcs
            .len()
            .max(baseline.as_ref().map_or(0, |b| b.pcs.len()));
        for i in 0..count {
            for session in std::iter::once(&current).chain(&baseline) {
                let Some(&Some(pc)) = session.pcs.get(i) else {
                    continue;
                };
                sites.insert(pc, Site::Pending);
                if let Some(pair) = session.step(i) {
                    edges.insert(pair, false);
                }
                // Displacement and preceding symbol are only candidates for asking
                // the worker. Neither assigns ownership or creates an instruction.
                // A disconnected manual body can be far from its entry, with
                // other symbols between them. Still require the exact worker PC.
                let owner = definitions.instruction_owner(pc);
                let symbol = session.trace.stops[i]
                    .function_delta
                    .and_then(|d| pc.checked_sub(d))
                    .filter(|&a| function_at(&info.functions, a).is_some());
                let n = info.functions.partition_point(|f| f.address <= pc);
                let preceding = info.functions[..n].last().map(|f| f.address);
                for candidate in [owner, symbol, preceding].into_iter().flatten() {
                    if !definitions.allows_pc(candidate, pc) {
                        continue;
                    }
                    if entries.len() < MAX_ANALYSIS_FUNCTIONS {
                        entries.insert(candidate);
                    } else if !entries.contains(&candidate) {
                        limited = true;
                    }
                }
            }
        }
        (
            Self {
                current,
                baseline,
                sites,
                edges,
                limited,
            },
            entries.into_iter().collect(),
        )
    }

    fn observe(&mut self, view: &FunctionView) {
        self.limited |= !view.warnings.is_empty();
        let mut terminals = BTreeMap::new();
        for block in &view.blocks {
            if let Some(last) = block.instructions.last() {
                terminals.insert(block.address, last.address);
            }
            for instruction in &block.instructions {
                if let Some(site) = self.sites.get_mut(&instruction.address) {
                    *site = match site {
                        Site::Pending => Site::Found {
                            function: view.address,
                            block: block.address,
                            bytes: instruction.bytes.clone(),
                        },
                        _ => Site::Ambiguous,
                    };
                }
            }
        }
        for edge in &view.edges {
            if edge.kind != EdgeKind::Unknown
                && let Some(&from) = terminals.get(&edge.source)
                && let Some(to) = edge.target
                && let Some(confirmed) = self.edges.get_mut(&(from, to))
            {
                *confirmed = true;
            }
        }
    }

    fn count(&self, session: &Samples<'_>) -> Coverage {
        let mut result = Coverage {
            limited: self.limited,
            locations: vec![None; session.pcs.len()],
            block_at: vec![None; session.pcs.len()],
            branch_to: vec![None; session.pcs.len()],
            ..Default::default()
        };
        for (i, &pc) in session.pcs.iter().enumerate() {
            let Some(pc) = pc else { continue };
            let Some(Site::Found {
                function,
                block,
                bytes,
            }) = self.sites.get(&pc)
            else {
                continue;
            };
            if *bytes != session.trace.stops[i].bytes {
                continue;
            }
            result.matched += 1;
            result.locations[i] = Some((*function, pc));
            result.block_at[i] = Some(*block);
            *result.functions.entry(*function).or_default() += 1;
            *result.blocks.entry((*function, *block)).or_default() += 1;
            *result.instructions.entry(pc).or_default() += 1;
            if i > 0
                && result.locations[i - 1].is_some()
                && *block == pc
                && let Some(pair) = session.step(i)
                && self.edges.get(&pair) == Some(&true)
            {
                *result.branches.entry(pair).or_default() += 1;
                result.branch_to[i - 1] = Some(pc);
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{BasicBlock, Edge, FunctionInfo, Instruction};

    const ENTRY: u64 = 0x401000;
    const OFFSET: u64 = 0x1000;

    fn fixture() -> (Trace, BinaryInfo, Vec<u8>, FunctionView) {
        // nop / jnz +2 / jmp -5 / ret. The observed path starts at the
        // conditional, falls through, then jumps to the top of the loop.
        let code = [0x90, 0x75, 0x02, 0xeb, 0xfb, 0xc3];
        let mut trace = super::super::sample_trace();
        let mut file = vec![0; trace.header.image_size as usize];
        file[OFFSET as usize..][..code.len()].copy_from_slice(&code);
        let info = BinaryInfo {
            loader: Default::default(),
            path: String::new(),
            architecture: "x86-64".into(),
            format: "ELF".into(),
            entry: ENTRY,
            file_len: trace.header.image_size,
            sha256: trace.header.sha256.clone(),
            source_identity: None,
            sections: vec![SectionInfo {
                arm_mode: None,
                name: ".text".into(),
                address: ENTRY,
                size: 32,
                file_offset: OFFSET,
                file_size: code.len() as u64,
                executable: true,
            }],
            functions: vec![FunctionInfo {
                address: ENTRY,
                name: "fixture".into(),
            }],
            functions_truncated: false,
            warnings: vec![],
        };
        let ins = |offset: usize, size: usize| Instruction {
            address: ENTRY + offset as u64,
            bytes: code[offset..offset + size].to_vec(),
            mnemonic: String::new(),
            operands: String::new(),
        };
        let edge = |source: u64, target: u64, kind| Edge {
            source: ENTRY + source,
            target: Some(ENTRY + target),
            kind,
            evidence: None,
        };
        let view = FunctionView {
            address: ENTRY,
            blocks: vec![
                BasicBlock {
                    address: ENTRY,
                    instructions: vec![ins(0, 1), ins(1, 2)],
                },
                BasicBlock {
                    address: ENTRY + 3,
                    instructions: vec![ins(3, 2)],
                },
                BasicBlock {
                    address: ENTRY + 5,
                    instructions: vec![ins(5, 1)],
                },
            ],
            edges: vec![
                edge(0, 5, EdgeKind::True),
                edge(0, 3, EdgeKind::False),
                edge(3, 0, EdgeKind::Branch),
            ],
            calls: vec![],
            warnings: vec![],
        };
        for (s, instruction) in trace
            .stops
            .iter_mut()
            .zip([ins(1, 2), ins(3, 2), ins(0, 1)])
        {
            let stop = Arc::make_mut(s);
            let delta = instruction.address - ENTRY;
            stop.image = Some(ImagePc::ElfOffset(OFFSET + delta));
            stop.rip = instruction.address + 0x55000000;
            stop.bytes = instruction.bytes;
            stop.function_delta = Some(delta);
        }
        (trace, info, file, view)
    }

    fn count(t: &Trace, info: &BinaryInfo, file: &[u8], view: &FunctionView) -> Coverage {
        t.validate().unwrap();
        let ranges = validate_info(info, MAX_FUNCTION_NAME_BYTES, true).unwrap();
        validate_view(view, &ranges, info).unwrap();
        let (mut e, _) = Evidence::plan(t, None, info, file, &Definitions::default());
        e.observe(view);
        e.count(&e.current)
    }

    #[test]
    #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
    fn fresh_verification_replays_edited_blocks_and_formatted_data_for_both_traces() {
        use crate::listing_edits::{
            Change, Selection, Span,
            data::{ByteOrder, Format, Formatted},
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("coverage.elf");
        let (bytes, base) = crate::architecture::fixtures::linked_elf(
            &[0xe8, 1, 0, 0, 0, 0xc3, 0xb8, 42, 0, 0, 0, 0xc3, 0, 0, 0, 0],
            object::elf::EM_X86_64,
            0,
            &[("caller", 0), ("answer", 6)],
            true,
        );
        std::fs::write(&path, &bytes).unwrap();
        let entry = base + 6;
        let mut image = crate::analysis::LoadedProgram::open(path.to_str().unwrap()).unwrap();
        let source = BinaryProtection::open(&path)
            .unwrap()
            .bind_snapshot(&image.info)
            .unwrap();
        let Response::Graph { view } = image.handle(Request::Graph { address: entry }).unwrap()
        else {
            panic!("expected answer graph");
        };
        let block = &view.blocks[0];
        let sample = |ins: &Instruction| {
            let mut trace = super::super::sample_trace();
            trace.header.image_size = image.info.file_len;
            trace.header.sha256.clone_from(&image.info.sha256);
            trace.stops.truncate(1);
            let stop = Arc::make_mut(&mut trace.stops[0]);
            stop.rip = ins.address;
            stop.image = Some(ImagePc::ElfOffset(0x100 + ins.address - base));
            stop.function_delta = Some(ins.address - entry);
            stop.bytes.clone_from(&ins.bytes);
            trace
        };
        let first = &block.instructions[0];
        let baseline = sample(first);
        let trace = sample(&block.instructions[1]);
        let worker = crate::app::test_worker().unwrap();
        let check = |listing: &Listing| {
            let (hits, old) = verify(
                &trace,
                Some(&baseline),
                &source,
                None,
                &CancellationToken::default(),
                &worker,
                listing,
            )
            .unwrap();
            let old = old.unwrap();
            assert_eq!(old.locations, [Some((entry, entry))]);
            assert_eq!(old.blocks.get(&(entry, entry)), Some(&1));
            hits
        };
        let unedited = check(&Listing::default());
        assert_eq!(unedited.locations, [Some((entry, entry + 5))]);
        assert_eq!(unedited.blocks.get(&(entry, entry)), Some(&1));
        // The block key survives while its sampled return instruction does not.
        let change = Change::Function {
            entry,
            create: false,
            selection: Selection::One { address: entry },
        };
        let resized = Definitions::default()
            .prepare(
                image.info.clone(),
                ProjectTypes::default(),
                change,
                std::slice::from_ref(first),
                std::iter::once(&view),
                None,
            )
            .unwrap();
        let mut info = image.info.clone();
        info.functions = resized.functions;
        let edited = resized
            .definitions
            .prepare(
                info,
                resized.types,
                Change::Formatted(Formatted {
                    span: Span::new(base + 12, 4).unwrap(),
                    format: Format::Pointer {
                        width: 4,
                        order: ByteOrder::Little,
                    },
                }),
                &[],
                std::iter::empty(),
                None,
            )
            .unwrap();
        drop(image);
        let hits = check(&Listing::snapshot(
            &edited.definitions,
            &edited.types,
            &trace.header.sha256,
        ));
        assert_eq!(hits.locations, [None]);
        assert!(
            hits.blocks.is_empty() && hits.functions.is_empty() && hits.instructions.is_empty()
        );
        assert_eq!(std::fs::read(path).unwrap(), bytes);
    }

    #[test]
    fn relocated_elf_and_pe_count_only_the_observed_path() {
        let (mut t, mut info, file, view) = fixture();
        let elf = count(&t, &info, &file, &view);
        assert_eq!(elf.matched, 3);
        assert_eq!(elf.functions, BTreeMap::from([(ENTRY, 3)]));
        assert_eq!(elf.blocks[&(ENTRY, ENTRY)], 2);
        assert!(!elf.instructions.contains_key(&(ENTRY + 5)));
        assert_eq!(
            elf.branches,
            BTreeMap::from([((ENTRY + 1, ENTRY + 3), 1), ((ENTRY + 3, ENTRY), 1)])
        );
        info.format = "PE".into();
        info.entry = ENTRY + 3;
        t.header.format = TraceFormat::Pe;
        for (stop, delta) in t.stops.iter_mut().zip([-2, 0, -3]) {
            Arc::make_mut(stop).image = Some(ImagePc::PeEntryDelta(delta));
        }
        let pe = count(&t, &info, &file, &view);
        assert_eq!(pe.locations, elf.locations);
        assert_eq!(pe.branches, elf.branches);
    }

    #[test]
    fn gaps_reloads_and_nonterminal_sources_do_not_create_edges() {
        let (mut t, info, file, view) = fixture();
        Arc::make_mut(&mut t.stops[1]).stepped_from_previous = false;
        Arc::make_mut(&mut t.stops[2]).rip += 0x10000;
        let coverage = count(&t, &info, &file, &view);
        assert_eq!(coverage.matched, 3);
        assert!(coverage.branches.is_empty());

        let first = Arc::make_mut(&mut t.stops[0]);
        first.image = Some(ImagePc::ElfOffset(OFFSET));
        first.rip -= 1;
        first.bytes = vec![0x90];
        Arc::make_mut(&mut t.stops[1]).stepped_from_previous = true;
        let coverage = count(&t, &info, &file, &view);
        assert_eq!(coverage.instructions[&ENTRY], 2);
        assert!(coverage.branches.is_empty());
    }

    #[test]
    fn paired_sessions_share_graphs_but_never_step_evidence() {
        let (trace, info, file, view) = fixture();
        let mut other = trace.clone();
        other.header.pid += 1;
        other.stops.truncate(2);
        for sample in &mut other.stops {
            let stop = Arc::make_mut(sample);
            stop.rip += 0x100000;
            stop.stepped_from_previous = false;
        }
        let (mut evidence, entries) =
            Evidence::plan(&trace, Some(&other), &info, &file, &Definitions::default());
        assert_eq!(entries, [ENTRY]);
        evidence.observe(&view);
        assert_eq!(
            evidence.count(&evidence.current),
            count(&trace, &info, &file, &view)
        );
        let compared = evidence.count(evidence.baseline.as_ref().unwrap());
        assert_eq!(compared, count(&other, &info, &file, &view));
        assert_eq!(compared.matched, 2);
        assert!(compared.branches.is_empty());
    }

    #[test]
    fn long_primary_recording_cannot_exhaust_the_comparison_budget_alone() {
        let (mut trace, mut info, mut file, _) = fixture();
        let count = MAX_ANALYSIS_FUNCTIONS + 1;
        info.sections[0].size = count as u64;
        info.sections[0].file_size = count as u64;
        info.functions = (0..count)
            .map(|i| FunctionInfo {
                address: ENTRY + i as u64,
                name: format!("fixture_{i}"),
            })
            .collect();
        file[OFFSET as usize..][..count].fill(0xc3);
        let mut other = trace.clone();
        let template = trace.stops[0].clone();
        let sample = |index: usize, seq| {
            let mut stop = (*template).clone();
            stop.seq = seq;
            stop.stop = seq;
            stop.rip = ENTRY + index as u64;
            stop.image = Some(ImagePc::ElfOffset(OFFSET + index as u64));
            stop.bytes = vec![0xc3];
            stop.function_delta = Some(0);
            Arc::new(stop)
        };
        trace.stops = (0..MAX_ANALYSIS_FUNCTIONS)
            .map(|i| sample(i, i as u64 + 1))
            .collect();
        other.stops = vec![sample(MAX_ANALYSIS_FUNCTIONS, 1)];
        trace.validate().unwrap();
        other.validate().unwrap();
        let (evidence, entries) =
            Evidence::plan(&trace, Some(&other), &info, &file, &Definitions::default());
        assert_eq!(entries.len(), MAX_ANALYSIS_FUNCTIONS);
        assert!(entries.contains(&ENTRY));
        assert!(entries.contains(&(ENTRY + MAX_ANALYSIS_FUNCTIONS as u64)));
        assert!(evidence.count(&evidence.current).limited);
        assert!(evidence.count(evidence.baseline.as_ref().unwrap()).limited);
    }

    #[test]
    fn modified_bytes_prefixes_and_instruction_interiors_stay_unmatched() {
        let (mut t, info, file, view) = fixture();
        Arc::make_mut(&mut t.stops[0]).bytes[1] ^= 1;
        Arc::make_mut(&mut t.stops[1]).bytes.pop();
        let third = Arc::make_mut(&mut t.stops[2]);
        third.image = Some(ImagePc::ElfOffset(OFFSET + 2));
        third.bytes = vec![0x02];
        let coverage = count(&t, &info, &file, &view);
        assert_eq!(coverage.locations, [None, None, None]);
        assert!(coverage.functions.is_empty());
        assert!(coverage.branches.is_empty());
    }

    #[test]
    fn file_aliases_and_multiple_graph_owners_are_ambiguous() {
        let (t, mut info, file, view) = fixture();
        info.sections.push(SectionInfo {
            arm_mode: None,
            name: ".other".into(),
            address: ENTRY + 0x1000,
            size: 1,
            file_offset: OFFSET + 2, // only the last byte of the conditional
            file_size: 1,
            executable: false,
        });
        let coverage = count(&t, &info, &file, &view);
        assert_eq!(coverage.matched, 2);
        assert_eq!(coverage.locations[0], None);
        assert_eq!(coverage.branches.len(), 1);

        info.sections.pop();
        info.functions.push(FunctionInfo {
            address: ENTRY + 3,
            name: "other".into(),
        });
        let (mut evidence, _) = Evidence::plan(&t, None, &info, &file, &Definitions::default());
        evidence.observe(&view);
        evidence.observe(&FunctionView {
            address: ENTRY + 3,
            blocks: vec![view.blocks[1].clone()],
            edges: vec![],
            calls: vec![],
            warnings: vec![],
        });
        let coverage = evidence.count(&evidence.current);
        assert_eq!(coverage.matched, 2);
        assert_eq!(coverage.locations[1], None);
        assert!(coverage.branches.is_empty());
    }

    #[test]
    fn indexed_file_spans_agree_with_independent_per_byte_mapping() {
        use crate::file_offsets::{FileAddress, address_at};
        let (mut trace, mut info, mut file, _) = fixture();
        file.fill(0x90);
        // Out-of-order file offsets, nested and equal-start aliases, a second
        // overlapping executable range, non-executable bytes and a gap.
        info.sections = [
            (0u64, 13, true),
            (4, 2, false),
            (2, 1, true),
            (4, 3, true),
            (11, 8, true),
            (22, 4, false),
            (26, 5, true),
        ]
        .into_iter()
        .enumerate()
        .map(|(i, (start, len, executable))| SectionInfo {
            arm_mode: None,
            name: i.to_string(),
            address: ENTRY + 32 * i as u64,
            size: 32,
            file_offset: OFFSET + start,
            file_size: len,
            executable,
        })
        .collect();
        validate_info(&info, MAX_FUNCTION_NAME_BYTES, true).unwrap();
        let spans = FileSpans::new(&info);
        let stop = Arc::make_mut(&mut trace.stops[0]);
        for offset in OFFSET..OFFSET + 32 {
            stop.image = Some(ImagePc::ElfOffset(offset));
            for len in 1..=15 {
                stop.bytes = vec![0x90; len as usize];
                let expected = match address_at(&info.sections, info.file_len, offset) {
                    FileAddress::One(pc)
                        if info
                            .sections
                            .iter()
                            .any(|s| s.executable && s.backs(pc, len))
                            && (1..len).all(|d| {
                                address_at(&info.sections, info.file_len, offset + d)
                                    == FileAddress::One(pc + d)
                            }) =>
                    {
                        Some(pc)
                    }
                    _ => None,
                };
                assert_eq!(
                    spans.resolve(&info, &file, stop),
                    expected,
                    "{offset:#x}+{len}"
                );
            }
        }
    }
}
