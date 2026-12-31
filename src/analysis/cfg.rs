//! Bounded instruction control-flow recovery: the resumable walk shared by
//! graphs, discovery and pattern validation, with switch tables and calls
//! that never return.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ghidra_decompiler::opcodes::OpCode;
use ghidra_decompiler::program::{InstructionPcode, Program};

use super::{MAX_BLOCKS, MAX_INSTRUCTIONS, engine_error, executable, warning};
use crate::model::*;

pub(super) struct Decoded {
    pub(super) instruction: Instruction,
    // A delay slot belongs to the same transfer. It is displayed at its
    // physical address and has no independent fallthrough in this path.
    delay: Option<Instruction>,
    pub(super) next: Vec<(Option<u64>, EdgeKind)>,
    pub(super) terminal: bool,
}

/// Test-only raw instruction CFG and its decode count, without switch or
/// no-return evidence. `functions` must be ordered by address.
#[cfg(test)]
pub(super) fn recover_graph_counted(
    program: &Program,
    sections: &[SectionInfo],
    functions: &[FunctionInfo],
    entry: u64,
    pe_ranges: &[(u64, u64)],
) -> Result<(FunctionView, usize), String> {
    if !functions.is_sorted_by_key(|function| function.address) {
        return Err("Function inventory is not ordered by address".into());
    }
    let mut remaining = MAX_INSTRUCTIONS;
    let recovered = recover_graph_budgeted(
        program,
        &Bounds {
            definitions: &Default::default(),
            tail_entry: None,
            sections,
            is_function: &|address| function_at(functions, address).is_some(),
            pe_ranges,
        },
        entry,
        &mut remaining,
        &Arc::default(),
        None,
    )?;
    Ok((recovered.view, MAX_INSTRUCTIONS - remaining))
}

pub(super) struct GraphRecovery {
    pub(super) view: FunctionView,
    pub(super) calls: Vec<(CallSite, u64)>,
    pub(super) partial: bool,
    /// Every decoded instruction's byte range, including any the view omits.
    pub(super) intervals: Vec<(u64, u64)>,
}

pub(super) const EXTERNAL_EXIT: &str = "A path reaches another known function entry or PE runtime-region start; displayed as an external/tail exit.";

/// Merged byte ranges of instructions decoded from established functions.
/// Pattern candidates must not start or run inside them.
#[derive(Default)]
pub(super) struct Coverage {
    pub(super) ranges: BTreeMap<u64, u64>,
    /// Functions whose walks contributed, so each is decoded once per worker.
    pub(super) walked: BTreeSet<u64>,
    /// Ranges were dropped at the limit; nothing may rely on absence.
    pub(super) incomplete: bool,
}

impl Coverage {
    const MAX_RANGES: usize = 1 << 20;

    pub(super) fn add(&mut self, function: u64, intervals: &[(u64, u64)]) {
        self.walked.insert(function);
        for &(start, end) in intervals {
            let (mut start, mut end) = (start, end);
            // Absorb every range that overlaps or touches [start, end).
            while let Some((&other, &other_end)) = self.ranges.range(..=end).next_back() {
                if other_end < start {
                    break;
                }
                start = start.min(other);
                end = end.max(other_end);
                self.ranges.remove(&other);
            }
            if self.ranges.len() == Self::MAX_RANGES {
                self.incomplete = true;
                continue;
            }
            self.ranges.insert(start, end);
        }
    }

    pub(super) fn contains(&self, address: u64) -> bool {
        self.overlaps(address, address.saturating_add(1))
    }

    pub(super) fn overlaps(&self, start: u64, end: u64) -> bool {
        self.ranges
            .range(..end)
            .next_back()
            .is_some_and(|(_, &other_end)| other_end > start)
    }

    /// Whether established code ends exactly at `address`.
    pub(super) fn ends_at(&self, address: u64) -> bool {
        self.ranges
            .range(..address)
            .next_back()
            .is_some_and(|(_, &end)| end == address)
    }
}

/// Where a walk may decode: aligned file-backed executable bytes, stopping at
/// other established function entries and PE runtime-function starts.
pub(super) struct Bounds<'a> {
    pub(super) definitions: &'a crate::listing_edits::Definitions,
    pub(super) sections: &'a [SectionInfo],
    pub(super) is_function: &'a dyn Fn(u64) -> bool,
    pub(super) pe_ranges: &'a [(u64, u64)],
    pub(super) tail_entry: Option<&'a dyn Fn(u64) -> bool>,
}

pub(super) fn recover_graph_budgeted(
    program: &Program,
    bounds: &Bounds<'_>,
    entry: u64,
    remaining: &mut usize,
    no_return: &Arc<crate::no_return::NoReturnIndex>,
    mut data: Option<&mut crate::data_analysis::DataCollector<'_>>,
) -> Result<GraphRecovery, String> {
    let mut walk = Walk::new(
        program,
        bounds.sections,
        entry,
        no_return,
        data.as_deref_mut(),
    )?;
    walk.run(program, bounds, remaining, data.as_deref_mut());
    walk.finish(data)
}

/// Graph and Listing share this walk. Keep a bounded record of the p-code
/// already decoded here, never a second decode allowance or discovery pass.
pub(super) fn recover_displayed(
    program: &mut Program,
    bounds: &Bounds<'_>,
    entry: u64,
    remaining: &mut usize,
    budget: Option<&mut SwitchBudget>,
    no_return: &Arc<crate::no_return::NoReturnIndex>,
    capture: bool,
) -> Result<(GraphRecovery, Option<super::native::Trace>), String> {
    let mut walk = Walk::new(program, bounds.sections, entry, no_return, None)?;
    walk.trace = capture.then(super::native::Trace::default);
    walk.run(program, bounds, remaining, None);
    if let Some(budget) = budget
        && walk.switches(program, bounds.sections, bounds.definitions, budget)
    {
        walk.run(program, bounds, remaining, None);
    }
    let trace = walk.trace.take();
    Ok((walk.finish(None)?, trace))
}

/// Completes the same switch-aware walk without constructing display blocks
/// and edges, so coverage can retain every decoded instruction's interval.
pub(super) fn recover_walk_switched(
    program: &mut Program,
    bounds: &Bounds<'_>,
    entry: u64,
    remaining: &mut usize,
    budget: &mut SwitchBudget,
    no_return: &Arc<crate::no_return::NoReturnIndex>,
    mut data: Option<&mut crate::data_analysis::DataCollector<'_>>,
) -> Result<Walk, String> {
    let mut walk = Walk::new(
        program,
        bounds.sections,
        entry,
        no_return,
        data.as_deref_mut(),
    )?;
    walk.run(program, bounds, remaining, data.as_deref_mut());
    if walk.switches(program, bounds.sections, bounds.definitions, budget) {
        walk.run(program, bounds, remaining, data);
    }
    Ok(walk)
}

/// Engine switch recoveries one request may start. Each is synchronous, so
/// the elapsed allowance only stops further recoveries from starting.
pub(crate) struct SwitchBudget {
    pub(super) invocations: usize,
    pub(super) spent: Duration,
    limit: Duration,
}

/// The warning a walk records when its request's switch allowance is spent.
pub(super) const SWITCH_SKIPPED: &str =
    "Switch recovery was skipped by this request's work allowance.";

impl SwitchBudget {
    const MAX_INVOCATIONS: usize = 32;
    const MAX_ELAPSED: Duration = Duration::from_secs(5);

    pub(crate) fn new() -> Self {
        Self::within(Self::MAX_ELAPSED)
    }

    /// A budget whose recoveries stop starting once `limit` is spent.
    pub(crate) fn within(limit: Duration) -> Self {
        Self {
            invocations: 0,
            spent: Duration::ZERO,
            limit: limit.min(Self::MAX_ELAPSED),
        }
    }

    pub(super) fn available(&self) -> bool {
        self.invocations < Self::MAX_INVOCATIONS && self.spent < self.limit
    }
}

/// An instruction-flow walk that can pause at unresolved indirect jumps,
/// accept validated switch destinations, and resume with the same budget.
pub(super) struct Walk {
    trace: Option<super::native::Trace>,
    pub(super) entry: u64,
    pub(super) alignment: u64,
    pub(super) pending: VecDeque<u64>,
    pub(super) visited: BTreeSet<u64>,
    pub(super) nodes: BTreeMap<u64, Decoded>,
    pub(super) leaders: BTreeSet<u64>,
    pub(super) warnings: Vec<String>,
    pub(super) calls: Vec<CallSite>,
    pub(super) call_evidence: Vec<(CallSite, u64)>,
    /// Decoded indirect jumps without established destinations.
    pub(super) indirect: BTreeSet<u64>,
    /// Branch/destination pairs established by an engine jump table.
    pub(super) switched: BTreeSet<(u64, u64)>,
    /// A call can transfer to its landing pad even without a normal return.
    pub(super) exceptional: BTreeMap<u64, u64>,
    pending_handlers: VecDeque<u64>,
    /// A single engine recovery can include nested switches in cases the
    /// instruction walk has not reached yet. Consume only on exact ownership.
    deferred: BTreeMap<u64, crate::switch_analysis::Table>,
    pub(super) no_return: Arc<crate::no_return::NoReturnIndex>,
}

impl Walk {
    pub(super) fn new(
        program: &Program,
        sections: &[SectionInfo],
        entry: u64,
        no_return: &Arc<crate::no_return::NoReturnIndex>,
        data: Option<&mut crate::data_analysis::DataCollector<'_>>,
    ) -> Result<Self, String> {
        let alignment = crate::architecture::instruction_alignment(program.language_id());
        if !entry.is_multiple_of(alignment) {
            return Err(format!(
                "Instructions require {alignment}-byte aligned addresses."
            ));
        }
        if !executable(sections, entry, alignment as usize) {
            return Err(format!(
                "{entry:#x} is outside file-backed executable sections."
            ));
        }
        if let Some(data) = data {
            data.begin_function();
        }
        Ok(Self {
            trace: None,
            entry,
            alignment,
            pending: VecDeque::from([entry]),
            visited: BTreeSet::new(),
            nodes: BTreeMap::new(),
            leaders: BTreeSet::from([entry]),
            warnings: if no_return.exceptions.has_personality(entry) {
                vec![
                    "ELF exception metadata is present. Only supported local landing pads are shown. Catch filters are not evaluated."
                        .into(),
                ]
            } else {
                Vec::new()
            },
            calls: Vec::new(),
            call_evidence: Vec::new(),
            indirect: BTreeSet::new(),
            switched: BTreeSet::new(),
            exceptional: BTreeMap::new(),
            pending_handlers: VecDeque::new(),
            deferred: BTreeMap::new(),
            no_return: Arc::clone(no_return),
        })
    }

    pub(super) fn run(
        &mut self,
        program: &Program,
        bounds: &Bounds<'_>,
        remaining: &mut usize,
        mut data: Option<&mut crate::data_analysis::DataCollector<'_>>,
    ) {
        let Bounds {
            definitions,
            sections,
            is_function,
            pe_ranges,
            tail_entry,
        } = *bounds;
        let (entry, alignment) = (self.entry, self.alignment);
        let explicit = definitions.body(entry).is_some();
        // Explicit bodies may include disconnected blocks. Visit their starts
        // only after ordinary flow, without inventing edges into those blocks.
        let mut body = definitions.body_units(entry);
        // Give ordinary instruction boundaries priority over metadata.
        while let Some(address) = self
            .pending
            .pop_front()
            .or_else(|| self.pending_handlers.pop_front())
            .or_else(|| {
                let pc = body.find(|pc| !self.visited.contains(pc))?;
                self.leaders.insert(pc);
                Some(pc)
            })
        {
            let warnings = &mut self.warnings;
            let nodes = &mut self.nodes;
            if !self.visited.insert(address) {
                continue;
            }
            if *remaining == 0 {
                warning(
                    warnings,
                    "Instruction work budget reached; recovery is incomplete.",
                );
                // Unvisited work stays pending only for this walk's report.
                self.pending.clear();
                break;
            }
            if !address.is_multiple_of(alignment)
                || !executable(sections, address, alignment as usize)
            {
                warning(
                    warnings,
                    "A control-flow target leaves the supported executable regions.",
                );
                continue;
            }
            if !definitions.allows_pc(entry, address) {
                warning(
                    warnings,
                    "Flow stops at an edited function boundary, cleared byte or defined data.",
                );
                continue;
            }
            if (address != entry && is_function(address))
                || (!explicit
                    && address != entry
                    && pe_ranges
                        .binary_search_by_key(&address, |range| range.0)
                        .is_ok())
            {
                warning(warnings, EXTERNAL_EXIT);
                continue;
            }
            if let Some((&start, node)) = nodes.range(..=address).next_back()
                && start < address
                && address - start < node.instruction.bytes.len() as u64
            {
                warning(
                    warnings,
                    "Overlapping instructions encountered; ambiguous targets were not followed.",
                );
                continue;
            }
            // Charge failures as well as successful decodes; shared discovery work
            // must never grow past its budget when hostile bytes fail to decode.
            *remaining -= 1;
            let instruction = match program.disassemble(address, 1).map_err(engine_error) {
                Ok(mut instructions) if !instructions.is_empty() => instructions.remove(0),
                Ok(_) => {
                    warning(warnings, format!("No instruction decoded at {address:#x}."));
                    continue;
                }
                Err(error) => {
                    warning(warnings, format!("Cannot decode {address:#x}: {error}"));
                    continue;
                }
            };
            if instruction.address != address
                || instruction.length == 0
                || (alignment == 4 && instruction.length != 4)
                || instruction.length != instruction.bytes.len()
                || (alignment == 2
                    && if program.language_id().starts_with("ARM:") {
                        let mode = crate::architecture::section_at(sections, address)
                            .and_then(|s| s.arm_mode);
                        !crate::architecture::arm_instruction(mode, address, &instruction.bytes)
                    } else {
                        !crate::architecture::rv_instruction(&instruction.bytes)
                    })
                || !executable(sections, address, instruction.length)
            {
                warning(
                    warnings,
                    "An instruction crosses the boundary of an executable region.",
                );
                continue;
            }
            let Some(next_address) = address.checked_add(instruction.length as u64) else {
                warning(warnings, "Instruction address overflow.");
                continue;
            };
            if !definitions.allows_instruction(entry, address, next_address) {
                warning(
                    warnings,
                    "An instruction overlaps an edited listing boundary and was omitted.",
                );
                continue;
            }
            if nodes.range(address + 1..next_address).next().is_some() {
                warning(
                    warnings,
                    "Overlapping instructions encountered; ambiguous instructions were not followed.",
                );
                continue;
            }
            let pcode = match program.pcode(address, 1).map_err(engine_error) {
                Ok(mut code) if !code.is_empty() => code.remove(0),
                Ok(_) => {
                    warning(warnings, format!("Missing p-code at {address:#x}."));
                    continue;
                }
                Err(error) => {
                    warning(
                        warnings,
                        format!("Cannot recover flow at {address:#x}: {error}"),
                    );
                    continue;
                }
            };
            let delayed = program.language_id().starts_with("MIPS:") && pcode.length == 8;
            if pcode.address != address || (pcode.length != instruction.length && !delayed) {
                warning(
                    warnings,
                    format!("Instruction/p-code length mismatch at {address:#x}."),
                );
                continue;
            }
            let mut delay = None;
            let mut next_address = next_address;
            if delayed {
                let slot = next_address;
                let Some(after) = slot.checked_add(4) else {
                    warning(warnings, "Delay slot address overflow.");
                    continue;
                };
                if *remaining == 0
                    || !executable(sections, slot, 4)
                    || !definitions.allows_pc(entry, slot)
                    || !definitions.allows_instruction(entry, slot, after)
                    || is_function(slot)
                    || !self.visited.insert(slot)
                {
                    warning(
                        warnings,
                        format!("Unavailable or ambiguous delay slot at {slot:#x}."),
                    );
                    continue;
                }
                *remaining -= 1;
                let Some(decoded) = program
                    .disassemble(slot, 1)
                    .ok()
                    .and_then(|mut v| v.pop())
                    .filter(|i| i.address == slot && i.bytes.len() == 4 && i.length == 4)
                else {
                    warning(warnings, format!("Cannot decode delay slot at {slot:#x}."));
                    continue;
                };
                // The combined p-code has only the transfer PC. Re-read
                // the slot alone for address evidence so its memory accesses
                // are never attributed to the branch or call.
                if let Some(data) = data.as_mut()
                    && let Ok(code) = program.pcode(slot, 1)
                    && let [code] = code.as_slice()
                    && code.address == slot
                    && code.length == 4
                {
                    data.inspect_mips_slot(entry, &instruction.bytes, code, &decoded.mnemonic);
                }
                next_address = after;
                delay = Some(Instruction {
                    address: slot,
                    bytes: decoded.bytes,
                    mnemonic: decoded.mnemonic,
                    operands: decoded.operands,
                });
            } else if let Some(data) = data.as_mut() {
                data.inspect(entry, &pcode, &instruction.mnemonic);
            }
            let call_start = self.calls.len();
            let no_return = &self.no_return;
            // REP MOVSB/STOSB implement their repetition with p-code
            // branches to the current instruction and the next address.
            // Both exact encodings have one normal machine successor.
            // Keep ordinary listing, entry and executable checks on it.
            let (mut next, mut terminal, indirect) =
                if matches!(instruction.bytes.as_slice(), [0xf3, 0xa4 | 0xaa])
                    && instruction.length == 2
                    && program.language_id().starts_with("x86:LE:64:")
                {
                    (vec![(Some(next_address), EdgeKind::Branch)], false, false)
                } else {
                    flow(
                        &pcode,
                        next_address,
                        program.language_id().starts_with("ARM:"),
                        &mut self.calls,
                        warnings,
                        &mut |code, operation| {
                            no_return.call(program, code, operation, sections, remaining)
                        },
                    )
                };
            self.call_evidence.extend(
                self.calls[call_start..]
                    .iter()
                    .cloned()
                    .map(|call| (call, next_address)),
            );
            if indirect {
                self.indirect.insert(address);
            }
            if self.calls.len() == call_start + 1
                && (!terminal || self.calls[call_start].no_return.is_some())
                && let Some(pad) = no_return
                    .exceptions
                    .landing_pad(entry, address, next_address)
                && (terminal || pad != next_address)
                && !is_function(pad)
            {
                self.exceptional.insert(address, pad);
                next.push((Some(pad), EdgeKind::Branch));
                terminal = true;
            }
            for (target, kind) in &next {
                if let Some(target) = target {
                    if terminal {
                        self.leaders.insert(*target);
                    }
                    if self.exceptional.get(&address) == Some(target) {
                        self.pending_handlers.push_back(*target);
                    } else if *kind == EdgeKind::Branch
                        && *target != entry
                        && !explicit
                        && tail_entry.is_some_and(|test| test(*target))
                    {
                        warning(warnings, EXTERNAL_EXIT);
                    } else {
                        self.pending.push_back(*target);
                    }
                }
            }
            if let Some(trace) = &mut self.trace {
                trace.observe(pcode);
            }
            nodes.insert(
                address,
                Decoded {
                    instruction: Instruction {
                        address,
                        bytes: instruction.bytes,
                        mnemonic: instruction.mnemonic,
                        operands: instruction.operands,
                    },
                    delay,
                    next,
                    terminal,
                },
            );
            if indirect && let Some(table) = self.deferred.remove(&address) {
                self.apply_table(table, sections);
            }
        }
    }

    pub(super) fn intervals(&self) -> Vec<(u64, u64)> {
        self.nodes
            .iter()
            .flat_map(|(&address, node)| {
                std::iter::once((address, address + node.instruction.bytes.len() as u64)).chain(
                    node.delay
                        .iter()
                        .map(|slot| (slot.address, slot.address + slot.bytes.len() as u64)),
                )
            })
            .collect()
    }

    /// Asks the engine for this function's switch tables when the walk has
    /// unresolved indirect jumps, and queues validated destinations. Returns
    /// whether any destination was queued.
    pub(super) fn switches(
        &mut self,
        program: &mut Program,
        sections: &[SectionInfo],
        definitions: &crate::listing_edits::Definitions,
        budget: &mut SwitchBudget,
    ) -> bool {
        self.switches_from(program, self.entry, sections, definitions, budget)
    }

    /// The engine can already see an unregistered tail destination through
    /// its caller. Only tables owned by exact local jumps are applied.
    pub(super) fn switches_from(
        &mut self,
        program: &mut Program,
        established: u64,
        sections: &[SectionInfo],
        definitions: &crate::listing_edits::Definitions,
        budget: &mut SwitchBudget,
    ) -> bool {
        if self.indirect.is_empty() {
            return false;
        }
        if !budget.available() {
            warning(&mut self.warnings, SWITCH_SKIPPED);
            return false;
        }
        budget.invocations += 1;
        let started = Instant::now();
        let recovered = super::boundaries::scoped(program, established, definitions, |program| {
            crate::switch_analysis::recover(program, established)
        });
        budget.spent += started.elapsed();
        match recovered {
            Ok(recovered) => self.apply(recovered, sections),
            Err(error) => {
                warning(&mut self.warnings, error);
                false
            }
        }
    }

    /// Admits engine-established destinations of decoded indirect jumps.
    /// Each must be an aligned file-backed executable address; anything less
    /// than a complete, valid table keeps an unresolved successor.
    pub(super) fn apply(
        &mut self,
        recovered: crate::switch_analysis::Recovered,
        sections: &[SectionInfo],
    ) -> bool {
        if recovered.truncated {
            warning(
                &mut self.warnings,
                "Switch recovery reached its table limits; some destinations were not examined.",
            );
        }
        // Conflicting records must not depend on engine enumeration order.
        let mut duplicate = BTreeSet::new();
        for table in recovered.tables {
            let branch = table.branch;
            if self.deferred.insert(branch, table).is_some() {
                duplicate.insert(branch);
            }
        }
        for branch in duplicate {
            self.deferred.remove(&branch);
        }
        let ready: Vec<_> = self
            .deferred
            .keys()
            .copied()
            .filter(|branch| self.indirect.contains(branch))
            .collect();
        let mut queued = false;
        for branch in ready {
            let table = self.deferred.remove(&branch).expect("pending table");
            queued |= self.apply_table(table, sections);
        }
        queued
    }

    fn apply_table(
        &mut self,
        table: crate::switch_analysis::Table,
        sections: &[SectionInfo],
    ) -> bool {
        if !self.indirect.contains(&table.branch) {
            return false;
        }
        let mut rejected = false;
        let mut targets = BTreeSet::new();
        for target in table.targets {
            if target.is_multiple_of(self.alignment)
                && executable(sections, target, self.alignment as usize)
            {
                targets.insert(target);
            } else {
                rejected = true;
            }
        }
        if targets.is_empty() {
            return false;
        }
        let Some(node) = self.nodes.get_mut(&table.branch) else {
            return false;
        };
        // A table replaces only the unresolved path of a predicated jump.
        node.next.retain(|(target, _)| target.is_some());
        node.next.extend(
            targets
                .iter()
                .map(|&target| (Some(target), EdgeKind::Branch)),
        );
        if table.partial || rejected {
            node.next.push((None, EdgeKind::Unknown));
            warning(
                &mut self.warnings,
                format!(
                    "The switch at {:#x} was only partly recovered.",
                    table.branch
                ),
            );
        }
        self.indirect.remove(&table.branch);
        for target in targets {
            self.switched.insert((table.branch, target));
            self.leaders.insert(target);
            self.pending.push_back(target);
        }
        true
    }

    pub(super) fn finish(
        mut self,
        mut data: Option<&mut crate::data_analysis::DataCollector<'_>>,
    ) -> Result<GraphRecovery, String> {
        let intervals = self.intervals();
        let Walk {
            entry,
            nodes,
            mut leaders,
            ref mut warnings,
            ..
        } = self;
        if nodes.is_empty() {
            return Err("No instructions could be recovered at the selected address.".into());
        }
        for &address in &self.indirect {
            warning(
                warnings,
                format!("The indirect jump at {address:#x} has unresolved targets."),
            );
        }
        // A merge also begins a block, including fallthrough merges into a backward target.
        let mut predecessors = BTreeMap::<u64, usize>::new();
        for node in nodes.values() {
            for (target, _) in &node.next {
                if let Some(target) = target {
                    *predecessors.entry(*target).or_default() += 1;
                }
            }
        }
        leaders.extend(
            predecessors
                .into_iter()
                .filter_map(|(address, count)| (count > 1).then_some(address)),
        );
        let mut blocks = Vec::new();
        let mut edges = Vec::new();
        let mut assigned = BTreeSet::new();
        for start in leaders.iter().copied().filter(|a| nodes.contains_key(a)) {
            if assigned.contains(&start) {
                continue;
            }
            if blocks.len() >= MAX_BLOCKS {
                warning(
                    warnings,
                    "Graph limited to 128 basic blocks; recovery is incomplete.",
                );
                break;
            }
            let mut block = BasicBlock {
                address: start,
                instructions: Vec::new(),
            };
            let mut current = start;
            while let Some(node) = nodes.get(&current) {
                if !assigned.insert(current) {
                    break;
                }
                block.instructions.push(node.instruction.clone());
                if let Some(slot) = &node.delay {
                    block.instructions.push(slot.clone());
                    if leaders.contains(&slot.address) {
                        warning(
                            warnings,
                            "A delay slot is also a branch target. Its standalone path was not followed.",
                        );
                    }
                }
                if !node.terminal
                    && node.next.len() == 1
                    && let Some(next) = node.next[0].0
                    && nodes.contains_key(&next)
                    && !leaders.contains(&next)
                    && !assigned.contains(&next)
                {
                    current = next;
                    continue;
                }
                for (target, kind) in &node.next {
                    if edges.len() == crate::model::MAX_GRAPH_EDGES {
                        warning(
                            warnings,
                            "Graph edge limit reached; recovery is incomplete.",
                        );
                        break;
                    }
                    edges.push(Edge {
                        source: start,
                        target: *target,
                        kind: *kind,
                        evidence: target.and_then(|target| {
                            if self.exceptional.get(&current) == Some(&target) {
                                Some(EdgeEvidence::ExceptionLandingPad { call: current })
                            } else {
                                self.switched
                                    .contains(&(current, target))
                                    .then_some(EdgeEvidence::EngineJumpTable)
                            }
                        }),
                    });
                }
                break;
            }
            blocks.push(block);
        }
        // Unsupported or overlapping pads may have failed to decode.
        // Never publish an exceptional destination without a displayed block.
        if !self.exceptional.is_empty() {
            edges.retain(|edge| {
                !matches!(
                    edge.evidence,
                    Some(EdgeEvidence::ExceptionLandingPad { .. })
                ) || edge.target.is_some_and(|target| {
                    blocks.binary_search_by_key(&target, |b| b.address).is_ok()
                })
            });
        }
        if assigned.len() < nodes.len() {
            warning(
                warnings,
                "Some recovered instructions are omitted by graph limits or ambiguous block boundaries.",
            );
        }
        if let Some(data) = data.as_mut() {
            data.propagate(
                entry,
                &blocks,
                if warnings.is_empty() { &edges } else { &[] },
            );
        }
        let partial = !warnings.is_empty();
        Ok(GraphRecovery {
            view: FunctionView {
                address: entry,
                blocks,
                edges,
                // Evidence is shown only where its block is; every call stays
                // listed for navigation.
                calls: self
                    .calls
                    .into_iter()
                    .map(|mut call| {
                        if !assigned.contains(&call.address) {
                            call.no_return = None;
                        }
                        call
                    })
                    .collect(),
                warnings: std::mem::take(warnings),
            },
            calls: self.call_evidence,
            partial,
            intervals,
        })
    }
}

/// Machine-level successors of one instruction, whether it ends a block, and
/// whether it is an indirect jump whose destinations are still unknown.
pub(super) fn flow(
    code: &InstructionPcode,
    fallthrough: u64,
    arm: bool,
    calls: &mut Vec<CallSite>,
    warnings: &mut Vec<String>,
    no_return: &mut dyn FnMut(&InstructionPcode, usize) -> Option<NoReturnEvidence>,
) -> (Vec<(Option<u64>, EdgeKind)>, bool, bool) {
    let mut transfer = None;
    let mut indirect = false;
    let mut internal = false;
    let mut guarded = false;
    let call_start = calls.len();
    let mut call_operation = None;
    for (index, operation) in code.operations.iter().enumerate() {
        let direct = operation
            .inputs
            .first()
            .filter(|v| v.space == "ram")
            .map(|v| v.offset);
        // A32 predicates and Thumb IT conditions lower to a skip over
        // this instruction's remaining p-code. A guarded return is still
        // reachable on the taken arm, with an ordinary successor on skip.
        // A constant-space branch is internal p-code, never such a guard.
        if arm
            && operation.opcode == OpCode::Cbranch
            && direct == Some(fallthrough)
            && transfer.is_none()
            && call_operation.is_none()
            && !guarded
        {
            guarded = true;
            continue;
        }
        match operation.opcode {
            OpCode::Call | OpCode::Callind => {
                if calls.len() >= MAX_INSTRUCTIONS {
                    warning(
                        warnings,
                        "Call-site budget reached; recovery is incomplete.",
                    );
                    continue;
                }
                calls.push(CallSite {
                    inferred: None,
                    address: code.address,
                    target: if operation.opcode == OpCode::Call {
                        direct
                    } else {
                        None
                    },
                    no_return: None,
                });
                call_operation = Some(index);
            }
            OpCode::Branch | OpCode::Cbranch => {
                if operation.inputs.first().is_some_and(|v| v.space == "const") {
                    internal = true;
                } else {
                    let edges = if operation.opcode == OpCode::Cbranch {
                        vec![
                            (direct, EdgeKind::True),
                            (Some(fallthrough), EdgeKind::False),
                        ]
                    } else {
                        vec![(
                            direct,
                            if direct.is_some() {
                                EdgeKind::Branch
                            } else {
                                EdgeKind::Unknown
                            },
                        )]
                    };
                    if transfer.replace(edges).is_some() {
                        internal = true;
                    }
                }
            }
            OpCode::Branchind => {
                transfer = Some(vec![(None, EdgeKind::Unknown)]);
                indirect = true;
            }
            OpCode::Return => {
                transfer = Some(Vec::new());
            }
            _ => {}
        }
    }
    if internal || calls.len() > call_start + 1 {
        calls.truncate(call_start);
        warning(
            warnings,
            format!(
                "Instruction {:#x} contains internal p-code branches; machine-level successors were left unknown.",
                code.address
            ),
        );
        (vec![(None, EdgeKind::Unknown)], true, false)
    } else if let Some(mut edges) = transfer {
        if guarded && !edges.iter().any(|(target, _)| *target == Some(fallthrough)) {
            for (_, kind) in &mut edges {
                if *kind == EdgeKind::Branch {
                    *kind = EdgeKind::True;
                }
            }
            edges.push((Some(fallthrough), EdgeKind::False));
        }
        (edges, true, indirect)
    } else if !guarded && let Some(call) = calls.get_mut(call_start)
        && let Some(operation) = call_operation
        // A call to its own fallthrough reads the program counter.
        && call.target != Some(fallthrough)
        && let Some(evidence) = no_return(code, operation)
    {
        // The following bytes are not this call's successor.
        call.no_return = Some(evidence);
        (Vec::new(), true, false)
    } else {
        (vec![(Some(fallthrough), EdgeKind::Branch)], false, false)
    }
}

#[cfg(test)]
mod propagation_tests;
