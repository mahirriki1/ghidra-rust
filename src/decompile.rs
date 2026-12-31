//! Capture machine locations from the engine's semantic print marks.
//!
//! An action decorator checks callee register effects at the engine's SSA
//! and argument recovery stages, then reads analyzed p-code before printing. The
//! normal Program::decompile path still performs string enrichment, analysis,
//! pretty printing, and cleanup. Neither cached source nor the engine is patched.

mod entry_stack;
mod globals;
mod integers;
mod preserved;
#[cfg(target_os = "linux")]
mod probe_process;
mod recovery;
mod stack;
mod typed;

pub(crate) use typed::{
    AppliedTypes, install_for_replay,
    registry::{Cache as TypeCache, Registry as TypeRegistry},
};

use crate::model::{
    CodeMapping, MAX_CODE_ADDRESS_REFS, MAX_CODE_MAPPINGS, MAX_DECOMPILED_BYTES,
    MAX_MAPPING_ADDRESSES, SectionInfo,
};
use crate::selection::ExecutableRanges;
use crate::semantic::{LocalRename, MAX_TOKENS, SemanticInfo, SemanticToken, TokenKind};
use crate::symbol_names::SymbolTable;
use ghidra_decompiler::action::{Action, ActionBase, ActionGroupList};
use ghidra_decompiler::architecture::Architecture;
use ghidra_decompiler::error::{Error, Result};
use ghidra_decompiler::funcdata::Funcdata;
use ghidra_decompiler::op::{OpId, PcodeOp};
use ghidra_decompiler::opcodes::OpCode;
use ghidra_decompiler::prettyprint::*;
use ghidra_decompiler::program::Program;
use ghidra_decompiler::space::SpaceRef;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

/// Appended to decompiler text cut at the prototype size limit.
pub const TRUNCATION_TRAILER: &str =
    "\n/* Decompiler output truncated at the 2 MiB prototype limit. */\n";

pub(crate) const MAX_CAPTURED_OPS: usize = 131_072;
const MAX_STATEMENT_DEPTH: usize = 256;
const TEXT_BUDGET: usize = MAX_DECOMPILED_BYTES - 100;

#[derive(Default)]
struct Capture {
    operations: BTreeMap<OpId, u64>,
    spans: Vec<CodeMapping>,
    truncated: bool,
    calls: BTreeMap<OpId, u64>,
    call_walk_complete: bool,
    locals: crate::local_symbols::Locals,
    globals: globals::Globals,
    stack: stack::Stack,
    recovery: Vec<crate::semantic::RecoveryFact>,
    integers: integers::Integers,
    type_locks: typed::LocalLocks,
    tokens: Vec<SemanticToken>,
    prototype: Option<crate::signatures::InferredSignature>,
    abi_evidence: crate::debug_info::abi::Evidence,
    caller: Option<crate::debug_info::caller::Facts>,
    probe_complete: bool,
}

/// The engine's parameter-identification action group: prototype recovery
/// without structuring, merging, casts or printing.
const PROBE_ACTION: &str = "paramid";
const PROBE_DONE: &str = "ABI probe complete";

#[cfg(test)]
std::thread_local! {
    pub(crate) static PRINT_FAILURE: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

type Shared = Arc<Mutex<Capture>>;
type ReturnedAction = Arc<Mutex<Option<Box<dyn Action>>>>;

struct CaptureAction {
    inner: Option<Box<dyn Action>>,
    returned: ReturnedAction,
    capture: Shared,
    executable: ExecutableRanges,
    renames: Vec<LocalRename>,
    types: Option<Arc<AppliedTypes>>,
    signature_context: String,
    signature_owned: bool,
    abi: String,
    probe: bool,
    caller: bool,
}

impl CaptureAction {
    fn inner(&self) -> &dyn Action {
        self.inner.as_deref().expect("Installed action")
    }
    fn inner_mut(&mut self) -> &mut dyn Action {
        self.inner.as_deref_mut().expect("Installed action")
    }
}

impl Drop for CaptureAction {
    fn drop(&mut self) {
        *self
            .returned
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = self.inner.take();
    }
}

impl Action for CaptureAction {
    fn base(&self) -> &ActionBase {
        self.inner().base()
    }
    fn base_mut(&mut self) -> &mut ActionBase {
        self.inner_mut().base_mut()
    }
    fn clone_action(&self, groups: &ActionGroupList) -> Option<Box<dyn Action>> {
        self.inner().clone_action(groups)
    }
    fn reset(&mut self, data: &mut Funcdata, architecture: &mut Architecture) {
        self.inner_mut().reset(data, architecture);
    }
    fn apply(&mut self, data: &mut Funcdata, architecture: &mut Architecture) -> Result<i32> {
        self.inner_mut().apply(data, architecture)
    }
    fn perform(&mut self, data: &mut Funcdata, architecture: &mut Architecture) -> Result<i32> {
        let engine = crate::performance::span("engine_action");
        if self.signature_owned && crate::signatures::has_array_wrapper(data, architecture) {
            architecture.split_datatype_config &=
                !ghidra_decompiler::options::OptionSplitDatatypes::OPTION_ARRAY;
        }
        let mut analysis = preserved::Analysis::new(
            self.inner.as_deref_mut().expect("Installed action"),
            &self.executable,
            &self.abi,
            !self.probe,
        );
        let result = analysis.perform(data, architecture)?;
        engine.finish(0);
        let _capture = crate::performance::span("semantic_capture");
        let mut capture = self
            .capture
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        capture.operations.clear();
        capture.abi_evidence = crate::debug_info::abi::capture(data);
        if self.probe {
            // Evidence is complete; stop before the printer runs.
            capture.probe_complete = true;
            return Err(Error::Lowlevel(PROBE_DONE.into()));
        }
        if self.caller {
            let _evidence = crate::performance::span("caller_evidence_capture");
            capture.caller = Some(crate::debug_info::caller::capture(
                data,
                architecture,
                &self.executable,
            ));
        }
        // The reference pass owns the recovered identities and ABI evidence.
        // Temporary custom local types must never become caller prototypes.
        capture.prototype = Some(crate::signatures::capture(data, architecture, &self.abi));
        let mut locals = crate::local_symbols::capture(
            data,
            architecture,
            &self.signature_context,
            self.signature_owned,
        )?;
        if let Some(types) = &self.types {
            types.apply(
                data,
                architecture,
                &mut analysis,
                &mut locals,
                &mut capture.type_locks,
                &self.signature_context,
                self.signature_owned,
            )?;
        }
        crate::local_symbols::rename(&mut locals, architecture, &self.renames)?;
        capture.stack = stack::Stack::capture(data, architecture, &locals);
        capture.globals = globals::Globals::capture(
            data,
            architecture,
            std::mem::take(&mut locals.global_members),
        );
        capture.locals = locals;
        let warnings = &mut capture.locals.warnings;
        let limit = crate::semantic::MAX_FUNCTION_RENAMES;
        if warnings.len() > limit {
            let omitted = warnings.len() - (limit - 1);
            warnings.truncate(limit - 1);
            warnings.push(format!("{omitted} more rename or type warnings"));
        }
        let code_space = architecture.manager.get_default_code_space();
        let mut current = data.obank.begin_alive();
        for _ in 0..MAX_CAPTURED_OPS {
            let Some(id) = current else { break };
            let operation = data.op(id);
            capture.integers.observe(data, operation);
            let address = operation.get_addr();
            let pc = address.get_offset();
            if !address.is_invalid()
                && address
                    .get_space()
                    .zip(code_space.as_ref())
                    .is_some_and(|(a, b)| Arc::ptr_eq(a, b))
                && self.executable.contains(pc)
            {
                capture.operations.insert(id, pc);
            }
            if operation.code() == OpCode::Call
                && operation.num_input() > 0
                && let Some(spec) = data.get_call_specs_op(id)
            {
                let target = data.call_spec(spec).get_entry_address();
                if !target.is_invalid()
                    && target
                        .get_space()
                        .zip(code_space.as_ref())
                        .is_some_and(|(a, b)| Arc::ptr_eq(a, b))
                    && code_space
                        .as_ref()
                        .is_some_and(|space| space.get_word_size() == 1)
                    && self.executable.contains(target.get_offset())
                {
                    capture.calls.insert(id, target.get_offset());
                }
            }
            current = data.obank.next_in_list(id, PcodeOp::INSERT_LIST);
        }
        capture.call_walk_complete = current.is_none();
        if capture.call_walk_complete {
            capture.recovery = recovery::recover(
                data,
                architecture,
                &capture.locals,
                &capture.stack,
                &analysis.entry_stores,
                &capture.operations,
            );
        }
        Ok(result)
    }
}

/// Return bounded C and sorted, non-overlapping UTF-8 byte mappings. Instructions
/// eliminated by optimization have no invented source location.
pub fn render(
    program: &mut Program,
    address: u64,
    sections: &[SectionInfo],
) -> Result<(String, Vec<CodeMapping>, SemanticInfo)> {
    render_with_locals(program, address, sections, &[])
}

pub fn render_with_locals(
    program: &mut Program,
    address: u64,
    sections: &[SectionInfo],
    renames: &[LocalRename],
) -> Result<(String, Vec<CodeMapping>, SemanticInfo)> {
    render_with_context(program, address, sections, renames, "", false)
}

pub fn render_with_context(
    program: &mut Program,
    address: u64,
    sections: &[SectionInfo],
    renames: &[LocalRename],
    signature_context: &str,
    signature_owned: bool,
) -> Result<(String, Vec<CodeMapping>, SemanticInfo)> {
    render_named(
        program,
        address,
        sections,
        renames,
        signature_context,
        signature_owned,
        None,
    )
}

/// [`render_with_context`] that prints worker-derived display names for the
/// declaration and verified direct-call name tokens. Names are chosen while
/// emitting, so every mapping and token offset measures the final text.
pub fn render_named(
    program: &mut Program,
    address: u64,
    sections: &[SectionInfo],
    renames: &[LocalRename],
    signature_context: &str,
    signature_owned: bool,
    names: Option<Arc<SymbolTable>>,
) -> Result<(String, Vec<CodeMapping>, SemanticInfo)> {
    render_named_with_calls(
        program,
        address,
        sections,
        renames,
        signature_context,
        signature_owned,
        names,
    )
    .map(|(text, mappings, semantics, _)| (text, mappings, semantics))
}

pub(crate) fn render_named_with_calls(
    program: &mut Program,
    address: u64,
    sections: &[SectionInfo],
    renames: &[LocalRename],
    signature_context: &str,
    signature_owned: bool,
    names: Option<Arc<SymbolTable>>,
) -> Result<(String, Vec<CodeMapping>, SemanticInfo, Vec<u64>)> {
    render_full(
        program,
        address,
        sections,
        renames,
        signature_context,
        signature_owned,
        names,
        false,
        None,
    )
    .map(|render| (render.text, render.mappings, render.semantics, render.calls))
}

/// A complete render and the evidence captured while its analysis was live.
/// The public render helpers are projections of this.
pub(crate) struct Render {
    pub text: String,
    pub mappings: Vec<CodeMapping>,
    pub semantics: SemanticInfo,
    /// Verified direct call targets, sorted and bounded.
    pub calls: Vec<u64>,
    pub calls_complete: bool,
    /// Register inputs the analysis read, for verifying an installed
    /// prototype of the rendered function.
    pub evidence: crate::debug_info::abi::Evidence,
    /// Formal uses and call operands, when requested.
    pub caller: Option<crate::debug_info::caller::Facts>,
}

/// [`render_named_with_calls`] that also returns the analysis evidence, and
/// with `caller`, the caller facts that compare a render with callee debug
/// prototypes installed against one without.
#[allow(clippy::too_many_arguments)]
pub(crate) fn render_full(
    program: &mut Program,
    address: u64,
    sections: &[SectionInfo],
    renames: &[LocalRename],
    signature_context: &str,
    signature_owned: bool,
    names: Option<Arc<SymbolTable>>,
    caller: bool,
    types: Option<Arc<AppliedTypes>>,
) -> Result<Render> {
    render_impl(
        program,
        address,
        sections,
        renames,
        signature_context,
        signature_owned,
        names,
        Mode::Render { caller },
        types,
    )
}

/// Register inputs of `address` under inference, from the engine's
/// parameter-identification pass only. Nothing is printed.
pub(crate) fn probe_abi(
    program: &mut Program,
    address: u64,
    sections: &[SectionInfo],
) -> Result<crate::debug_info::abi::Evidence> {
    let actions = &mut program.architecture().allacts;
    let previous = actions.get_current_name().to_owned();
    actions.set_current(PROBE_ACTION)?;
    let result = render_impl(
        program,
        address,
        sections,
        &[],
        "",
        false,
        None,
        Mode::Probe,
        None,
    );
    program.architecture().allacts.set_current(&previous)?;
    result.map(|render| render.evidence)
}

/// A disposable copy of the worker computing one optional result while the
/// worker waits; see [`isolate`]. Dropping it stops and reaps the copy. It
/// has no value on platforms without a fork-based executor.
pub(crate) enum Isolated {
    #[cfg(target_os = "linux")]
    Child(probe_process::Isolated),
}

/// Runs `work` in a disposable child of this single-threaded worker, limited
/// to `cpu` of CPU time (whole seconds, at least one). The child inherits
/// this process's scheduling policy and priority. The worker's own state is
/// unchanged by `work`. `None` when isolation is unavailable
/// ([`callee_probes_available`]) or the child cannot start; `work` then never
/// runs.
pub(crate) fn isolate<T: serde::Serialize>(
    cpu: std::time::Duration,
    work: impl FnOnce() -> Option<T>,
) -> Option<Isolated> {
    #[cfg(target_os = "linux")]
    {
        let seconds = (cpu.as_secs() + u64::from(cpu.subsec_nanos() > 0)).max(1);
        probe_process::spawn_isolated(seconds as libc::rlim_t, crate::model::MAX_REPLY_BYTES, work)
            .map(Isolated::Child)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (cpu, work);
        None
    }
}

/// Why an isolated child produced no reply.
#[cfg(target_os = "linux")]
pub(crate) use probe_process::Stop as Ended;
/// Why an isolated child produced no reply (never, without isolation).
#[cfg(not(target_os = "linux"))]
#[allow(dead_code)]
pub(crate) enum Ended {
    Expired,
    Invalid,
    Preempted,
}

impl Isolated {
    /// The child's result if it arrives by `deadline`, unless `preempt`
    /// asks to abandon it first. The child is stopped and reaped either way.
    pub(crate) fn reply<T: serde::de::DeserializeOwned>(
        self,
        _deadline: std::time::Instant,
        _preempt: &mut dyn FnMut() -> bool,
    ) -> std::result::Result<T, Ended> {
        match self {
            #[cfg(target_os = "linux")]
            Isolated::Child(child) => child.reply_checked(_deadline, _preempt, |frame| {
                crate::bounded::check_debug_frame(frame).is_ok()
            }),
        }
    }
}

static ISOLATION_DISABLED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Makes this worker behave as one without process isolation (as on
/// Windows or in a threaded worker): no fork for optional or callee work.
pub fn disable_isolation() {
    ISOLATION_DISABLED.store(true, std::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn callee_probes_available() -> bool {
    if ISOLATION_DISABLED.load(std::sync::atomic::Ordering::Relaxed) {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        probe_process::single_threaded()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

pub(crate) fn probe_callees(
    program: &mut Program,
    addresses: &[u64],
    sections: &[SectionInfo],
    definitions: &crate::listing_edits::Definitions,
    deadline: std::time::Instant,
) -> Vec<Option<crate::debug_info::abi::Evidence>> {
    #[cfg(target_os = "linux")]
    {
        let Some(space) = program.architecture().manager.get_space_by_name("register") else {
            return Vec::new();
        };
        let replies = probe_process::run(addresses.len(), deadline, |index| {
            let entry = addresses[index];
            let evidence =
                crate::analysis::boundaries::scoped(program, entry, definitions, |program| {
                    probe_abi(program, entry, sections)
                })
                .ok()?;
            evidence.complete.then(|| {
                evidence
                    .inputs
                    .into_iter()
                    .map(|(address, size)| (address.get_offset(), size))
                    .collect::<Vec<_>>()
            })
        });
        replies
            .into_iter()
            .map(|reply| {
                reply.map(|inputs| crate::debug_info::abi::Evidence {
                    complete: true,
                    inputs: inputs
                        .into_iter()
                        .map(|(offset, size)| {
                            (
                                ghidra_decompiler::address::Address::new(space.clone(), offset),
                                size,
                            )
                        })
                        .collect(),
                })
            })
            .collect()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (program, addresses, sections, definitions, deadline);
        Vec::new()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Parameter identification only.
    Probe,
    Render {
        caller: bool,
    },
}

#[allow(clippy::too_many_arguments)]
fn render_impl(
    program: &mut Program,
    address: u64,
    sections: &[SectionInfo],
    renames: &[LocalRename],
    signature_context: &str,
    signature_owned: bool,
    names: Option<Arc<SymbolTable>>,
    mode: Mode,
    types: Option<Arc<AppliedTypes>>,
) -> Result<Render> {
    let probe = mode == Mode::Probe;
    crate::semantic::validate_renames(renames, Some(address)).map_err(Error::Lowlevel)?;
    if signature_context.len() > 96 || (signature_owned && signature_context.is_empty()) {
        return Err(Error::Lowlevel(
            "Invalid signature rendering context".into(),
        ));
    }
    let abi = program.language_id().to_string();
    let capture = Shared::default();
    let executable = ExecutableRanges::new(sections).map_err(Error::Lowlevel)?;
    let returned = ReturnedAction::default();
    let architecture = program.architecture();
    let name = architecture
        .allacts
        .currentact
        .clone()
        .ok_or_else(|| Error::Lowlevel("No decompiler action selected".into()))?;
    let print_index = architecture.print;
    let printer = architecture
        .printlist
        .get_mut(print_index)
        .and_then(Option::as_mut)
        .ok_or_else(|| Error::Lowlevel("No decompiler printer selected".into()))?;
    let mut pretty = EmitPrettyPrint::new();
    let line_size = printer.base().emit.get_max_line_size();
    if line_size > 0 {
        pretty.set_max_line_size(line_size)?;
    }
    pretty.set_indent_increment(printer.base().emit.get_indent_increment());
    pretty.lowlevel = Box::new(LocationEmitter::new(Arc::clone(&capture), address, names));
    let original_action = architecture
        .allacts
        .actionmap
        .remove(&name)
        .ok_or_else(|| Error::Lowlevel("Decompiler action unavailable".into()))?;
    let original_emit = std::mem::replace(&mut printer.base_mut().emit, Box::new(pretty));
    architecture.allacts.actionmap.insert(
        name.clone(),
        Box::new(CaptureAction {
            inner: Some(original_action),
            returned: Arc::clone(&returned),
            capture: Arc::clone(&capture),
            executable,
            renames: renames.to_vec(),
            types,
            signature_context: signature_context.into(),
            signature_owned,
            abi,
            probe,
            caller: mode == Mode::Render { caller: true },
        }),
    );
    let engine = crate::performance::span("engine_decompile_inclusive");
    let split_datatype_config = architecture.split_datatype_config;
    let result =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| program.decompile(address)));
    engine.finish(0);
    let architecture = program.architecture();
    architecture.split_datatype_config = split_datatype_config;
    drop(architecture.allacts.actionmap.remove(&name));
    if let Some(original_action) = returned
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .take()
    {
        architecture.allacts.actionmap.insert(name, original_action);
    }
    let printer = architecture.printlist[print_index]
        .as_mut()
        .expect("Restored printer");
    // A printing panic can leave expression stacks holding bank IDs. Clear
    // them with the temporary emitter still installed before reclaiming banks.
    printer.clear();
    printer.base_mut().emit = original_emit;
    // The engine has returned (also on its converted error path), and the
    // original action/printer are restored. Captured IDs are no longer queried.
    if let Some(space) = architecture.manager.get_default_code_space() {
        let address = ghidra_decompiler::address::Address::new(space, address);
        let symbol = architecture.symboltab_ref().ok().and_then(|table| {
            table
                .get_global_scope()
                .and_then(|scope| table.scope_query_function(scope, &address))
        });
        if let Some(symbol) = symbol {
            architecture.with_function(symbol, |function, architecture| {
                capture
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .type_locks
                    .restore(function, architecture)?;
                // Action implementations may cache IDs until reset.
                architecture.with_current_action(|action, architecture| {
                    action.reset(function, architecture);
                    Ok(())
                })?;
                crate::engine_cleanup::clear(function, architecture);
                Ok(())
            })?;
        }
    }
    let result = result.unwrap_or_else(|payload| std::panic::resume_unwind(payload));
    let mut capture = capture.lock().unwrap_or_else(|error| error.into_inner());
    if probe {
        if !capture.probe_complete {
            result?;
            return Err(Error::Lowlevel("ABI probe did not complete".into()));
        }
        return Ok(Render {
            text: String::new(),
            mappings: Vec::new(),
            semantics: SemanticInfo::default(),
            calls: Vec::new(),
            calls_complete: true,
            evidence: std::mem::take(&mut capture.abi_evidence),
            caller: None,
        });
    }
    let mut text = result?;
    let flattening = crate::performance::span("mapping_flatten");
    let mappings = flatten(std::mem::take(&mut capture.spans), &text);
    flattening.finish(mappings.len() as u64);
    if capture.truncated {
        text.push_str(TRUNCATION_TRAILER);
    }
    let globals = capture
        .globals
        .finish(&text, sections, capture.tokens.len());
    let used = capture.tokens.len() + globals.len();
    let semantics = SemanticInfo {
        prototype_source: Default::default(),
        prototype: capture.prototype.take(),
        globals,
        integers: capture.integers.finish(&text, used),
        recovery: std::mem::take(&mut capture.recovery),
        tokens: std::mem::take(&mut capture.tokens),
        locals: std::mem::take(&mut capture.locals.variables),
        warnings: std::mem::take(&mut capture.locals.warnings),
    };
    let _validation = crate::performance::span("semantic_validate");
    semantics
        .validate(&text, address, sections)
        .map_err(Error::Lowlevel)?;
    let calls = capture
        .calls
        .values()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(crate::model::MAX_GRAPH_CALLS + 1)
        .collect::<Vec<_>>();
    let calls_complete = capture.call_walk_complete && calls.len() <= crate::model::MAX_GRAPH_CALLS;
    let mut calls = calls;
    calls.truncate(crate::model::MAX_GRAPH_CALLS);
    Ok(Render {
        text,
        mappings,
        semantics,
        calls,
        calls_complete,
        evidence: std::mem::take(&mut capture.abi_evidence),
        caller: capture.caller.take(),
    })
}

struct Statement {
    start: usize,
    addresses: BTreeSet<u64>,
}

struct LocationEmitter {
    base: EmitBase,
    text: Vec<u8>,
    capture: Shared,
    statements: Vec<Statement>,
    overflow_depth: usize,
    saturated: bool,
    declarations: Vec<Option<usize>>,
    declaration_overflow: usize,
    function: u64,
    names: Option<Arc<SymbolTable>>,
}

impl LocationEmitter {
    fn new(capture: Shared, function: u64, names: Option<Arc<SymbolTable>>) -> Self {
        Self {
            function,
            names,
            base: EmitBase::new(),
            text: Vec::new(),
            capture,
            statements: Vec::new(),
            overflow_depth: 0,
            saturated: false,
            declarations: Vec::new(),
            declaration_overflow: 0,
        }
    }
    fn location(&self, mark: Option<OpMark>) -> Option<u64> {
        let mark = mark?;
        self.capture
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .operations
            .get(&mark.id)
            .copied()
    }
    fn record(&self, start: usize, addresses: Vec<u64>) {
        if start >= self.text.len() || addresses.is_empty() {
            return;
        }
        let mut capture = self
            .capture
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if capture.spans.len() < MAX_CODE_MAPPINGS {
            capture.spans.push(CodeMapping {
                start,
                end: self.text.len(),
                addresses,
            });
        }
    }
    fn semantic_token(&self, start: usize, text: &str, kind: TokenKind) {
        if self.text.len() - start != text.len() || text.is_empty() {
            return;
        }
        let mut capture = self.capture.lock().unwrap_or_else(|e| e.into_inner());
        if capture.tokens.len() < MAX_TOKENS {
            capture.tokens.push(SemanticToken {
                start,
                end: self.text.len(),
                kind,
            });
        }
    }
    fn append(&mut self, text: &str) {
        if self.saturated {
            return;
        }
        let mut count = TEXT_BUDGET.saturating_sub(self.text.len()).min(text.len());
        while !text.is_char_boundary(count) {
            count -= 1;
        }
        self.text.extend_from_slice(&text.as_bytes()[..count]);
        if count < text.len() {
            self.saturated = true;
            self.capture
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .truncated = true;
        }
    }
    fn spaces_bounded(&mut self, count: i32) {
        if self.saturated {
            return;
        }
        let count = count.max(0) as usize;
        let available = TEXT_BUDGET.saturating_sub(self.text.len());
        self.text
            .resize(self.text.len() + count.min(available), b' ');
        if count > available {
            self.saturated = true;
            self.capture
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .truncated = true;
        }
    }
    fn token(&mut self, text: &str, mark: Option<OpMark>) -> Result<()> {
        let start = self.text.len();
        self.append(text);
        // A fully omitted token must not contribute PCs to an earlier visible
        // prefix of the same statement. A partial visible token retains its PC.
        if self.text.len() == start {
            return Ok(());
        }
        let pc = self.location(mark);
        for statement in &mut self.statements {
            if let Some(pc) = pc
                && statement.addresses.len() < MAX_MAPPING_ADDRESSES
            {
                statement.addresses.insert(pc);
            }
        }
        if self.statements.is_empty()
            && let Some(pc) = pc
        {
            self.record(start, vec![pc]);
        }
        Ok(())
    }
}

macro_rules! no_output {
    ($($name:ident($($argument:ident:$ty:ty),*) -> $result:ty = $value:expr;)*) => {
        $(fn $name(&mut self, $($argument:$ty),*) -> Result<$result> { Ok($value) })*
    };
}

impl Emit for LocationEmitter {
    fn base(&self) -> &EmitBase {
        &self.base
    }
    fn base_mut(&mut self) -> &mut EmitBase {
        &mut self.base
    }
    fn as_dyn(&mut self) -> &mut dyn Emit {
        self
    }
    no_output! {
        begin_document() -> i32 = 0;
        end_document(_id:i32) -> () = ();
        begin_function(_function:Option<&FuncMark>) -> i32 = 0;
        end_function(_id:i32) -> () = ();
        begin_block(_block:Option<BlockMark>) -> i32 = 0;
        end_block(_id:i32) -> () = ();
        begin_return_type(_node:Option<VarnodeMark>) -> i32 = 0;
        end_return_type(_id:i32) -> () = ();
        begin_func_proto() -> i32 = 0;
        end_func_proto(_id:i32) -> () = ();
    }
    fn begin_var_decl(&mut self, symbol: Option<SymbolMark>) -> Result<i32> {
        let index = symbol.and_then(|s| {
            self.capture
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .locals
                .symbols
                .get(&s.id)
                .copied()
        });
        if self.declaration_overflow > 0 || self.declarations.len() >= MAX_STATEMENT_DEPTH {
            self.declaration_overflow = self.declaration_overflow.saturating_add(1);
        } else {
            self.declarations.push(index);
        }
        Ok(0)
    }
    fn end_var_decl(&mut self, _id: i32) -> Result<()> {
        if self.declaration_overflow > 0 {
            self.declaration_overflow -= 1;
        } else {
            self.declarations.pop();
        }
        Ok(())
    }
    fn begin_statement(&mut self, mark: Option<OpMark>) -> Result<i32> {
        if self.overflow_depth > 0 || self.statements.len() >= MAX_STATEMENT_DEPTH {
            self.overflow_depth = self.overflow_depth.saturating_add(1);
            return Ok(-1);
        }
        let addresses = self.location(mark).into_iter().collect();
        self.statements.push(Statement {
            start: self.text.len(),
            addresses,
        });
        Ok(self.statements.len() as i32)
    }
    fn end_statement(&mut self, _id: i32) -> Result<()> {
        // EmitPrettyPrint forwards its own token IDs, rather than the return
        // values from this lowlevel emitter's begin_statement.
        if self.overflow_depth > 0 {
            self.overflow_depth = self.overflow_depth.saturating_sub(1);
            return Ok(());
        }
        if let Some(statement) = self.statements.pop() {
            self.record(statement.start, statement.addresses.into_iter().collect());
        }
        Ok(())
    }
    fn tag_line(&mut self) -> Result<()> {
        self.tag_line_indent(self.base.indentlevel)
    }
    fn tag_line_indent(&mut self, indent: i32) -> Result<()> {
        self.append("\n");
        self.spaces_bounded(indent);
        Ok(())
    }
    fn tag_variable(
        &mut self,
        text: &str,
        highlight: SyntaxHighlight,
        node: Option<VarnodeMark>,
        op: Option<OpMark>,
    ) -> Result<()> {
        #[cfg(test)]
        if op.is_some() {
            match PRINT_FAILURE.replace(0) {
                1 => panic!("injected expression printing panic"),
                2 => return Err(Error::Lowlevel("injected expression printing error".into())),
                _ => {}
            }
        }
        let start = self.text.len();
        self.token(text, op)?;
        if highlight == SyntaxHighlight::ConstColor && self.text.len() - start == text.len() {
            if let Some(node) = node {
                self.capture
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .integers
                    .emit(start, text, node);
            }
        } else if highlight == SyntaxHighlight::GlobalColor && self.text.len() - start == text.len()
        {
            self.capture
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .globals
                .emit(start, text, node, op);
        } else if matches!(
            highlight,
            SyntaxHighlight::VarColor | SyntaxHighlight::ParamColor
        ) {
            let capture = self.capture.lock().unwrap_or_else(|e| e.into_inner());
            let local = match node {
                Some(node) => capture.locals.nodes.get(&node.id).copied(),
                None if op.is_some() => op.and_then(|mark| capture.stack.address(mark)),
                None if self.declaration_overflow == 0 => {
                    self.declarations.last().copied().flatten()
                }
                None => None,
            };
            // Optimized output can print a captured member under another
            // variable's name. Such a token is not verified as that local, so
            // it stays unsupported instead of rejecting the whole result.
            let local = local.filter(|&index| {
                capture
                    .locals
                    .variables
                    .get(index)
                    .is_some_and(|variable| variable.name == text)
            });
            drop(capture);
            self.semantic_token(start, text, TokenKind::Local { local });
        }
        Ok(())
    }
    fn tag_op(
        &mut self,
        text: &str,
        _highlight: SyntaxHighlight,
        op: Option<OpMark>,
    ) -> Result<()> {
        self.token(text, op)
    }
    fn tag_func_name(
        &mut self,
        text: &str,
        _highlight: SyntaxHighlight,
        function: Option<&FuncMark>,
        op: Option<OpMark>,
    ) -> Result<()> {
        let start = self.text.len();
        // Function prototypes have no CALL op. Indirect calls never enter this map.
        let target = op.and_then(|op| {
            self.capture
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .calls
                .get(&op.id)
                .copied()
        });
        let entry = function.map(|mark| mark.entry.get_offset());
        // Only a verified direct-call target, or this function's own
        // declaration, has an exact address. Everything else keeps engine text.
        let named = match (target, op) {
            (Some(target), _) => entry.is_none_or(|entry| entry == target).then_some(target),
            (None, None) => entry.filter(|&entry| entry == self.function),
            (None, Some(_)) => None,
        };
        let names = self.names.clone();
        let shown = named
            .zip(names.as_deref())
            .and_then(|(address, names)| names.display_for(address, text))
            .unwrap_or(text);
        self.token(shown, op)?;
        if let Some(target) = target {
            self.semantic_token(start, shown, TokenKind::Call { target });
        }
        Ok(())
    }
    fn tag_type(
        &mut self,
        text: &str,
        _highlight: SyntaxHighlight,
        _datatype: Option<&TypeMark>,
    ) -> Result<()> {
        self.token(text, None)
    }
    fn tag_field(
        &mut self,
        text: &str,
        _highlight: SyntaxHighlight,
        _datatype: Option<&TypeMark>,
        _offset: i32,
        op: Option<OpMark>,
    ) -> Result<()> {
        self.token(text, op)
    }
    fn tag_bit_field(
        &mut self,
        text: &str,
        _highlight: SyntaxHighlight,
        _datatype: Option<&TypeMark>,
        _id: i32,
        op: Option<OpMark>,
    ) -> Result<()> {
        self.token(text, op)
    }
    fn tag_comment(
        &mut self,
        text: &str,
        _highlight: SyntaxHighlight,
        _space: Option<&SpaceRef>,
        _offset: u64,
    ) -> Result<()> {
        self.token(text, None)
    }
    fn tag_label(
        &mut self,
        text: &str,
        _highlight: SyntaxHighlight,
        _space: Option<&SpaceRef>,
        _offset: u64,
    ) -> Result<()> {
        self.token(text, None)
    }
    fn tag_case_label(
        &mut self,
        text: &str,
        _highlight: SyntaxHighlight,
        op: Option<OpMark>,
        _value: u64,
    ) -> Result<()> {
        self.token(text, op)
    }
    fn print(&mut self, text: &str, _highlight: SyntaxHighlight) -> Result<()> {
        self.token(text, None)
    }
    fn open_paren(&mut self, paren: &str, id: i32) -> Result<i32> {
        self.append(paren);
        self.base.parenlevel += 1;
        Ok(id)
    }
    fn close_paren(&mut self, paren: &str, _id: i32) -> Result<()> {
        self.append(paren);
        self.base.parenlevel -= 1;
        Ok(())
    }
    fn spaces(&mut self, count: i32, _bump: i32) -> Result<()> {
        self.spaces_bounded(count);
        Ok(())
    }
    fn set_output_stream(&mut self, text: Vec<u8>) {
        self.text = text;
    }
    fn get_output_stream(&mut self) -> &mut Vec<u8> {
        &mut self.text
    }
    fn emits_markup(&self) -> bool {
        false
    }
}

fn flatten(spans: Vec<CodeMapping>, text: &str) -> Vec<CodeMapping> {
    let mut events = Vec::with_capacity(spans.len() * 2);
    for (index, span) in spans.iter().enumerate() {
        if span.start >= span.end
            || span.end > text.len()
            || !text.is_char_boundary(span.start)
            || !text.is_char_boundary(span.end)
        {
            continue;
        }
        events.push((span.start, true, index));
        events.push((span.end, false, index));
    }
    events.sort_unstable();
    let mut active = BTreeSet::new();
    let mut mappings: Vec<CodeMapping> = Vec::new();
    let mut references = 0;
    let mut cursor = 0;
    while cursor < events.len() {
        let position = events[cursor].0;
        while cursor < events.len() && events[cursor].0 == position {
            let (_, begin, index) = events[cursor];
            let key = (spans[index].end - spans[index].start, index);
            if begin {
                active.insert(key);
            } else {
                active.remove(&key);
            }
            cursor += 1;
        }
        let Some(&(end, _, _)) = events.get(cursor) else {
            break;
        };
        let Some(&(_, index)) = active.first() else {
            continue;
        };
        let addresses = &spans[index].addresses;
        if let Some(previous) = mappings.last_mut()
            && previous.end == position
            && previous.addresses == *addresses
        {
            previous.end = end;
            continue;
        }
        if mappings.len() >= MAX_CODE_MAPPINGS
            || addresses.len() > MAX_CODE_ADDRESS_REFS - references
        {
            break;
        }
        references += addresses.len();
        mappings.push(CodeMapping {
            start: position,
            end,
            addresses: addresses.clone(),
        });
    }
    mappings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn omitted_tokens_cannot_add_locations_to_a_truncated_visible_statement() {
        let capture = Shared::default();
        capture.lock().unwrap().operations.extend([
            (OpId(0), 0x401010),
            (OpId(1), 0x401013),
            (OpId(2), 0x401016),
        ]);
        let mut emitter = LocationEmitter::new(Arc::clone(&capture), 0, None);
        let first = OpMark {
            id: OpId(0),
            time: 1,
        };
        emitter.begin_statement(Some(first)).unwrap();
        emitter
            .tag_op("x", SyntaxHighlight::NoColor, Some(first))
            .unwrap();
        emitter.spaces_bounded((TEXT_BUDGET - 1) as i32);
        for id in [OpId(1), OpId(2)] {
            emitter
                .tag_op(
                    "omitted",
                    SyntaxHighlight::NoColor,
                    Some(OpMark { id, time: 2 }),
                )
                .unwrap();
        }
        emitter.end_statement(1).unwrap();
        let text = String::from_utf8(emitter.text).unwrap();
        let mappings = flatten(std::mem::take(&mut capture.lock().unwrap().spans), &text);
        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings[0].addresses, [0x401010]);
        assert!(capture.lock().unwrap().truncated);
    }

    #[test]
    fn expression_statement_retains_multiple_machine_locations_and_utf8_spans() {
        let capture = Shared::default();
        capture
            .lock()
            .unwrap()
            .operations
            .extend([(OpId(0), 0x401010), (OpId(1), 0x401013)]);
        let mut emitter = LocationEmitter::new(Arc::clone(&capture), 0, None);
        emitter
            .begin_statement(Some(OpMark {
                id: OpId(0),
                time: 1,
            }))
            .unwrap();
        emitter
            .tag_variable(
                "π",
                SyntaxHighlight::VarColor,
                None,
                Some(OpMark {
                    id: OpId(0),
                    time: 1,
                }),
            )
            .unwrap();
        emitter.print(" + ", SyntaxHighlight::NoColor).unwrap();
        emitter
            .tag_op(
                "x",
                SyntaxHighlight::NoColor,
                Some(OpMark {
                    id: OpId(1),
                    time: 2,
                }),
            )
            .unwrap();
        emitter.end_statement(12345).unwrap();
        let text = String::from_utf8(emitter.text.clone()).unwrap();
        let mappings = flatten(std::mem::take(&mut capture.lock().unwrap().spans), &text);
        assert_eq!(mappings.len(), 1);
        assert_eq!(&text[mappings[0].start..mappings[0].end], "π + x");
        assert_eq!(mappings[0].addresses, [0x401010, 0x401013]);
    }

    #[test]
    fn oversized_unicode_and_nested_statements_stay_bounded() {
        let capture = Shared::default();
        let mut emitter = LocationEmitter::new(Arc::clone(&capture), 0, None);
        for _ in 0..MAX_STATEMENT_DEPTH + 20 {
            emitter.begin_statement(None).unwrap();
        }
        emitter
            .print(
                &"界".repeat(TEXT_BUDGET / 3 + 100),
                SyntaxHighlight::NoColor,
            )
            .unwrap();
        for _ in 0..MAX_STATEMENT_DEPTH + 20 {
            emitter.end_statement(999).unwrap();
        }
        assert!(emitter.text.len() <= TEXT_BUDGET);
        assert!(std::str::from_utf8(&emitter.text).is_ok());
        assert!(capture.lock().unwrap().truncated);
        assert!(emitter.statements.is_empty());
        assert_eq!(emitter.overflow_depth, 0);
    }

    #[test]
    fn nested_mappings_choose_inner_statement_and_never_overlap() {
        let text = "a β c";
        let mappings = flatten(
            vec![
                CodeMapping {
                    start: 0,
                    end: text.len(),
                    addresses: vec![1],
                },
                CodeMapping {
                    start: 2,
                    end: 4,
                    addresses: vec![2, 3],
                },
            ],
            text,
        );
        assert_eq!(
            mappings
                .iter()
                .map(|mapping| (mapping.start, mapping.end))
                .collect::<Vec<_>>(),
            [(0, 2), (2, 4), (4, 6)]
        );
        assert_eq!(mappings[1].addresses, [2, 3]);
    }
}
