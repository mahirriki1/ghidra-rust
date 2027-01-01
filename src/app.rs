//! Native desktop shell. Blocking analysis is disposable process work; dialogs
//! and sidecar I/O run on bounded background jobs, with generation-bound results.

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use eframe::egui::{self, RichText, ScrollArea, TextEdit};

use crate::annotation_display::{AnnotationBrowser, CodeRow, CommentRows};
use crate::client::{WorkerClient, WorkerEvent};
use crate::decoder_ui::{DecoderAction, DecoderPanel};
use crate::discovery::DiscoverySnapshot;
use crate::file_dialog::{FileDialogKind, FileDialogs, request_file};
use crate::function_presentation::{
    DecompilationError, Listing, PreparedDecompilation, PreparedGraph,
};
use crate::function_results::{FunctionResults, ResultBinding};
use crate::graph::{GraphAction, GraphCanvas};
use crate::hex_ui::{HexAction, HexPanel};
use crate::model::*;
use crate::project::{EmbeddedBinary, LoadedProject, ProjectData};
use crate::result_store::{ResultOrigin, Shared};
use crate::search::SearchState;
use crate::search_jobs::{
    Capture, CaptureInput, Destination, MemoryMode, MemorySearch, SearchKind, SearchView, Searches,
    SourceEpochs, TextPhase, TextSearch,
};
use crate::search_ui::{DialogKind, DialogResult, ResultAction, SearchDialog, SearchForm, Submit};
use crate::selection::SemanticSelection;
use crate::semantic::{LocalIdentity, LocalRename, SemanticInfo, TokenKind};
use crate::session::{Annotation, BinaryProtection, Session};
use crate::signature_ui::{DraftParameter, SignatureAction, SignatureEditor};
use crate::signatures::{self, FunctionSignature};
use crate::table_sort::{SortKey, TableSort, tsv_row};
use crate::theme::{self, icons::Icon};
use crate::xrefs::{
    AccessFilter, CallDirection, CallRow, DataRow, TargetKind, TargetSet, XrefTarget,
};
use context_menu::MenuSource;

const DEADLINE: Duration = crate::model::WORKER_REQUEST_TIMEOUT;
const FILE_BUSY: &str = "Wait for the current file operation";
/// Status while a stopped Decompile is rendered once more without debug work.
const RECOVERY_STATUS: &str = "Worker stopped; retrying with inferred prototypes";

/// The analysis worker: this executable. Unit tests run in Cargo's harness,
/// which is not a worker; they use [`test_worker`].
fn worker_executable() -> std::io::Result<PathBuf> {
    #[cfg(test)]
    {
        test_worker()
    }
    #[cfg(not(test))]
    {
        std::env::current_exe()
    }
}

/// The application a full `cargo test` (or `cargo build`) places beside the
/// unit-test harness, or an explicit worker executable named by
/// `GHIDRA_RUST_TEST_WORKER` (test builds only). A lib-only run without it
/// fails clearly instead of starting the harness as a worker.
#[cfg(test)]
pub(crate) fn test_worker() -> std::io::Result<PathBuf> {
    if let Some(explicit) = std::env::var_os("GHIDRA_RUST_TEST_WORKER") {
        let explicit = PathBuf::from(explicit);
        return if explicit.is_file() {
            Ok(explicit)
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "GHIDRA_RUST_TEST_WORKER does not name a built worker executable",
            ))
        };
    }
    std::env::current_exe()?
        .parent()
        .and_then(Path::parent)
        .map(|dir| {
            dir.join(if cfg!(windows) {
                "ghidra-rust.exe"
            } else {
                "ghidra-rust"
            })
        })
        .filter(|app| app.is_file())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "unit tests need the built ghidra-rust worker: run `cargo build` or a full `cargo test`",
            )
        })
}
/// Decompiler line pitch: denser than table rows, like a code editor.
const CODE_ROW_HEIGHT: f32 = 18.0;
use crate::listing_edits::HISTORY_LIMIT;
/// Per-frame work for the function filter, keeping typing responsive.
const FILTER_FRAME_BUDGET: Duration = Duration::from_millis(4);

mod cache_redraw;
mod commands;
mod constant_display;
mod context_menu;
mod docks;
mod extensions;
#[cfg(feature = "capture")]
mod fixture_capture;
mod function_filter;
mod launch_graph;
#[cfg(windows)]
mod launch_open;
mod preferences;
use commands::Action as Command;
#[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
mod debug_follow;
#[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
mod debug_trace;
mod decompiler_evidence;
mod decompiler_tabs;
mod discovery_frame;
mod edit_history;
#[path = "app/graph_preparation.rs"]
mod graph_preparation;
mod listing_commands;
mod listing_cursor;
mod listing_destinations;
mod loader_dialog;
mod managed_upgrade;
mod program_cursor;
mod program_listing;
mod project_index;
mod project_restore;
mod pseudocode_folds;
mod search_frame;
mod type_manager;
mod variable_uses;
mod workspace;
pub(crate) use type_manager::{next_draft_id, picker::TypePicker};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Tab {
    Graph,
    #[default]
    Listing,
    Strings,
    Crypto,
    Decode,
    Hex,
    References,
    /// Results of the current memory or program-text search.
    Search,
}

/// The list shown in the left Functions dock; session-only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum FunctionDock {
    #[default]
    Functions,
    Imports,
    Exports,
}

const FUNCTION_DOCK_TABS: [(FunctionDock, &str); 3] = [
    (FunctionDock::Functions, "Functions"),
    (FunctionDock::Imports, "Imports"),
    (FunctionDock::Exports, "Exports"),
];

#[derive(Clone)]
enum BrowserDialogKind {
    Rename { address: u64, function: bool },
    GoTo,
    RenameLocal { identity: LocalIdentity },
}

struct BrowserDialog {
    kind: BrowserDialogKind,
    text: String,
    error: Option<String>,
    focus: bool,
    generation: u64,
    /// Exact source snapshot a menu-origin draft was opened against.
    menu_context: Option<context_menu::MenuDraft>,
}

/// Where a binary opens: `main`, else its entry point, else its lowest known
/// function, each only when it is file-backed executable code. A shared
/// library's zero entry is not a location, so it may have none.
fn start_address(info: &BinaryInfo) -> Option<u64> {
    let code = |address: &u64| crate::call_analysis::code_address(info, *address);
    info.functions
        .iter()
        .find(|function| function.name == "main")
        .map(|function| function.address)
        .filter(code)
        .or(Some(info.entry).filter(code))
        .or_else(|| {
            info.functions
                .iter()
                .map(|function| function.address)
                .filter(code)
                .min()
        })
}

/// Whether a section stores the byte at `address` in the file.
fn file_backed(info: &BinaryInfo, address: u64) -> bool {
    info.sections
        .iter()
        .any(|section| section.backs(address, 1))
}

/// The greatest entry strictly below `address`, or the smallest strictly
/// above it, in an inventory validated as strictly address-ordered.
fn adjacent_entry(functions: &[FunctionInfo], address: u64, forward: bool) -> Option<u64> {
    let function = if forward {
        functions.get(functions.partition_point(|function| function.address <= address))
    } else {
        functions
            .partition_point(|function| function.address < address)
            .checked_sub(1)
            .and_then(|index| functions.get(index))
    };
    function.map(|function| function.address)
}

fn info_without_functions(info: &BinaryInfo) -> BinaryInfo {
    BinaryInfo {
        loader: info.loader.clone(),
        path: String::new(),
        architecture: info.architecture.clone(),
        format: info.format.clone(),
        entry: info.entry,
        file_len: info.file_len,
        sha256: info.sha256.clone(),
        source_identity: info.source_identity,
        sections: info.sections.clone(),
        functions: vec![],
        functions_truncated: info.functions_truncated,
        warnings: vec![],
    }
}

/// UI annotation labels can be longer than worker inventory names.
fn inventory_name(name: &str) -> &str {
    crate::model::inventory_spelling(name)
}

/// Addresses whose displayed inventory entry a freshly opened worker lacks.
/// The next function-name synchronization from `addresses`, packed by encoded
/// size so typical names need few worker round trips. Addresses no longer in
/// the inventory are skipped.
fn next_sync_batch(addresses: &mut VecDeque<u64>, functions: &[FunctionInfo]) -> Vec<FunctionInfo> {
    let mut batch = Vec::new();
    let mut bytes = 0;
    while let Some(&address) = addresses.front() {
        if let Some(function) = function_at(functions, address) {
            let name = inventory_name(&function.name);
            let size = crate::model::sync_entry_bytes(name);
            if batch.len() == MAX_DISCOVERY_SYNC_FUNCTIONS
                || (!batch.is_empty() && bytes + size > crate::model::MAX_SYNC_FUNCTION_BYTES)
            {
                break;
            }
            bytes += size;
            batch.push(FunctionInfo {
                address,
                name: name.to_owned(),
            });
        }
        addresses.pop_front();
    }
    batch
}

/// Whether discovery may continue after `request` failed. Reopening, its own
/// name synchronization and signature replay are not retried, and legacy full
/// discovery has no batches.
fn resumes_discovery(request: &Request) -> bool {
    !matches!(
        request,
        Request::Open { .. }
            | Request::SyncListing { .. }
            | Request::SyncFunctions { .. }
            | Request::SyncTypes { .. }
            | Request::SyncSignatures { .. }
            | Request::Discover
    )
}

fn replay_addresses(worker: &[FunctionInfo], desired: &[FunctionInfo]) -> VecDeque<u64> {
    desired
        .iter()
        .filter(|function| {
            function_at(worker, function.address)
                .is_none_or(|current| current.name != inventory_name(&function.name))
        })
        .map(|function| function.address)
        .collect()
}

static NO_SEMANTICS: SemanticInfo = SemanticInfo {
    prototype_source: crate::semantic::PrototypeSource::Inferred,
    prototype: None,
    tokens: Vec::new(),
    globals: Vec::new(),
    integers: Vec::new(),
    recovery: Vec::new(),
    locals: Vec::new(),
    warnings: Vec::new(),
};

// Field-level accessors keep the displayed results borrowable alongside
// mutable access to other desktop fields.
fn graph_view(graph: &Option<Shared<PreparedGraph>>) -> Option<&FunctionView> {
    graph.as_deref().map(|graph| graph.view())
}

fn listing_of(graph: &Option<Shared<PreparedGraph>>) -> Listing<'_> {
    graph
        .as_deref()
        .map_or(Listing::empty(), |graph| graph.listing())
}

fn code_text(code: &Option<Shared<PreparedDecompilation>>) -> &str {
    code.as_deref().map_or("", |code| code.text())
}

fn code_lines(code: &Option<Shared<PreparedDecompilation>>) -> &[(usize, usize)] {
    code.as_deref().map_or(&[], |code| code.lines())
}

/// The painter and occurrence navigation share the same character limit.
/// All stored mark offsets still address the original UTF-8 source.
fn decompiler_line_len(line: &str) -> usize {
    const MAX_GLYPHS: usize = 2000;
    if line.len() <= MAX_GLYPHS {
        line.len()
    } else {
        line.char_indices()
            .nth(MAX_GLYPHS)
            .map_or(line.len(), |(at, _)| at)
    }
}

/// Hit-test one unwrapped line by glyph, since the nearest insertion caret
/// advances to the next character halfway through a glyph. The synthetic
/// truncation ellipsis has no corresponding byte in the visible source.
fn decompiler_byte_at(galley: &egui::Galley, visible: &str, x: f32) -> Option<usize> {
    let row = galley.rows.first()?;
    let x = x - row.pos.x;
    if x >= row.glyphs.last()?.max_x() {
        return None;
    }
    let column = row
        .glyphs
        .partition_point(|glyph| glyph.pos.x <= x)
        .checked_sub(1)?;
    visible.char_indices().nth(column).map(|(byte, _)| byte)
}

fn semantics_of(code: &Option<Shared<PreparedDecompilation>>) -> &SemanticInfo {
    code.as_deref()
        .map_or(&NO_SEMANTICS, |code| code.semantics())
}

/// Bytes Decode reads at a taken address, which has no access width.
const ADDRESS_DECODE_BYTES: u32 = 64;

/// Explicit target choices for one selection, bound to the state they came from.
struct XrefChoices {
    key: XrefKey,
    set: TargetSet,
}

/// Generation, selection, annotation revision and reference-evidence revision.
type XrefKey = (u64, u64, u64, u64);

/// Filtered References rows, recomputed only when an input changes.
#[derive(Clone, PartialEq)]
struct ReferenceRowsKey {
    generation: u64,
    references: u64,
    revision: u64,
    names: u64,
    data: bool,
    scope: Option<u64>,
    explicit: bool,
    direction: CallDirection,
    access: AccessFilter,
    filter: String,
}

struct ReferenceRows {
    key: ReferenceRowsKey,
    calls: Vec<CallRow>,
    data: Vec<DataRow>,
}

/// Display orders of the app's sortable tables. Each native row list's
/// epoch changes whenever that list is rebuilt.
#[derive(Default)]
struct TableSorts {
    functions: TableSort<(u64, u64), usize>,
    function_rows: u64,
    strings: TableSort<(u64, u64), usize>,
    string_rows: u64,
    calls: TableSort<ReferenceRowsKey, CallRow>,
    data: TableSort<ReferenceRowsKey, DataRow>,
}

impl TableSorts {
    /// A binary closed: every sort returns to native order.
    fn reset(&mut self) {
        *self = Self {
            function_rows: self.function_rows.wrapping_add(1),
            string_rows: self.string_rows.wrapping_add(1),
            ..Self::default()
        };
    }
}

struct DiscoveryPublication {
    /// Display inventory when the batch changed it.
    functions: Option<Vec<FunctionInfo>>,
    inventory: crate::discovery::WorkerInventory,
    truncated: bool,
    index: Arc<crate::call_analysis::CallIndex>,
}

struct DiscoveryUpdate {
    budget_exhausted: bool,
    partial_index: Option<Arc<crate::call_analysis::CallIndex>>,
    generation: u64,
    state: crate::discovery::Discovery,
    /// Committed results for project saves, built off the GUI thread.
    saved: Arc<DiscoverySnapshot>,
    publication: Result<Option<DiscoveryPublication>, String>,
}

/// Byte reads have an explicit consumer; the active tab is only an optional
/// Decode focus hint, never a destination selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ByteDestination {
    Decode,
    HexPage {
        token: u64,
    },
    /// A page of the Program listing's byte rows, bound to the binary and
    /// a Program-listing token only.
    Listing {
        token: u64,
    },
}

#[derive(Clone, Copy)]
struct ByteBinding {
    generation: u64,
    intent: u64,
    destination: ByteDestination,
}

struct Pending {
    id: u64,
    request: Request,
    started: Instant,
    selection: u64,
    revision: u64,
    byte_origin: (Option<u64>, Tab),
    bytes: Option<ByteBinding>,
    /// Store identity captured when a function request was sent.
    result: Option<ResultBinding>,
}

impl Pending {
    fn new(
        id: u64,
        request: Request,
        started: Instant,
        origin: RequestOrigin,
        result: Option<ResultBinding>,
    ) -> Self {
        Self {
            id,
            request,
            started,
            selection: origin.selection,
            revision: origin.revision,
            byte_origin: origin.byte_origin,
            bytes: origin.bytes,
            result,
        }
    }
}

/// Whether a user request arriving while `pending` runs queues behind it
/// instead of restarting the worker: bounded background work, including the
/// Program listing's bodies and byte pages.
fn queues_behind(pending: &Pending) -> bool {
    matches!(
        pending.request,
        Request::DiscoverBatch { .. }
            | Request::SyncFunctions { .. }
            | Request::SymbolNames { .. }
            | Request::ClassTables
            | Request::Linkage { .. }
            | Request::SearchMemory { .. }
            | Request::Listing { .. }
    ) || is_listing_bytes(pending)
}

/// Whether `pending` reads a page for the Program listing's byte rows.
fn is_listing_bytes(pending: &Pending) -> bool {
    matches!(
        pending.bytes,
        Some(ByteBinding {
            destination: ByteDestination::Listing { .. },
            ..
        })
    )
}

/// The status-bar task of `pending`.
fn pending_task(pending: &Pending) -> &'static str {
    if is_listing_bytes(pending) {
        "Loading listing"
    } else {
        request_task(&pending.request)
    }
}

/// The one inference-only recovery of a Decompile whose worker stopped
/// before its baseline, bound to that request and its context. It exists
/// only inside its own queued action ([`ScheduledAction::Recover`]), which is the
/// one-shot authority: moving it is the only way it can be sent.
#[derive(Clone)]
struct DebugRetry {
    address: u64,
    generation: u64,
    /// The replacement worker's epoch, bound when its Open is installed.
    epoch: Option<u64>,
    /// The stopped request's origin; the recovery is sent with it.
    origin: RequestOrigin,
    result: Option<ResultBinding>,
    /// Whether the stopped request was a Refresh.
    refresh: bool,
    /// The stopped request's wire id and worker epoch, for diagnostics
    /// (wire ids restart in every worker).
    stopped: (u64, u64),
}

/// What a function request is for beyond its wire form. It travels with the
/// request through the Open follow-up, the foreground queue, the sent
/// request and a Graph's presentation, and is never inferred later from an
/// address.
#[derive(Clone, Default)]
enum ScheduledAction {
    #[default]
    Ordinary,
    /// An explicit Refresh: the function's Decompile bypasses reuse of
    /// verified renders, once.
    Refresh,
    /// The one inference-only recovery of a stopped Decompile.
    Recover(Box<DebugRetry>),
}

impl ScheduledAction {
    fn refresh(&self) -> bool {
        match self {
            Self::Ordinary => false,
            Self::Refresh => true,
            Self::Recover(retry) => retry.refresh,
        }
    }
}

/// A request waiting in the foreground queue or as an Open follow-up,
/// with its intent.
#[derive(Clone)]
struct Queued {
    request: Request,
    intent: ScheduledAction,
}

impl From<Request> for Queued {
    fn from(request: Request) -> Self {
        Self {
            request,
            intent: ScheduledAction::Ordinary,
        }
    }
}

impl std::fmt::Debug for Queued {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let intent = match &self.intent {
            ScheduledAction::Ordinary => "ordinary",
            ScheduledAction::Refresh => "refresh",
            ScheduledAction::Recover(_) => "recover",
        };
        write!(f, "{:?} ({intent})", self.request)
    }
}

impl std::ops::Deref for Queued {
    type Target = Request;
    fn deref(&self) -> &Request {
        &self.request
    }
}

/// One logical Decompile dispatch, recorded at the physical Prepare seam
/// for tests: a wire Prepare, or (`cached`) an adopted verified result.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SentDecompile {
    address: u64,
    refresh: bool,
    inference_only: bool,
    epoch: u64,
    cached: bool,
}

/// Whether `queued` is function work (a Graph or Decompile).
fn function_work(queued: &Queued) -> bool {
    matches!(
        queued.request,
        Request::Graph { .. } | Request::Decompile { .. }
    )
}

struct Opening {
    inspected: Option<loader_dialog::Source>,
    path: PathBuf,
    preserve: bool,
    follow: Option<Queued>,
    revision: u64,
    follow_origin: RequestOrigin,
}

#[derive(Clone, Copy)]
struct RequestOrigin {
    selection: u64,
    revision: u64,
    byte_origin: (Option<u64>, Tab),
    bytes: Option<ByteBinding>,
}

/// Analyses offered by the auto-analysis dialog; kept for the session.
#[derive(Clone, Copy)]
struct AnalysisOptions {
    functions: bool,
    strings: bool,
    crypto: bool,
}

impl Default for AnalysisOptions {
    fn default() -> Self {
        Self {
            functions: true,
            strings: true,
            crypto: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AnalysisStep {
    Strings,
    Crypto,
    Functions,
}

impl AnalysisStep {
    fn label(self) -> &'static str {
        match self {
            Self::Strings => "defined strings",
            Self::Crypto => "FindCrypt constants",
            Self::Functions => "function discovery",
        }
    }

    fn owns(self, request: &Request) -> bool {
        matches!(
            (self, request),
            (
                Self::Strings,
                Request::Strings | Request::StringsWithOptions { .. }
            ) | (Self::Crypto, Request::Crypto)
        )
    }
}

struct AnalyzePrompt {
    generation: u64,
    first_open: bool,
}

/// Selected analyses run one at a time whenever the worker is otherwise idle,
/// so they never preempt navigation or each other.
struct AnalysisPlan {
    generation: u64,
    started: Instant,
    steps: VecDeque<AnalysisStep>,
    current: Option<AnalysisStep>,
    total: usize,
}

/// Transient presentation survives while background adoption owns `Discovery`.
/// It is never loaded from projects or recreated by a late reply after Cancel.
struct DiscoveryActivity {
    /// Unique even for two live applications with identical binary and counters.
    run: Arc<()>,
    generation: u64,
    started: Instant,
    known: Option<crate::discovery::FunctionProgress>,
    scanning: bool,
}

#[derive(Debug)]
struct RunPresentation {
    phase: &'static str,
    elapsed: Duration,
    step: Option<(usize, usize)>,
    progress: theme::BarProgress,
    known: Option<crate::discovery::FunctionProgress>,
    foreground: Option<&'static str>,
}

impl RunPresentation {
    fn label(&self) -> String {
        let mut label = self.phase.to_owned();
        if let theme::BarProgress::KnownFunctions { processed, total } = self.progress {
            label.push_str(&format!(" {processed}/{total}"));
        }
        if let Some((current, total)) = self.step {
            label.push_str(&format!(" · step {current}/{total}"));
        }
        label.push_str(&format!(" · {:.1}s", self.elapsed.as_secs_f32()));
        label
    }
}

/// Pages of one worker's symbol-name table, bound to the binary generation and
/// worker epoch that announced it.
struct SymbolFetch {
    generation: u64,
    epoch: u64,
    pages: crate::symbol_names::SymbolNameFetch,
}

/// Shown name for an exact inventory entry, and its original symbol when that
/// differs. A non-empty analyst label wins, then the worker's display name,
/// then the effective inventory name. Text never becomes an identity.
fn function_display<'a>(
    session: Option<&'a Session>,
    symbols: Option<&'a crate::symbol_names::SymbolNames>,
    function: &'a FunctionInfo,
) -> (&'a str, Option<&'a str>) {
    let record = symbols.and_then(|symbols| symbols.get(function.address));
    let shown = session
        .and_then(|session| session.annotations.get(&function.address))
        .map(|annotation| annotation.label.as_str())
        .filter(|label| !label.is_empty())
        .or_else(|| record.and_then(|record| record.display.as_deref()))
        .unwrap_or(&function.name);
    (
        shown,
        record
            .map(|record| record.raw.as_str())
            .filter(|raw| *raw != shown),
    )
}

fn request_task(request: &Request) -> &'static str {
    match request {
        Request::Open { .. } => "Opening binary",
        Request::InspectFormat { .. } => "Inspecting file format",
        Request::DebugTypes { .. } => "Reading debug types",
        Request::Graph { .. } => "Building graph",
        Request::Decompile { .. }
        | Request::DecompileWithLocals { .. }
        | Request::RefreshDecompile { .. }
        | Request::PrepareDecompile { .. }
        | Request::TryPreparedDebug { .. }
        | Request::RenderDebugOnce { .. } => "Decompiling",
        Request::Discover | Request::DiscoverBatch { .. } => "Discovering functions",
        Request::SyncFunctions { .. } => "Restoring function context",
        Request::SyncTypes { .. } => "Applying project types",
        Request::SyncListing { .. } => "Checking listing definitions",
        Request::Disassemble { .. } => "Disassembling selection",
        Request::PreviewData { .. } => "Previewing data",
        Request::SyncSignatures { .. } => "Applying function signatures",
        Request::Rename { .. } => "Renaming function",
        Request::Bytes { .. } => "Reading bytes",
        Request::Strings | Request::StringsWithOptions { .. } => "Finding strings",
        Request::Crypto => "Scanning constants",
        Request::SymbolNames { .. } => "Reading symbol names",
        Request::Linkage { .. } => "Reading imports and exports",
        Request::ClassTables => "Checking C++ class and virtual-table evidence",
        Request::SearchMemory { .. } => "Searching memory",
        Request::Listing { .. } => "Loading listing",
    }
}

#[derive(Clone)]
enum Intent {
    OpenDialog,
    OpenProjectDialog,
    OpenProjectPath(PathBuf),
    OpenPath(PathBuf),
    Close,
    Quit,
    InstallUpdate,
    LoadAnnotations,
}

enum FileEvent {
    Extension(Result<Option<extensions::Manifest>, String>),
    PreferencesSaved(
        Result<Box<preferences::Snapshot>, String>,
        preferences::Change,
    ),
    TypeTransfer(Box<type_manager::TransferReply>),
    #[cfg(feature = "capture")]
    FixtureCaptured {
        key: crate::capture::FixtureKey,
        result: Result<(), String>,
    },
    #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
    Trace {
        binding: crate::debugger::live_panel::timeline::Binding,
        result: Result<Option<crate::debugger::live_panel::timeline::FileResult>, String>,
    },
    WorkerStarted {
        epoch: u64,
        result: Result<Box<(WorkerClient, Pending)>, String>,
    },
    DebugChosen {
        generation: u64,
        revision: u64,
        path: Option<PathBuf>,
    },
    Chosen(Option<PathBuf>),
    LoaderChosen(Option<Box<loader_dialog::Dialog>>),
    ProjectChosen(Option<PathBuf>),
    Saved {
        generation: u64,
        revision: u64,
        result: Result<Option<PathBuf>, String>,
    },
    ProjectSaved {
        generation: u64,
        revision: u64,
        result_revision: u64,
        embedded: bool,
        result: Result<Option<PathBuf>, String>,
    },
    ProjectLoaded {
        generation: u64,
        revision: u64,
        result: Result<Option<Box<ProjectOpen>>, String>,
    },
    Loaded {
        generation: u64,
        revision: u64,
        hash: String,
        result: Result<Option<(Session, PathBuf)>, String>,
    },
}

struct ProjectOpen {
    project: LoadedProject,
    project_writer: crate::project::ProjectWriter,
    cached_listing: crate::project::CachedListing,
    project_path: PathBuf,
    binary_path: PathBuf,
    /// Prepared by the file job, so restoring a large reference index never
    /// sorts or allocates its lookup tables on the GUI thread.
    discovery_index: Option<Arc<crate::call_analysis::CallIndex>>,
    function_results: Vec<crate::project::PreparedFunction>,
}

#[derive(Clone, Default)]
struct Edit {
    listing: Option<Box<crate::listing_edits::Edit>>,
    types: Option<crate::type_store::history::Step>,
    // Signature history is moved off its stack until worker acknowledgement.
    from_redo: bool,
    address: u64,
    before: Option<Annotation>,
    function_name: Option<String>,
    local: Option<(LocalIdentity, Option<LocalRename>)>,
    signature: Option<(u64, Option<FunctionSignature>)>,
    integer: Option<constant_display::Change>,
}

struct SignatureReplay {
    /// Applied types must precede prototypes on every fresh engine.
    types: Option<crate::type_replay::Replay>,
    signatures: Vec<FunctionSignature>,
    context: String,
    generation: u64,
    revision: u64,
    epoch: u64,
    sent: bool,
}

struct SignatureChange {
    function: u64,
    before: Option<FunctionSignature>,
    signatures: Vec<FunctionSignature>,
    generation: u64,
    revision: u64,
    selection: u64,
    epoch: u64,
    undone: Option<Edit>,
}

pub struct DesktopApp {
    workspace: workspace::Workspace,
    extensions: extensions::Manager,
    commands: commands::Commands,
    preferences: preferences::Preferences,
    #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
    live_debugger: crate::debugger::live_panel::LivePanel,
    #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
    debug_follow: debug_follow::Follow,
    #[cfg(feature = "test-hooks")]
    debugger: crate::debugger::Panel,
    client: Option<WorkerClient>,
    pending: Option<Pending>,
    opening: Option<Opening>,
    queue: VecDeque<Queued>,
    applied_names: BTreeMap<u64, String>,
    /// Inventory entries edited while a discovery batch was in flight.
    discovery_renames: std::collections::BTreeSet<u64>,
    reset_names: std::collections::BTreeSet<u64>,
    info: Option<BinaryInfo>,
    binary_path: Option<PathBuf>,
    binary_protection: Option<BinaryProtection>,
    session: Option<Session>,
    definitions: crate::listing_edits::Definitions,
    manual_code: Vec<Instruction>,
    manual_data: crate::listing_edits::data::Values,
    listing_edit: listing_commands::State,
    types: crate::type_store::history::ProjectTypes,
    type_manager: Option<Box<type_manager::Manager>>,
    type_warnings: Vec<String>,
    /// A manual-mode type edit requested one replacement render. A new
    /// inventory can require a fresh graph before that render is possible.
    pending_type_refresh: Option<u64>,
    session_path: Option<PathBuf>,
    project_path: Option<PathBuf>,
    project_writer: crate::project::ProjectWriter,
    project_index: project_index::State,
    index_tasks: project_index::Tasks,
    project_binary: Option<EmbeddedBinary>,
    opening_project: Option<Box<ProjectOpen>>,
    loader_dialog: Option<loader_dialog::Dialog>,
    embed_binary: bool,
    generation: u64,
    selection_generation: u64,
    cache_redraw: cache_redraw::State,
    launch_graph: Option<launch_graph::Ticket>,
    revision: u64,
    saved_revision: u64,
    result_revision: u64,
    saved_result_revision: u64,
    result_scope: Option<u64>,
    undo: VecDeque<Edit>,
    redo: VecDeque<Edit>,
    /// Retained per-function results; the displayed ones are shared, not copied.
    results: FunctionResults,
    graph: Option<Shared<PreparedGraph>>,
    code: Option<Shared<PreparedDecompilation>>,
    call_index: Option<Arc<crate::call_analysis::CallIndex>>,
    deferred_discovery: Option<DiscoveryUpdate>,
    deferred_restore: Option<Box<ProjectOpen>>,
    discovery: Option<crate::discovery::Discovery>,
    discovery_job: Option<Receiver<DiscoveryUpdate>>,
    discovery_running: bool,
    discovery_activity: Option<DiscoveryActivity>,
    discovery_summary: Option<String>,
    worker_epoch: u64,
    /// Validated symbol names for the binary generation they belong to.
    symbol_names: Option<(u64, Arc<crate::symbol_names::SymbolNames>)>,
    symbol_fetch: Option<SymbolFetch>,
    /// A table digest that failed validation for a generation is not retried.
    symbol_failed: Option<(u64, String)>,
    /// Advances when displayed function names change without an annotation edit.
    symbol_revision: u64,
    /// Imports and exports of the displayed binary generation.
    linkage: crate::linkage_ui::LinkageTree,
    /// The selected linkage row is the X target until the selection moves.
    linkage_focus: bool,
    /// The inventory last adopted from the current worker. Batch requests name
    /// its revision while `inventory_synced` records that `info.functions` is
    /// still that inventory; every other inventory write clears it.
    worker_inventory: Option<crate::discovery::WorkerInventory>,
    inventory_synced: bool,
    discovery_sync: Option<VecDeque<u64>>,
    /// One replaceable byte action, independent of the bounded function queue.
    discovery_bytes: Option<(Request, RequestOrigin)>,
    byte_intent: u64,
    /// What a project save stores: the latest committed session results, or
    /// the restored project's snapshot until discovery runs again.
    discovery_saved: Option<Arc<DiscoverySnapshot>>,
    /// References and summary came from a project rather than this session.
    saved_references: bool,
    analysis_options: AnalysisOptions,
    analyze_prompt: Option<AnalyzePrompt>,
    analysis_plan: Option<AnalysisPlan>,
    reference_data: bool,
    /// Explicitly inspected address; `None` follows the displayed function.
    xref_target: Option<XrefTarget>,
    reference_query: String,
    reference_filter: String,
    reference_direction: CallDirection,
    reference_access: AccessFilter,
    reference_rows: Option<ReferenceRows>,
    /// Advances whenever `call_index` changes, invalidating captured targets.
    reference_revision: u64,
    xref_choices: Option<XrefChoices>,
    /// Direct target of a decompiler call token chosen by the user.
    selected_call: Option<u64>,
    selected_call_byte: Option<usize>,
    code_text_revision: u64,
    /// Generation and exact start of the string row chosen for X.
    string_focus: Option<(u64, u64)>,
    analysis_progress: Option<AnalysisProgress>,
    progress_events: usize,
    reference_focus: Option<(u64, u64)>,
    undisplayed_call: Option<u64>,
    canvas: Option<GraphCanvas>,
    /// Off-thread base and comment geometry for `graph` and `canvas`.
    graph_preparation: graph_preparation::GraphPreparation,
    saved_analysis: bool,
    cached_graph: bool,
    cached_functions: bool,
    cached_strings: bool,
    cached_crypto: bool,
    semantic: SemanticSelection,
    decompiler_tabs: decompiler_tabs::Tabs,
    decompiler_evidence: decompiler_evidence::Panel,
    variable_uses: variable_uses::Uses,
    pseudocode_folds: pseudocode_folds::Folds,
    integer_formats: constant_display::Formats,
    selected_local: Option<usize>,
    /// A verified data symbol in this exact render. The instruction
    /// selection still follows the code mapping under the clicked byte.
    selected_global: Option<crate::semantic::GlobalToken>,
    decompiler_rename_context: bool,
    pending_code_scroll: Option<usize>,
    pending_comment_scroll: Option<u64>,
    pending_listing_scroll: Option<usize>,
    listing_cursor: listing_cursor::ListingCursor,
    /// The Listing's opt-in Program scope and its session-only view cache.
    program: program_listing::ProgramPane,
    menus: context_menu::ContextMenus,
    /// Automatic discovery resumes since the last committed batch.
    discovery_resumes: u8,
    /// Widest decompiler display row, in monospace characters.
    code_chars: usize,
    auto_decompile: bool,
    debug_source: Option<crate::debug_info::companion::DebugSource>,
    debug_names: Vec<crate::debug_info::DebugName>,
    debug_path: Option<PathBuf>,
    debug_open_override: Option<bool>,
    debug_fallback_pending: bool,
    /// `use_debug_info` before an Open fallback, restored if it fails too.
    debug_open_restore: Option<bool>,
    use_debug_info: bool,
    debug_state: String,
    /// Functions rendered without debug prototypes (saved in the project by
    /// earlier versions; a worker stop no longer adds one).
    debug_skip: Vec<u64>,
    /// The intent of the sent request with this wire id on the current
    /// worker (a Refresh or the recovery). Cleared with the worker, since
    /// wire ids restart. A second stop of a sent recovery is reported as
    /// the ordinary error.
    sent_intent: Option<(u64, ScheduledAction)>,
    /// Test record of every logical Decompile dispatch (bounded).
    #[cfg(test)]
    sent_decompiles: Vec<SentDecompile>,
    selected: Option<u64>,
    history: Vec<crate::linkage_ui::Place>,
    data_location: Option<(u64, u64)>,
    code_selection: Option<u64>,
    history_index: usize,
    docks: docks::Docks,
    recent_only: bool,
    recent_functions: Vec<u64>,
    function_filter: String,
    function_dock: FunctionDock,
    /// Flat Imports and Exports filters, indexed by `linkage_ui::Table`.
    linkage_filters: [String; 2],
    filtered_functions: Vec<usize>,
    table_sorts: TableSorts,
    /// Lowercased effective labels, aligned with `info.functions` and valid for
    /// `filter_keys_revision`.
    filter_keys: Vec<String>,
    filter_keys_revision: (u64, u64),
    filter_query: String,
    /// Next inventory index to examine while a filter is in progress.
    filter_cursor: Option<usize>,
    string_filter: String,
    string_minimum: usize,
    strings_minimum_used: Option<usize>,
    strings: Vec<StringEntry>,
    strings_truncated: bool,
    strings_scanned: bool,
    filtered_strings: Vec<usize>,
    crypto: Vec<CryptoMatch>,
    crypto_truncated: bool,
    tab: Tab,
    address: String,
    name_edit: String,
    comment_edit: String,
    annotation_browser: AnnotationBrowser,
    comment_rows: CommentRows,
    comment_rows_key: Option<(u64, u64, u64, u64)>,
    /// Only exact PCs observed in a recovered CFG or genuine print mapping.
    comment_owners: BTreeMap<u64, u64>,
    editor_address: Option<u64>,
    decoder: DecoderPanel,
    hex: HexPanel,
    status: String,
    /// The toolbar Go rejection the status bar shows, retired by the next
    /// navigation unless something else has replaced it.
    go_error: Option<String>,
    file_job: Option<Receiver<FileEvent>>,
    file_dialogs: FileDialogs,
    intent: Option<Intent>,
    after_save: Option<Intent>,
    initial_path: Option<PathBuf>,
    quit_confirmed: bool,
    annotations_open: bool,
    program_tree: bool,
    browser_dialog: Option<BrowserDialog>,
    help_dialog: Option<crate::help::HelpDialog>,
    updater: crate::update_ui::UpdatePanel,
    restart: crate::updater::RestartSlot,
    focus_comment: bool,
    signature_editor: Option<SignatureEditor>,
    signature_replay: Option<SignatureReplay>,
    signature_change: Option<SignatureChange>,
    signature_unapplied: Vec<SignatureStatus>,
    /// The displayed baseline's optional debug render, if any.
    upgrade: Option<managed_upgrade::DisplayedUpgrade>,
    /// Abandoned optional exchanges whose replies are dropped.
    abandoned_replies: VecDeque<u64>,
    /// Effective names a debug peer replays, by name/inventory revision.
    peer_functions: Option<managed_upgrade::PeerFunctions>,
    decision_book: crate::client::managed_decompile::DecisionBook,
    code_preparation: managed_upgrade::CodePreparation,
    preparing_baseline: Option<managed_upgrade::PreparingBaseline>,
    signature_error: Option<String>,
    signature_restore_pc: Option<(u64, u64)>,
    signature_recovery: Option<u64>,
    /// Transient memory/program-text search; never saved in projects.
    searches: Searches,
    search_form: SearchForm,
    search_dialog: Option<SearchDialog>,
    /// Revisions of the mutable text sources a program-text search captures.
    source_epochs: SourceEpochs,
}

impl DesktopApp {
    pub fn new(cc: &eframe::CreationContext<'_>, initial_path: Option<PathBuf>) -> Self {
        let _startup = crate::performance::span("gui_state_creation");
        let mut app = Self::empty(initial_path);
        app.attach(cc);
        app
    }

    fn attach(&mut self, cc: &eframe::CreationContext<'_>) {
        theme::install(&cc.egui_ctx);
        self.start_desktop_preferences(&cc.egui_ctx);
    }

    /// Start a command-line binary's ordinary async Open while eframe creates
    /// the window. Project prompts and empty launches still start in eframe.
    pub fn prepare_launch(
        initial_path: Option<PathBuf>,
        restart: crate::updater::RestartSlot,
    ) -> (Option<egui::Context>, eframe::AppCreator<'static>) {
        if let Some(path) = initial_path.as_ref()
            && !is_project_path(path)
        {
            let (ctx, mut app) = Self::preload_binary(path.clone());
            app.restart = restart;
            #[cfg(windows)]
            let launch = launch_open::Launch::start(app, ctx.clone());
            return (
                Some(ctx),
                Box::new(move |cc| {
                    #[cfg(windows)]
                    let mut app = launch.take();
                    app.attach(cc);
                    // Start preparing an already available Open reply without
                    // waiting on startup or on the desktop preferences reader.
                    app.poll_worker(&cc.egui_ctx);
                    app.launch_graph = launch_graph::Ticket::new(&app, &cc.egui_ctx);
                    Ok(app)
                }),
            );
        }
        (
            None,
            Box::new(move |cc| Ok(Box::new(Self::new(cc, initial_path).with_restart(restart)))),
        )
    }

    fn preload_binary(path: PathBuf) -> (egui::Context, Box<Self>) {
        let _startup = crate::performance::span("gui_state_creation");
        // Match eframe's desktop defaults. The same context must reach
        // run_native_ext so every worker wakeup targets the live viewport.
        let ctx = egui::Context::default();
        ctx.set_embed_viewports(false);
        ctx.options_mut(|options| options.max_passes = 2.try_into().unwrap());
        let mut app = Box::new(Self::empty(None));
        app.request_intent(Intent::OpenPath(path), &ctx);
        (ctx, app)
    }

    fn empty(initial_path: Option<PathBuf>) -> Self {
        Self {
            workspace: Default::default(),
            extensions: Default::default(),
            commands: Default::default(),
            preferences: Default::default(),
            #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
            live_debugger: Default::default(),
            #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
            debug_follow: Default::default(),
            #[cfg(feature = "test-hooks")]
            debugger: Default::default(),
            client: None,
            pending: None,
            opening: None,
            queue: VecDeque::new(),
            applied_names: BTreeMap::new(),
            discovery_renames: Default::default(),
            reset_names: std::collections::BTreeSet::new(),
            info: None,
            binary_path: None,
            binary_protection: None,
            session: None,
            definitions: Default::default(),
            manual_code: Vec::new(),
            manual_data: Default::default(),
            listing_edit: Default::default(),
            types: Default::default(),
            type_manager: None,
            type_warnings: Vec::new(),
            pending_type_refresh: None,
            session_path: None,
            project_path: None,
            project_writer: Default::default(),
            project_index: Default::default(),
            index_tasks: Default::default(),
            project_binary: None,
            opening_project: None,
            loader_dialog: None,
            embed_binary: true,
            generation: 0,
            selection_generation: 0,
            cache_redraw: Default::default(),
            launch_graph: None,
            revision: 0,
            saved_revision: 0,
            result_revision: 0,
            saved_result_revision: 0,
            result_scope: None,
            undo: VecDeque::new(),
            redo: VecDeque::new(),
            results: FunctionResults::default(),
            graph: None,
            code: None,
            call_index: None,
            deferred_discovery: None,
            deferred_restore: None,
            discovery: None,
            discovery_job: None,
            discovery_running: false,
            discovery_activity: None,
            discovery_summary: None,
            worker_epoch: 0,
            symbol_names: None,
            symbol_fetch: None,
            symbol_failed: None,
            symbol_revision: 0,
            linkage: crate::linkage_ui::LinkageTree::default(),
            linkage_focus: false,
            worker_inventory: None,
            inventory_synced: false,
            discovery_sync: None,
            discovery_bytes: None,
            byte_intent: 0,
            discovery_saved: None,
            saved_references: false,
            analysis_options: AnalysisOptions::default(),
            analyze_prompt: None,
            analysis_plan: None,
            reference_data: false,
            xref_target: None,
            reference_query: String::new(),
            reference_filter: String::new(),
            reference_direction: CallDirection::All,
            reference_access: AccessFilter::All,
            reference_rows: None,
            reference_revision: 0,
            xref_choices: None,
            selected_call: None,
            selected_call_byte: None,
            code_text_revision: 0,
            string_focus: None,
            analysis_progress: None,
            progress_events: 0,
            reference_focus: None,
            undisplayed_call: None,
            canvas: None,
            graph_preparation: Default::default(),
            saved_analysis: false,
            cached_graph: false,
            cached_functions: false,
            cached_strings: false,
            cached_crypto: false,
            semantic: SemanticSelection::default(),
            decompiler_tabs: Default::default(),
            decompiler_evidence: Default::default(),
            variable_uses: Default::default(),
            pseudocode_folds: Default::default(),
            integer_formats: Default::default(),
            selected_local: None,
            selected_global: None,
            decompiler_rename_context: false,
            pending_code_scroll: None,
            pending_comment_scroll: None,
            pending_listing_scroll: None,
            listing_cursor: Default::default(),
            program: Default::default(),
            menus: Default::default(),
            discovery_resumes: 0,
            code_chars: 0,
            auto_decompile: true,
            debug_source: None,
            debug_names: Vec::new(),
            debug_path: None,
            debug_open_override: None,
            debug_fallback_pending: false,
            debug_open_restore: None,
            use_debug_info: true,
            debug_state: String::new(),
            debug_skip: Vec::new(),
            sent_intent: None,
            #[cfg(test)]
            sent_decompiles: Vec::new(),
            selected: None,
            history: Vec::new(),
            data_location: None,
            code_selection: None,
            history_index: 0,
            docks: Default::default(),
            recent_only: false,
            recent_functions: Vec::new(),
            function_filter: String::new(),
            function_dock: FunctionDock::Functions,
            linkage_filters: [String::new(), String::new()],
            filtered_functions: Vec::new(),
            table_sorts: TableSorts::default(),
            filter_keys: Vec::new(),
            filter_keys_revision: (0, 0),
            filter_query: String::new(),
            filter_cursor: None,
            string_filter: String::new(),
            string_minimum: 6,
            strings_minimum_used: None,
            strings: Vec::new(),
            strings_truncated: false,
            strings_scanned: false,
            filtered_strings: Vec::new(),
            crypto: Vec::new(),
            crypto_truncated: false,
            tab: Tab::Listing,
            address: String::new(),
            name_edit: String::new(),
            comment_edit: String::new(),
            annotation_browser: AnnotationBrowser::default(),
            comment_rows: CommentRows::default(),
            comment_rows_key: None,
            comment_owners: BTreeMap::new(),
            editor_address: None,
            decoder: DecoderPanel::default(),
            hex: HexPanel::default(),
            status: "Open a binary to begin".into(),
            go_error: None,
            file_job: None,
            file_dialogs: FileDialogs::default(),
            intent: None,
            after_save: None,
            initial_path,
            quit_confirmed: false,
            annotations_open: false,
            program_tree: false,
            browser_dialog: None,
            help_dialog: None,
            updater: crate::update_ui::UpdatePanel::default(),
            restart: crate::updater::RestartSlot::default(),
            focus_comment: false,
            signature_editor: None,
            signature_replay: None,
            signature_change: None,
            signature_unapplied: Vec::new(),
            upgrade: None,
            abandoned_replies: VecDeque::new(),
            peer_functions: None,
            decision_book: Default::default(),
            code_preparation: Default::default(),
            preparing_baseline: None,
            signature_error: None,
            signature_restore_pc: None,
            signature_recovery: None,
            searches: Searches::default(),
            search_form: SearchForm::default(),
            search_dialog: None,
            source_epochs: SourceEpochs::default(),
        }
    }

    fn dirty(&self) -> bool {
        self.revision != self.saved_revision
            || (self.project_path.is_some() && self.result_revision != self.saved_result_revision)
    }

    pub fn with_restart(mut self, restart: crate::updater::RestartSlot) -> Self {
        self.restart = restart;
        self
    }

    fn request_intent(&mut self, intent: Intent, context: &egui::Context) {
        if self.file_job.is_some() {
            self.status = "Wait for the current file dialog or annotation operation".into();
        } else if self.needs_confirmation(&intent) {
            self.intent = Some(intent);
        } else {
            self.execute_intent(intent, context);
        }
    }

    fn execute_intent(&mut self, intent: Intent, context: &egui::Context) {
        match intent {
            Intent::OpenDialog => {
                let sender = self.file_dialogs.sender();
                let initial_dir = self.dialog_directory();
                self.file_task(context, move || {
                    FileEvent::Chosen(request_file(
                        &sender,
                        FileDialogKind::OpenBinary,
                        initial_dir,
                    ))
                });
            }
            Intent::OpenProjectDialog => {
                let sender = self.file_dialogs.sender();
                let initial_dir = self.dialog_directory();
                self.file_task(context, move || {
                    FileEvent::ProjectChosen(request_file(
                        &sender,
                        FileDialogKind::OpenProject,
                        initial_dir,
                    ))
                });
            }
            Intent::OpenProjectPath(path) => self.open_project(path, context),
            Intent::OpenPath(path) => {
                if is_project_path(&path) {
                    self.open_project(path, context);
                } else {
                    self.start_open(path, false, None, context);
                }
            }
            Intent::Close => self.close_program(context),
            Intent::Quit => self.continue_quit(context),
            Intent::InstallUpdate => self.install_update(context),
            Intent::LoadAnnotations => self.load_annotations(context),
        }
    }

    fn install_update(&mut self, context: &egui::Context) {
        if self.multiple_programs() {
            self.status = "Close other programs before installing an update".into();
            self.updater.open = true;
            return;
        }
        if self.index_tasks.busy() {
            self.status = "Finish or cancel project indexing before installing an update".into();
            self.updater.open = true;
            return;
        }
        if let Err(message) = self.workspace.workers.ready() {
            self.status = message;
            self.updater.open = true;
            return;
        }
        let Some(prepared) = self.updater.ready() else {
            return;
        };
        if self.file_job.is_some()
            || self.opening.is_some()
            || self.signature_change.is_some()
            || self.signature_replay.is_some()
        {
            self.status =
                "Wait for the current file or signature operation before installing the update"
                    .into();
            self.updater.open = true;
            return;
        }
        let protections = self.binary_protection.iter().cloned().collect();
        let worker = self.client.take();
        self.stop_worker();
        self.updater.install(crate::updater::install_job(
            context,
            prepared,
            protections,
            worker,
        ));
    }

    fn clear_binary(&mut self) {
        self.stop_worker();
        self.generation = self.generation.wrapping_add(1);
        self.info = None;
        self.binary_path = None;
        self.binary_protection = None;
        self.session = None;
        self.types = Default::default();
        self.session_path = None;
        self.project_path = None;
        self.project_writer = Default::default();
        self.reset_project_index();
        self.project_binary = None;
        self.opening_project = None;
        self.revision = 0;
        self.saved_revision = 0;
        self.result_revision = 0;
        self.saved_result_revision = 0;
        self.undo.clear();
        self.redo.clear();
        self.clear_views();
        self.status = "Binary closed".into();
    }

    fn clear_views(&mut self) {
        self.decompiler_tabs = Default::default();
        self.definitions = Default::default();
        self.manual_code = Vec::new();
        self.manual_data = Default::default();
        self.listing_edit.reset();
        self.decompiler_evidence = Default::default();
        self.pseudocode_folds = Default::default();
        self.integer_formats = Default::default();
        self.clear_variable_uses();
        self.type_manager = None;
        self.type_warnings.clear();
        self.pending_type_refresh = None;
        self.signature_editor = None;
        self.signature_error = None;
        self.signature_unapplied.clear();
        self.signature_restore_pc = None;
        self.signature_recovery = None;
        self.worker_inventory = None;
        self.inventory_synced = false;
        self.discovery_activity = None;
        self.discovery = None;
        self.discovery_job = None;
        self.deferred_discovery = None;
        self.deferred_restore = None;
        self.discovery_running = false;
        self.discovery_summary = None;
        self.discovery_sync = None;
        self.discovery_bytes = None;
        self.discovery_saved = None;
        self.saved_references = false;
        self.analyze_prompt = None;
        self.analysis_plan = None;
        self.set_call_index(None);
        self.reference_data = false;
        self.xref_target = None;
        self.reference_query.clear();
        self.reference_filter.clear();
        self.reference_direction = CallDirection::All;
        self.reference_access = AccessFilter::All;
        self.xref_choices = None;
        self.selected_call = None;
        self.selected_call_byte = None;
        self.string_focus = None;
        self.reference_focus = None;
        self.undisplayed_call = None;
        self.linkage.reset();
        self.linkage_focus = false;
        self.results.set_linkage_bytes(0);
        self.browser_dialog = None;
        self.focus_comment = false;
        self.reset_names.clear();
        self.discovery_renames.clear();
        self.result_scope = None;
        self.results.close();
        self.decision_book = Default::default();
        self.graph = None;
        self.canvas = None;
        self.graph_preparation.cancel();
        self.code = None;
        self.semantic.clear();
        self.comment_rows_key = None;
        self.selected_local = None;
        self.selected_global = None;
        self.decompiler_rename_context = false;
        self.pending_code_scroll = None;
        self.pending_comment_scroll = None;
        self.pending_listing_scroll = None;
        self.listing_cursor = Default::default();
        self.program.reset();
        self.results.set_listing_bytes(0);
        self.saved_analysis = false;
        self.cached_graph = false;
        self.cached_functions = false;
        self.cached_strings = false;
        self.cached_crypto = false;
        self.strings.clear();
        self.strings_minimum_used = None;
        self.strings_truncated = false;
        self.strings_scanned = false;
        self.filtered_strings.clear();
        self.crypto.clear();
        self.crypto_truncated = false;
        self.selected = None;
        self.editor_address = None;
        self.name_edit.clear();
        self.comment_edit.clear();
        self.history.clear();
        self.recent_only = false;
        self.recent_functions.clear();
        self.data_location = None;
        self.code_selection = None;
        self.comment_owners.clear();
        self.annotation_browser = AnnotationBrowser::default();
        self.history_index = 0;
        self.filtered_functions.clear();
        self.table_sorts.reset();
        self.filter_keys.clear();
        self.filter_cursor = None;
        self.decoder = DecoderPanel::default();
        self.hex = HexPanel::default();
        self.searches.clear();
        self.search_form = SearchForm::default();
        self.search_dialog = None;
        self.source_epochs.bump_inventory();
        self.source_epochs.bump_linkage();
        self.source_epochs.bump_strings();
        if self.tab == Tab::Search {
            self.tab = Tab::Listing;
        }
        self.advance_byte_intent();
    }

    /// A preserve-open has no client until the asynchronous startup reply.
    /// Keep the original run (including its retry budget) alive through that
    /// gap. pump_discovery waits for the Open identity and replay checks.
    /// A targeted listing refresh is bound to the old epoch and cannot move.
    fn resume_discovery_on_reopen(&mut self, running: bool) {
        if running
            && self
                .opening
                .as_ref()
                .is_some_and(|opening| opening.preserve)
            && !self.refreshing_listing()
        {
            self.discovery_running = true;
            self.update_discovery_summary();
        }
    }

    /// Stop the worker after its current request failed. Discovery that the
    /// failure did not belong to continues on a fresh worker; interrupted
    /// batches retry within their own limits. Automatic resumes are bounded for
    /// the entire user run, including successfully committed replay batches.
    fn stop_after_failure(&mut self, resumable: bool, context: &egui::Context) {
        let resume = resumable
            && self.discovery_running
            && self.signature_change.is_none()
            && (self.discovery_resumes < MAX_DISCOVERY_RESUMES || self.program.free_resume);
        if resume && let Some(path) = self.binary_path.clone() {
            self.stop_worker_transport();
            self.discovery_resumes += 1;
            if std::mem::take(&mut self.program.free_resume) {
                // A failed Program-listing view is isolated and capped on
                // its own; it never spends discovery's resumes.
                self.discovery_resumes -= 1;
            }
            self.start_open(path, true, None, context);
            self.resume_discovery_on_reopen(resume);
        } else {
            self.stop_worker();
        }
        self.program.free_resume = false;
    }

    fn stop_worker(&mut self) {
        self.pending_type_refresh = None;
        self.discovery_activity = None;
        self.analysis_plan = None;
        self.stop_worker_transport();
        // Without a worker, an unfinished memory search cannot continue. Its
        // committed hits remain; an explicit Cancel marks it Canceled first.
        self.end_memory_search(SearchState::Unavailable);
    }

    /// Recovery preserves the logical run, but keeps the existing byte-intent
    /// cancellation and worker interruption accounting.
    fn stop_worker_transport(&mut self) {
        if self.hex.is_loading() {
            self.hex
                .cancel("Analysis stopped. Retry to read this page.");
        }
        self.advance_byte_intent();
        self.stop_worker_inner();
    }

    /// Restarting to verify a retained snapshot may carry a deferred byte origin over
    /// the disposable worker boundary. Explicit stops use `stop_worker` above.
    fn stop_worker_inner(&mut self) {
        self.launch_graph = None;
        self.workspace.workers.cancel_start();
        self.listing_edit.stopped();
        // Reply ids restart with the next worker; nothing optional survives.
        self.cancel_upgrade();
        self.sent_intent = None;
        self.abandoned_replies.clear();
        self.signature_replay = None;
        if let Some(change) = self.signature_change.take() {
            self.signature_recovery = Some(
                self.signature_restore_pc
                    .map_or(change.function, |(function, _)| function),
            );
            if let Some(edit) = change.undone {
                self.restore_source(edit);
            }
            self.signature_error = Some("Signature change was not committed; the worker stopped. The saved signature state is unchanged.".into());
        }
        crate::performance::event("worker_stop_epoch", self.worker_epoch);
        if self.discovery_running {
            crate::performance::event("discovery_action_interrupted", self.generation);
        }
        self.discovery_running = false;
        self.discovery_sync = None;
        self.discovery_bytes = None;
        self.worker_inventory = None;
        self.inventory_synced = false;
        // A memory page lost with this worker resumes from the committed
        // cursor only after a replacement verifies the same image.
        if let Some(Pending {
            request: Request::SearchMemory { binding, .. },
            ..
        }) = &self.pending
            && let Some(memory) = self.searches.memory(binding.search_id)
        {
            memory.interrupted = true;
        }
        // Pages of an unfinished table never outlive the worker they came from.
        self.linkage.interrupt();
        if let Some(state) = &mut self.discovery {
            state.interrupt();
        }
        self.update_discovery_summary();
        self.analysis_progress = None;
        self.progress_events = 0;
        // A navigation restart can be followed immediately by a tab switch.
        // Both openings must wait for the same worker and its debug peer.
        self.retire_program_worker();
        self.pending = None;
        self.opening = None;
        self.queue.clear();
        self.applied_names.clear();
        self.opening_project = None;
    }

    fn start_open(
        &mut self,
        path: PathBuf,
        preserve: bool,
        follow: Option<Request>,
        context: &egui::Context,
    ) {
        let follow_origin = self.request_origin();
        self.start_open_at(
            path,
            preserve,
            follow.map(Queued::from),
            follow_origin,
            context,
        );
    }

    fn start_open_at(
        &mut self,
        path: PathBuf,
        preserve: bool,
        follow: Option<Queued>,
        follow_origin: RequestOrigin,
        context: &egui::Context,
    ) {
        let loader = if preserve {
            self.info.as_ref().map(|i| i.loader.clone())
        } else {
            self.opening_project
                .as_ref()
                .map(|p| p.project.data.info.loader.clone())
        }
        .unwrap_or_default();
        self.start_loaded_at(
            path,
            preserve,
            follow,
            follow_origin,
            context,
            loader_dialog::Selection {
                loader,
                source: None,
            },
        );
    }

    fn start_loaded_at(
        &mut self,
        path: PathBuf,
        preserve: bool,
        mut follow: Option<Queued>,
        follow_origin: RequestOrigin,
        context: &egui::Context,
        choice: loader_dialog::Selection,
    ) {
        let loader = choice.loader;
        if self.file_job.is_some() {
            self.status = FILE_BUSY.into();
            return;
        }
        if !preserve {
            self.debug_path = None;
        }
        let project = self.opening_project.take();
        if self.debug_open_override.is_none() {
            self.debug_fallback_pending = false;
        }
        let enabled = self.debug_open_override.take().unwrap_or_else(|| {
            if preserve {
                self.use_debug_info
            } else {
                project
                    .as_ref()
                    .is_none_or(|p| p.project.data.use_debug_info)
            }
        });
        let enabled = enabled && loader.automatic();
        let skip = if preserve {
            self.debug_skip.clone()
        } else {
            project
                .as_ref()
                .map(|p| p.project.data.debug_skip.clone())
                .unwrap_or_default()
        };
        let bytes = preserve.then(|| self.discovery_bytes.take()).flatten();
        // Only carry remaining queued work when dispatch itself needs to
        // recreate an absent worker. Navigation that preempts a live request
        // retains its existing behavior of discarding the old function queue.
        let queued = (preserve && self.client.is_none() && self.pending.is_none())
            .then(|| std::mem::take(&mut self.queue));
        if preserve {
            // A pending page interrupted by function navigation needs an
            // explicit Retry; a newer deferred page survives the restart.
            if bytes.is_none()
                && !follow
                    .as_ref()
                    .is_some_and(|follow| matches!(follow.request, Request::Bytes { .. }))
                && self.hex.is_loading()
            {
                self.hex
                    .cancel("Read interrupted. Retry to read this page.");
            }
            self.stop_worker_inner();
        } else {
            self.stop_worker();
        }
        self.discovery_bytes = bytes;
        if let Some(queued) = queued {
            self.queue = queued;
        }
        self.opening_project = project;
        self.worker_epoch = self.worker_epoch.wrapping_add(1);
        let epoch = self.worker_epoch;
        // A recovery is bound to the first replacement installed for it; a
        // later Open (such as the debug-disabled fallback) cannot send it.
        if let Some(Queued {
            intent: ScheduledAction::Recover(retry),
            ..
        }) = &mut follow
        {
            retry.epoch.get_or_insert(epoch);
        }
        self.opening = Some(Opening {
            inspected: choice.source,
            path: path.clone(),
            preserve,
            follow,
            revision: self.revision,
            follow_origin,
        });
        self.status = format!("Opening {}…", path.display());
        let options = crate::debug_info::DebugOptions {
            enabled,
            companion_path: self
                .debug_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            skip,
        };
        let ctx = context.clone();
        let origin = self.request_origin();
        let source = if preserve {
            self.project_binary.clone()
        } else {
            self.opening_project
                .as_ref()
                .and_then(|p| p.project.binary.clone())
        };
        let start = self.workspace.workers.prepare();
        self.file_task(context, move || {
            let result = start
                .wait()
                .and_then(|()| worker_executable().map_err(|e| e.to_string()))
                .and_then(|exe| {
                    WorkerClient::start_using_executable_options(
                        ctx,
                        &path,
                        &exe,
                        options.companion_path.as_deref().map(Path::new),
                        enabled,
                    )
                })
                .and_then(|mut client| {
                    if let Some(source) = source {
                        client.retain_source(Arc::new(source));
                    }
                    // Start loading while the GUI paints its first frame. A
                    // cancelled job drops both the worker and its private
                    // response queue. The deadline starts at dispatch.
                    let request = Request::Open {
                        loader,
                        path: path.to_string_lossy().into_owned(),
                        debug: options,
                    };
                    let started = Instant::now();
                    let id = client.send(request.clone())?;
                    let pending = Pending::new(id, request, started, origin, None);
                    Ok(Box::new((client, pending)))
                });
            FileEvent::WorkerStarted { epoch, result }
        });
        if self.file_job.is_none() {
            // The file thread could not start. No event will clear Opening.
            self.abort_worker_start();
        }
    }

    fn abort_worker_start(&mut self) {
        self.debug_retry_failed();
        self.stop_worker();
    }

    fn debug_info_supported(&self) -> bool {
        self.info
            .as_ref()
            .is_some_and(crate::architecture::debug_supported)
    }

    fn debug_actions_enabled(&self) -> bool {
        self.debug_info_supported()
            && self.file_job.is_none()
            && self.opening.is_none()
            && self.signature_change.is_none()
            && self.signature_replay.is_none()
    }

    fn debug_companion_warning(&self) -> Option<&str> {
        self.info
            .as_ref()?
            .warnings
            .iter()
            .find(|w| {
                w.starts_with("Debug companion rejected:")
                    || w.starts_with("PDB indexing is partial.")
            })
            .map(String::as_str)
    }

    fn choose_debug_info(&mut self, context: &egui::Context) {
        if !self.debug_actions_enabled() {
            return;
        }
        let kind = match self.info.as_ref().map(|i| i.format.as_str()) {
            Some("Mach-O") => FileDialogKind::OpenDebugInfo,
            Some("PE") => FileDialogKind::OpenPdb,
            _ => return,
        };
        let directory = self.dialog_directory();
        let sender = self.file_dialogs.sender();
        let generation = self.generation;
        let revision = self.revision;
        let name = self
            .binary_path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_owned());
        self.file_task(context, move || {
            let path = request_file(&sender, kind, directory).and_then(|path| {
                if kind == FileDialogKind::OpenDebugInfo
                    && path.extension().is_some_and(|e| e == "dSYM")
                {
                    name.map(|name| path.join("Contents/Resources/DWARF").join(name))
                } else {
                    Some(path)
                }
            });
            FileEvent::DebugChosen {
                generation,
                revision,
                path,
            }
        });
    }

    fn set_debug_info(&mut self, enabled: bool, context: &egui::Context) {
        if !self.debug_actions_enabled() {
            return;
        }
        self.use_debug_info = enabled;
        if enabled {
            // Re-enabling also withdraws every per-function skip.
            self.debug_skip.clear();
        }
        self.revision = self.revision.wrapping_add(1);
        self.results.set_debug_state("debug-toggle-pending");
        self.clear_decompilation();
        if let Some(path) = self.binary_path.clone() {
            let follow = self
                .view()
                .map(|v| Queued::from(Request::Graph { address: v.address }));
            self.start_open_at(path, true, follow, self.request_origin(), context);
        }
    }

    fn send_direct(&mut self, request: Request) {
        let origin = self.request_origin();
        self.send_direct_at(request, origin);
    }

    fn send_direct_at(&mut self, request: Request, origin: RequestOrigin) {
        self.send_action(request.into(), origin);
    }

    /// Whether `retry`, about to be sent as `request` with the current
    /// optional result binding `result`, is still the recovery of what is
    /// displayed: the same generation, replacement worker, selection,
    /// annotation revision, displayed code function and result key. The
    /// key, not the store's invalidation counter, is compared: replaying the
    /// same names on the replacement bumps the counter without changing the
    /// program context, and the send binds the current counter.
    fn recovery_current(
        &self,
        retry: &DebugRetry,
        request: &Request,
        result: Option<&ResultBinding>,
    ) -> bool {
        matches!(request, Request::Decompile { address } if *address == retry.address)
            && retry.generation == self.generation
            && retry.epoch == Some(self.worker_epoch)
            && retry.origin.selection == self.selection_generation
            && retry.origin.revision == self.revision
            && self.data_location.is_none()
            && self
                .view()
                .is_some_and(|view| view.address == retry.address)
            && retry.result.as_ref().map(|binding| &binding.key)
                == result.map(|binding| &binding.key)
    }

    /// Sends one request with its intent. A recovery goes out only while it
    /// is current, with its own saved origin; a stale one is dropped before
    /// anything is cancelled, looked up or sent.
    fn send_action(&mut self, queued: Queued, origin: RequestOrigin) {
        let Queued { request, intent } = queued;
        // Results computed while a signature state is staged or awaiting
        // acknowledgement are never stored under the committed context.
        let result = match &request {
            Request::Graph { address } | Request::Decompile { address }
                if self.signature_change.is_none() && self.signature_replay.is_none() =>
            {
                self.results
                    .binding(*address, self.local_override_state(*address))
            }
            // Listing views carry no local-name state; the binding is the
            // program context they are cached under.
            Request::Listing { entries, .. }
                if self.signature_change.is_none() && self.signature_replay.is_none() =>
            {
                entries
                    .first()
                    .and_then(|&entry| self.results.binding(entry, String::new()))
            }
            _ => None,
        };
        let origin = match &intent {
            ScheduledAction::Recover(retry) => {
                if !self.recovery_current(retry, &request, result.as_ref()) {
                    crate::performance::event("debug_recovery_dropped", retry.address);
                    return;
                }
                // The stopped request, as the diagnostics' (id, epoch) pair.
                crate::performance::event("debug_recovery_stopped_id", retry.stopped.0);
                crate::performance::event("debug_recovery_stopped_epoch", retry.stopped.1);
                retry.origin
            }
            _ => origin,
        };
        self.analysis_progress = None;
        self.progress_events = 0;
        if matches!(request, Request::Decompile { .. }) {
            self.cancel_upgrade();
        }
        let inference_only = matches!(intent, ScheduledAction::Recover(_));
        let Some(client) = &mut self.client else {
            return;
        };
        let started = Instant::now();
        let sent = match &request {
            Request::Decompile { address } => {
                let renames = self
                    .session
                    .as_ref()
                    .map(|session| {
                        session
                            .local_renames
                            .iter()
                            .filter(|r| r.identity.function == *address)
                            .cloned()
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                let refresh = intent.refresh();
                let cached =
                    (!inference_only && result.is_some() && client.can_queue_verified_result())
                        .then(|| {
                            self.decision_book.cached(
                                client.managed_program.as_deref(),
                                *address,
                                &renames,
                                refresh,
                            )
                        })
                        .flatten();
                #[cfg(test)]
                if self.sent_decompiles.len() < 64 {
                    self.sent_decompiles.push(SentDecompile {
                        address: *address,
                        refresh,
                        inference_only,
                        epoch: self.worker_epoch,
                        cached: cached.is_some(),
                    });
                }
                match cached {
                    Some(response) => client.queue_verified_result(response),
                    None => crate::client::managed_decompile::prepare_request(
                        *address,
                        renames,
                        refresh,
                        inference_only,
                    )
                    .and_then(|wire| client.send(wire)),
                }
            }
            _ => client.send(request.clone()),
        };
        match sent {
            Ok(id) => {
                self.sent_intent =
                    (!matches!(intent, ScheduledAction::Ordinary)).then_some((id, intent));
                self.install_pending(Pending::new(id, request, started, origin, result));
            }
            Err(error) => {
                self.stop_worker();
                self.status = error;
            }
        }
    }

    fn install_pending(&mut self, pending: Pending) {
        let _context = crate::performance::context(pending.id);
        crate::performance::event("generation", self.generation);
        crate::performance::event("epoch", self.worker_epoch);
        crate::performance::event("selection", self.selection_generation);
        crate::performance::event("annotation_revision", self.revision);
        self.pending = Some(pending);
    }

    /// The exact local-name override records the engine receives for `function`.
    fn local_override_state(&self, function: u64) -> String {
        self.results.local_state(function)
    }

    fn update_result_inputs(&mut self, reason: crate::function_results::Invalidation) {
        self.peer_functions = None;
        self.results.set_listing_state(self.definitions.digest());
        self.results.inputs_changed(reason);
        let Some(info) = &self.info else {
            return;
        };
        let mut functions = info.functions.clone();
        let locals = self
            .session
            .as_ref()
            .map_or_else(Vec::new, |s| s.local_renames.clone());
        if let Some(session) = &self.session {
            for function in &mut functions {
                if let Some(annotation) = session.annotations.get(&function.address)
                    && !annotation.label.is_empty()
                {
                    function.name.clone_from(&annotation.label);
                }
            }
        }
        self.results.update_inputs(functions, locals);
    }

    fn request(&mut self, request: Request, context: &egui::Context) {
        self.request_action(request.into(), context);
    }

    /// [`Self::request`] with the request's intent, which every deferral
    /// keeps with it.
    fn request_action(&mut self, queued: Queued, context: &egui::Context) {
        let request = &queued.request;
        if matches!(request, Request::Discover)
            && self
                .info
                .as_ref()
                .is_some_and(|info| !crate::packing::has_upx_warning(info))
            && !self
                .opening
                .as_ref()
                .is_some_and(|opening| !opening.preserve)
        {
            self.begin_discovery_activity(Instant::now());
        }
        if let Request::Bytes { address, length } = *request {
            self.request_bytes(address, length, ByteDestination::Decode, context);
            return;
        }
        if self.opening.is_some() {
            // The new client must first prove it opened the intended binary.
            // A newer action replaces its follow-up, a recovery included.
            let origin = self.request_origin();
            if let Some(opening) = &mut self.opening {
                if opening
                    .follow
                    .as_ref()
                    .is_some_and(|follow| matches!(follow.request, Request::Bytes { .. }))
                    && self.discovery_bytes.is_none()
                {
                    self.discovery_bytes = opening
                        .follow
                        .take()
                        .map(|read| (read.request, opening.follow_origin));
                }
                opening.follow = Some(queued);
                opening.follow_origin = origin;
            }
            return;
        }
        if self.signature_replay.is_some() || self.results.preparing() {
            if self.queue.len() < HISTORY_LIMIT {
                self.queue.push_back(queued);
            }
            return;
        }
        if matches!(request, Request::Discover) {
            if self
                .info
                .as_ref()
                .is_some_and(crate::packing::has_upx_warning)
            {
                self.status = crate::packing::UPX_ANALYSIS_ERROR.into();
                return;
            }
            self.start_discovery(context);
            return;
        }
        if matches!(request, Request::Decompile { .. } | Request::Discover)
            && self
                .info
                .as_ref()
                .is_some_and(crate::packing::has_upx_warning)
        {
            self.status = crate::packing::UPX_ANALYSIS_ERROR.into();
            return;
        }
        if self.discovery_job.is_some() || self.pending.as_ref().is_some_and(queues_behind) {
            // Interactive work runs between bounded batches. Keep only the
            // newest navigation requests, and bound queued user actions.
            if matches!(request, Request::Graph { .. }) {
                self.queue.retain(|queued| !function_work(queued));
            }
            if self.queue.len() < HISTORY_LIMIT {
                self.queue.push_back(queued);
            }
            return;
        }
        if self.client.is_none() || self.pending.is_some() {
            self.requeue_preempted_scan();
            if let Some(path) = self.binary_path.clone() {
                let continue_discovery = self.discovery_running;
                let origin = self.request_origin();
                self.start_open_at(path, true, Some(queued), origin, context);
                self.resume_discovery_on_reopen(continue_discovery);
            }
        } else {
            self.schedule_action(queued);
        }
    }

    /// A user action may replace the worker during an automatic scan.
    /// Discovery has a separate resumable cursor and is never queued here.
    fn requeue_preempted_scan(&mut self) {
        if let (Some(pending), Some(plan)) = (&self.pending, &mut self.analysis_plan)
            && let Some(step) = plan.current.filter(|step| step.owns(&pending.request))
        {
            plan.steps.push_front(step);
            plan.current = None;
        }
    }

    /// Sends `queued` now, or defers it with its intent while the program
    /// context is still being prepared or replayed. A restored graph can
    /// need fresh pseudocode even without signatures or types to replay.
    /// The worker needs the saved callee names before it renders the caller.
    fn schedule_action(&mut self, queued: Queued) {
        if self.signature_replay.is_some()
            || self.results.preparing()
            || matches!(queued.request, Request::Decompile { .. })
                && self
                    .discovery_sync
                    .as_ref()
                    .is_some_and(|names| !names.is_empty())
        {
            if self.queue.len() < HISTORY_LIMIT {
                self.queue.push_back(queued);
            }
            if self.signature_replay.is_none() && !self.results.preparing() {
                self.send_inventory_sync();
            }
            return;
        }
        if matches!(queued.request, Request::Discover) {
            self.discovery_running = true;
            return;
        }
        let address = match &queued.request {
            Request::Graph { address } | Request::Decompile { address } => Some(*address),
            _ => None,
        };
        if let Some(address) = address {
            // Finishing an input digest can request a fresh view ahead of a
            // queued rename. Apply it first, including an undo with no label
            // left in the session, or a callee renamed in a caller's view.
            if let Some(index) = self
                .queue
                .iter()
                .position(|q| matches!(q.request, Request::Rename { .. }))
            {
                let rename = self.queue.remove(index).expect("queued rename");
                self.queue.push_front(queued);
                self.send_action(rename, self.request_origin());
                return;
            }
            let name = self
                .session
                .as_ref()
                .and_then(|session| session.annotations.get(&address))
                .map(|annotation| annotation.label.clone())
                .filter(|label| !label.is_empty());
            if let Some(name) = name
                && self.applied_names.get(&address) != Some(&name)
            {
                // The label Rename goes first; the request keeps its intent.
                self.queue.push_front(queued);
                self.send_direct(Request::Rename { address, name });
                return;
            }
        }
        let origin = self.request_origin();
        self.send_action(queued, origin);
    }

    /// Sends the next inventory replay batch, if one is due. Whether one was
    /// sent.
    fn send_inventory_sync(&mut self) -> bool {
        if self.pending.is_some() || self.opening.is_some() || self.client.is_none() {
            return false;
        }
        let Some(addresses) = &mut self.discovery_sync else {
            return false;
        };
        let Some(info) = &self.info else {
            return false;
        };
        let functions = next_sync_batch(addresses, &info.functions);
        if functions.is_empty() {
            self.discovery_sync = None;
            return false;
        }
        self.send_direct(Request::SyncFunctions { functions });
        true
    }

    fn request_origin(&self) -> RequestOrigin {
        RequestOrigin {
            selection: self.selection_generation,
            revision: self.revision,
            byte_origin: (self.selected, self.tab),
            bytes: None,
        }
    }

    fn advance_byte_intent(&mut self) {
        self.byte_intent = self
            .byte_intent
            .checked_add(1)
            .expect("byte intent exhausted");
        self.discovery_bytes = None;
    }

    fn request_bytes(
        &mut self,
        address: u64,
        length: usize,
        destination: ByteDestination,
        context: &egui::Context,
    ) {
        self.advance_byte_intent();
        if destination == ByteDestination::Decode && self.hex.is_loading() {
            self.hex
                .cancel("Another byte action replaced this read. Retry to load this page.");
        }
        let mut origin = self.request_origin();
        origin.bytes = Some(ByteBinding {
            generation: self.generation,
            intent: self.byte_intent,
            destination,
        });
        let request = Request::Bytes { address, length };
        if length == 0 || length > MAX_BYTE_READ || address.checked_add(length as u64).is_none() {
            self.fail_byte_request(
                &request,
                origin,
                "Invalid byte read range; choose a bounded range.",
            );
            return;
        }
        if !self.byte_request_current(&request, origin) {
            self.retire_byte_request(&request, origin);
            return;
        }
        // Never preempt an in-flight worker or snapshot adoption for a page.
        // Replacing this slot drops the previous action without re-binding it.
        self.discovery_bytes = Some((request, origin));
        self.dispatch_queued(context);
    }

    fn byte_request_current(&self, request: &Request, origin: RequestOrigin) -> bool {
        let (Request::Bytes { address, length }, Some(binding)) = (request, origin.bytes) else {
            return false;
        };
        if let ByteDestination::Listing { token } = binding.destination {
            return binding.generation == self.generation && token == self.program.token;
        }
        binding.generation == self.generation
            && binding.intent == self.byte_intent
            && origin.selection == self.selection_generation
            && origin.revision == self.revision
            && origin.byte_origin.0 == self.selected
            && match binding.destination {
                ByteDestination::Decode => true,
                ByteDestination::HexPage { token } => self.hex.expects(token, *address, *length),
                ByteDestination::Listing { .. } => false,
            }
    }

    /// A context change invalidates even the latest action. Release its loading
    /// state, but never fail a replacement page or automatically request again.
    fn retire_byte_request(&mut self, request: &Request, origin: RequestOrigin) {
        if let (Request::Bytes { address, length }, Some(binding)) = (request, origin.bytes)
            && binding.generation == self.generation
            && binding.intent == self.byte_intent
            && let ByteDestination::HexPage { token } = binding.destination
            && self.hex.expects(token, *address, *length)
        {
            self.hex.cancel("Context changed. Retry to read this page.");
        }
    }

    fn fail_byte_request(&mut self, request: &Request, origin: RequestOrigin, message: &str) {
        if let Some(ByteBinding {
            destination: ByteDestination::Listing { .. },
            ..
        }) = origin.bytes
        {
            // A Program-listing page: not requested again, and no status.
            if self.byte_request_current(request, origin)
                && let Request::Bytes { address, .. } = request
            {
                self.program.bytes.fail(*address);
            }
            return;
        }
        if !self.byte_request_current(request, origin) {
            self.retire_byte_request(request, origin);
            return;
        }
        let message = crop(message, 4096);
        if let Some(ByteBinding {
            destination: ByteDestination::HexPage { token },
            ..
        }) = origin.bytes
        {
            self.hex.fail(token, message.clone());
        }
        self.status = message;
    }

    /// Both already-loaded instruction bytes and Hex selections supersede every
    /// outstanding byte intent without altering the function/annotation context.
    fn decode_loaded_bytes(&mut self, address: u64, bytes: Vec<u8>) {
        self.advance_byte_intent();
        if self.hex.is_loading() {
            self.hex
                .cancel("Bytes copied to Decode. Retry to load this page.");
        }
        self.decoder.set_source(address, bytes);
        self.tab = Tab::Decode;
    }

    fn handle_hex_action(&mut self, action: HexAction, context: &egui::Context) {
        match action {
            HexAction::Read {
                token,
                address,
                length,
            } => {
                self.request_bytes(address, length, ByteDestination::HexPage { token }, context);
            }
            HexAction::Decode { address, bytes } => self.decode_loaded_bytes(address, bytes),
            HexAction::ApplyType(address) => self.begin_memory_type(address),
            HexAction::EditListing { address, length } => self.edit_hex_listing(address, length),
            HexAction::ShowListing { address, length } => {
                self.show_in_listing(address, length, context);
            }
        }
    }

    fn focus_hex(&mut self) {
        self.clear_variable_uses();
        self.decompiler_rename_context = false;
        self.selected_local = None;
        self.selected_global = None;
    }

    fn open_hex_section(&mut self, index: usize, context: &egui::Context) {
        let action = {
            let Some(info) = &self.info else { return };
            self.hex.open_section(index, &info.sections)
        };
        self.tab = Tab::Hex;
        self.focus_hex();
        if let Some(action) = action {
            self.handle_hex_action(action, context);
        }
    }

    fn schedule_open_follow(&mut self, follow: Queued, origin: RequestOrigin) {
        let Queued { request, intent } = follow;
        if matches!(request, Request::Bytes { .. }) {
            if !self.byte_request_current(&request, origin) {
                self.retire_byte_request(&request, origin);
                return;
            }
            self.send_direct_at(request, origin);
        } else if let Request::Graph { address } = request {
            if origin.selection != self.selection_generation {
                return;
            }
            if self.signature_change.is_none() {
                let _lookup_adoption = crate::performance::span("function_result_lookup_adoption");
                let state = self.local_override_state(address);
                let hit = self.results.lookup(address, &state);
                let requests = FunctionResults::miss_requests(
                    &hit,
                    address,
                    self.wants_decompilation(address),
                );
                if let Some((graph, origin)) = hit.graph {
                    self.adopt_graph(graph, origin);
                }
                if let Some((code, origin)) = hit.decompiled {
                    self.adopt_decompilation(code, origin);
                }
                // Each expanded request keeps the action's intent.
                for request in requests {
                    self.schedule_action(Queued {
                        request,
                        intent: intent.clone(),
                    });
                }
            } else {
                self.schedule_action(Queued {
                    request: Request::Graph { address },
                    intent,
                });
            }
        } else {
            // The bounded foreground path, with the follow-up's intent (a
            // recovery included).
            self.schedule_action(Queued { request, intent });
        }
    }

    fn set_call_index(&mut self, index: Option<Arc<crate::call_analysis::CallIndex>>) {
        self.call_index = index;
        self.result_revision = self.result_revision.wrapping_add(1);
        self.reference_revision = self.reference_revision.wrapping_add(1);
        self.reference_rows = None;
    }

    fn navigate(&mut self, address: u64, record: bool, context: &egui::Context) {
        self.navigate_to(address, None, record, context);
    }

    /// Opens the function at `address`. `focus` is an exact instruction to
    /// select once its graph is displayed, now or when a reply arrives.
    fn navigate_to(
        &mut self,
        address: u64,
        focus: Option<u64>,
        record: bool,
        context: &egui::Context,
    ) {
        self.navigate_action(address, focus, record, ScheduledAction::Ordinary, context);
    }

    /// [`Self::navigate_to`] whose resulting requests carry `intent`.
    fn navigate_action(
        &mut self,
        address: u64,
        focus: Option<u64>,
        record: bool,
        intent: ScheduledAction,
        context: &egui::Context,
    ) {
        if !self.definitions.allows_entry(address) {
            self.show_defined_address(focus.unwrap_or(address), record, context);
            return;
        }
        if self.result_scope != Some(address) {
            self.result_revision = self.result_revision.wrapping_add(1);
        }
        self.result_scope = Some(address);
        self.reference_focus = None;
        self.string_focus = None;
        self.linkage_focus = false;
        self.selected_call = None;
        self.selected_call_byte = None;
        self.undisplayed_call = None;
        self.selection_generation = self.selection_generation.wrapping_add(1);
        crate::performance::navigation_begin(self.selection_generation);
        if record {
            self.record_location(address, address);
            // An explicitly opened function, also one outside the inventory
            // (a call target), is code when history returns to it.
            self.comment_owners.insert(address, address);
        }
        self.data_location = None;
        // An explicit selection; a quiet re-resolution restores the row.
        self.program.cursor = None;
        self.selected = Some(address);
        self.address = format!("{address:x}");
        self.editor_address = None;
        self.decompiler_rename_context = false;
        self.clear_decompilation();
        self.pending_listing_scroll = None;
        self.saved_analysis = false;
        self.remember_displayed();
        self.graph = None;
        self.program.graph_context = None;
        self.program.reveal = Some(match focus {
            Some(pc) => program_listing::Reveal::Address(pc),
            None => program_listing::Reveal::Entry(address),
        });
        self.program.follow = None;
        self.cached_graph = false;
        self.canvas = None;
        self.graph_preparation.cancel();
        if let Some(pc) = focus {
            self.selected = Some(pc);
            self.address = format!("{pc:x}");
            self.reference_focus = Some((address, pc));
        }
        let _lookup_adoption = crate::performance::span("function_result_lookup_adoption");
        let state = self.local_override_state(address);
        let hit = if self.signature_change.is_none() {
            self.results.lookup(address, &state)
        } else {
            crate::function_results::FunctionHit {
                graph: None,
                decompiled: None,
            }
        };
        let requests =
            FunctionResults::miss_requests(&hit, address, self.wants_decompilation(address));
        if let Some((graph, origin)) = hit.graph {
            self.adopt_graph(graph, origin);
        }
        if let Some((code, origin)) = hit.decompiled {
            self.adopt_decompilation(code, origin);
        }
        // Retire queued work for superseded selections, a recovery included,
        // even when a cache hit sends nothing. A full hit never sends or
        // restarts a worker, even while another request is finishing.
        self.retire_function_work();
        if matches!(intent, ScheduledAction::Ordinary)
            && self.graph.is_none()
            && self.code.is_none()
            && self.read_indexed_function(address, state, context)
        {
            return;
        }
        if requests.is_empty() && matches!(intent, ScheduledAction::Ordinary) {
            self.redraw_cached_function(context);
        }
        for request in requests {
            self.status = format!("Loading function {address:#x}…");
            self.request_action(
                Queued {
                    request,
                    intent: intent.clone(),
                },
                context,
            );
        }
    }

    /// Drops queued and follow-up function work of a superseded selection,
    /// including a recovery, and keeps everything else.
    fn retire_function_work(&mut self) {
        self.pending_type_refresh = None;
        self.queue.retain(|queued| !function_work(queued));
        if let Some(opening) = &mut self.opening
            && opening.follow.as_ref().is_some_and(function_work)
        {
            opening.follow = None;
        }
    }

    /// Analysis → Refresh function: recompute both components, bypassing the store.
    fn refresh_function(&mut self, context: &egui::Context) {
        let Some(address) = self.view().map(|view| view.address) else {
            return;
        };
        self.project_index.bypass(address);
        self.results.refresh(address);
        self.result_revision = self.result_revision.wrapping_add(1);
        // The refresh travels with the requests this action makes (initially
        // the Graph) to its Decompile.
        self.navigate_action(address, None, false, ScheduledAction::Refresh, context);
    }

    /// Decompiler Refresh: recompute only the pseudocode, bypassing the store.
    fn refresh_decompilation(&mut self, context: &egui::Context) {
        let Some(address) = self.view().map(|view| view.address) else {
            return;
        };
        self.project_index.bypass(address);
        self.results
            .refresh_decompilation(address, crate::function_results::Invalidation::Refresh);
        self.result_revision = self.result_revision.wrapping_add(1);
        self.clear_decompilation();
        // An explicit Refresh replaces an earlier action for this function,
        // including one waiting in the queue during a replay.
        self.queue.retain(
            |queued| !matches!(queued.request, Request::Decompile { address: a } if a == address),
        );
        self.request_action(
            Queued {
                request: Request::Decompile { address },
                intent: ScheduledAction::Refresh,
            },
            context,
        );
    }

    /// Shows the stored decompilation of the displayed graph, or requests it
    /// (as a Refresh when the graph was requested by one).
    fn load_decompilation(&mut self, address: u64, refresh: bool) {
        let state = self.local_override_state(address);
        if let Some((code, origin)) = self.results.lookup(address, &state).decompiled {
            self.adopt_decompilation(code, origin);
        } else if self.wants_decompilation(address) {
            crate::performance::event("function_result_miss_decompile", address);
            // Presentation can finish while linkage/search maintenance owns
            // the worker. Never replace that request's pending reply binding.
            if self.queue.len() < HISTORY_LIMIT {
                self.queue.push_front(Queued {
                    request: Request::Decompile { address },
                    intent: if refresh {
                        ScheduledAction::Refresh
                    } else {
                        ScheduledAction::Ordinary
                    },
                });
            }
        }
    }

    /// Drops the displayed decompilation and every selection derived from it.
    /// Only navigation or an explicit choice in another pane moves input
    /// focus. A refresh must not retarget T or L to an old address.
    fn clear_decompilation(&mut self) {
        self.clear_variable_uses();
        self.code_text_revision = self.code_text_revision.wrapping_add(1);
        self.cancel_upgrade();
        self.pending_type_refresh = None;
        self.code = None;
        self.saved_analysis = false;
        self.semantic.clear();
        self.comment_rows_key = None;
        self.selected_local = None;
        self.selected_global = None;
        self.selected_call = None;
        self.selected_call_byte = None;
        self.pending_code_scroll = None;
        self.pending_comment_scroll = None;
    }

    /// Shows a function graph and listing. Live replies, stored results and
    /// project restores all adopt through here.
    fn adopt_graph(&mut self, graph: Shared<PreparedGraph>, origin: ResultOrigin) {
        let _adoption = crate::performance::span("function_result_adopt_graph");
        let address = graph.address();
        self.recent_functions.retain(|&entry| entry != address);
        self.recent_functions.insert(0, address);
        self.recent_functions.truncate(32);
        self.graph_preparation.cancel();
        self.canvas = Some(GraphCanvas::with_geometry(graph.view(), graph.geometry()));
        self.cached_graph = origin == ResultOrigin::Saved;
        self.graph = Some(graph);
        // Saved or staged-signature results are shown, never cached as current.
        self.program.graph_context = (origin == ResultOrigin::Computed
            && self.signature_change.is_none()
            && self.signature_replay.is_none())
        .then(|| self.results.current_context().cloned())
        .flatten();
        self.result_scope = Some(address);
        self.restore_decompiler_pin(address);
        if let Some((function, pc)) = self.signature_restore_pc.take()
            && function == address
        {
            let pc = if self.listing().contains(pc) {
                pc
            } else {
                address
            };
            self.selected = Some(pc);
            self.address = format!("{pc:x}");
            self.select_instruction(pc);
            self.pending_listing_scroll = self.listing().position(pc);
            self.note_restore_scroll();
        }
        self.comment_rows_key = None;
        self.status = format!("Function {address:#x} ready");
        if let Some((caller, pc)) = self.reference_focus.take()
            && caller == address
        {
            self.select_instruction(pc);
            if let Some(row) = self.listing().position(pc) {
                self.pending_listing_scroll = Some(row);
                self.note_focus_scroll();
                if let Some(canvas) = &mut self.canvas {
                    canvas.reveal_instruction(pc);
                }
            } else {
                self.undisplayed_call = Some(pc);
            }
        }
    }

    /// Shows one indivisible decompilation for the displayed graph.
    fn adopt_decompilation(&mut self, code: Shared<PreparedDecompilation>, origin: ResultOrigin) {
        self.clear_variable_uses();
        self.code_text_revision = self.code_text_revision.wrapping_add(1);
        let _adoption = crate::performance::span("function_result_adopt_decompilation");
        self.pending_type_refresh = None;
        self.selected_local = None;
        self.selected_global = None;
        self.selected_call = None;
        self.selected_call_byte = None;
        self.semantic.mappings = code.mappings().clone();
        self.comment_rows_key = None;
        if let Some(address) = self.selected {
            self.semantic.select_instruction(address);
        }
        self.saved_analysis = origin == ResultOrigin::Saved;
        self.pending_code_scroll = self
            .semantic
            .ranges
            .first()
            .map(|range| code.lines().partition_point(|(_, end)| *end <= range.start));
        self.pending_comment_scroll = self.selected;
        self.status = code
            .semantics()
            .warnings
            .first()
            .cloned()
            .unwrap_or_else(|| "Ready".into());
        self.code = Some(code);
    }

    fn view(&self) -> Option<&FunctionView> {
        graph_view(&self.graph)
    }

    fn listing(&self) -> Listing<'_> {
        listing_of(&self.graph)
    }

    fn decompiled(&self) -> &str {
        code_text(&self.code)
    }

    fn semantics(&self) -> &SemanticInfo {
        semantics_of(&self.code)
    }

    fn select_instruction(&mut self, address: u64) {
        self.data_location = None;
        self.set_selected_address(address);
        self.pending_comment_scroll = Some(address);
        self.semantic.select_instruction(address);
        self.remember_pin_instruction(address);
        self.pending_code_scroll =
            self.semantic.ranges.first().map(|range| {
                code_lines(&self.code).partition_point(|(_, end)| *end <= range.start)
            });
    }

    fn set_selected_address(&mut self, address: u64) {
        self.clear_variable_uses();
        self.string_focus = None;
        self.linkage_focus = false;
        self.selected_call = None;
        self.selected_call_byte = None;
        self.xref_choices = None;
        self.pending_comment_scroll = None;
        self.pending_code_scroll = None;
        self.selected_local = None;
        self.selected_global = None;
        self.decompiler_rename_context = false;
        if self.selected != Some(address) {
            // The Program row kind belongs to the previous address.
            self.program.cursor = None;
        }
        self.selected = Some(address);
        self.address = format!("{address:x}");
        self.editor_address = None;
    }

    fn select_decompiled_byte(&mut self, byte: usize) {
        self.data_location = None;
        self.string_focus = None;
        self.linkage_focus = false;
        self.xref_choices = None;
        self.pending_comment_scroll = None;
        self.decompiler_rename_context = true;
        self.selected_global = self.semantics().global_at(byte).copied();
        self.selected_local = match self.semantics().token_at(byte).map(|t| &t.kind) {
            Some(TokenKind::Local { local }) => *local,
            _ => None,
        };
        self.selected_call = match self.semantics().token_at(byte).map(|t| &t.kind) {
            Some(TokenKind::Call { target }) => Some(*target),
            _ => None,
        };
        self.selected_call_byte = self
            .selected_call
            .and_then(|_| self.semantics().token_at(byte).map(|token| token.start));
        self.update_variable_uses(Some(byte));
        let Some(primary) = self.semantic.select_code(byte) else {
            self.semantic.addresses.clear();
            self.semantic.ranges.clear();
            self.pending_code_scroll = None;
            self.pending_comment_scroll = None;
            self.pending_listing_scroll = None;
            self.report_mapping_notice(
                "This source location has no machine instruction mapping".into(),
            );
            return;
        };
        self.program.cursor = None;
        self.selected = Some(primary);
        self.remember_pin_instruction(primary);
        self.address = format!("{primary:x}");
        self.editor_address = None;
        self.pending_listing_scroll = self.listing().position(primary);
        if self.pending_listing_scroll.is_none() {
            self.report_mapping_notice(format!(
                "Selected instruction {primary:#x} is outside the current bounded CFG"
            ));
        }
        if let Some(canvas) = &mut self.canvas {
            canvas.reveal_instruction(primary);
        }
    }

    fn update_discovery_summary(&mut self) {
        if let Some(state) = &self.discovery {
            if let Some(activity) = &mut self.discovery_activity
                && activity.generation == self.generation
            {
                activity.known = Some(state.progress());
                activity.scanning = state.scanning();
            }
            let patterns = state.patterns.as_ref().map_or(String::new(), |phase| {
                format!(
                    " · {} pattern starts from {} KiB{}",
                    phase.admitted,
                    phase.scanned_bytes / 1024,
                    if phase.cursor.is_some() {
                        " (scanning)"
                    } else if phase.partial {
                        " (partial)"
                    } else {
                        ""
                    }
                )
            });
            self.discovery_summary = Some(
                discovery_summary(
                    if state.targeted() {
                        "Listing refresh"
                    } else {
                        "Discovery"
                    },
                    state.report.functions_examined,
                    state.remaining(),
                    state.batches,
                    state.report.failed_functions,
                    state.partial(),
                    if self.discovery_running {
                        " · running"
                    } else if state.remaining() != 0 || state.scanning() {
                        " · paused"
                    } else {
                        ""
                    },
                ) + &patterns,
            );
        }
    }

    /// Discard all discovery results, including saved ones, and start again
    /// from the current function inventory.
    fn rediscover(&mut self, context: &egui::Context) {
        self.forget_listing_refresh();
        if self.pending.as_ref().is_some_and(|pending| {
            matches!(
                pending.request,
                Request::DiscoverBatch { .. } | Request::SyncFunctions { .. }
            )
        }) {
            self.stop_worker();
        }
        self.analysis_plan = None;
        // Dropping the receiver discards any background adoption in progress.
        self.discovery_activity = None;
        self.discovery = None;
        self.discovery_job = None;
        self.deferred_discovery = None;
        self.discovery_running = false;
        self.discovery_summary = None;
        self.discovery_saved = None;
        self.saved_references = false;
        self.set_call_index(None);
        self.request(Request::Discover, context);
    }

    fn begin_discovery_activity(&mut self, now: Instant) {
        if self
            .discovery_activity
            .as_ref()
            .is_none_or(|activity| activity.generation != self.generation)
        {
            let started = self
                .analysis_plan
                .as_ref()
                .filter(|plan| plan.generation == self.generation)
                .map_or(now, |plan| plan.started);
            self.discovery_activity = Some(DiscoveryActivity {
                run: Arc::new(()),
                generation: self.generation,
                started,
                known: self.discovery.as_ref().map(|state| state.progress()),
                scanning: self
                    .discovery
                    .as_ref()
                    .is_some_and(|state| state.scanning()),
            });
        }
    }

    fn finish_discovery(&mut self) {
        self.forget_listing_refresh();
        if self.discovery_running {
            crate::performance::event("discovery_action_adopted", self.generation);
        }
        self.discovery_running = false;
        self.discovery_activity = None;
        self.update_discovery_summary();
        self.worker_inventory = None;
        self.inventory_synced = false;
        self.finish_auto_run(AnalysisStep::Functions);
    }

    fn start_discovery(&mut self, context: &egui::Context) {
        if self.info.is_none() {
            return;
        }
        if self.refreshing_listing() {
            self.rediscover(context);
            return;
        }
        self.begin_discovery_activity(Instant::now());
        if !self.discovery_running {
            crate::performance::event("discovery_action_begin", self.generation);
        }
        self.discovery_resumes = 0;
        if self.discovery.is_none() && self.discovery_job.is_none() {
            // Saved results are display-only; a fresh run replaces them.
            if self.saved_references {
                self.saved_references = false;
                self.set_call_index(None);
                self.discovery_summary = None;
                self.discovery_saved = None;
            }
            let Some(info) = &self.info else { return };
            // Only copy addresses here; queue construction, validation and all
            // reference sorting/indexing happen in parent background jobs.
            let seeds: Vec<_> = info.functions.iter().map(|f| f.address).collect();
            let entry = crate::call_analysis::code_address(info, info.entry).then_some(info.entry);
            let partial = info.functions_truncated;
            let definitions = self.definitions.clone();
            let patterns = crate::discovery::Discovery::patterns_apply(info);
            let elf_pointers = info.architecture == "x86-64" && info.format == "ELF";
            let generation = self.generation;
            let (sender, receiver) = mpsc::sync_channel(1);
            self.discovery_job = Some(receiver);
            let context = context.clone();
            std::thread::spawn(move || {
                let mut state = crate::discovery::Discovery::with_definitions(
                    definitions,
                    entry,
                    seeds,
                    partial,
                );
                if patterns {
                    state.start_sources(elf_pointers);
                }
                let _ = sender.send(DiscoveryUpdate {
                    budget_exhausted: false,
                    partial_index: None,
                    generation,
                    saved: Arc::new(state.save()),
                    state,
                    publication: Ok(None),
                });
                context.request_repaint();
            });
        }
        if self.client.is_none()
            && self.opening.is_none()
            && let Some(path) = self.binary_path.clone()
        {
            self.start_open(path, true, Some(Request::Discover), context);
        }
        self.discovery_running = self.client.is_some();
        self.update_discovery_summary();
    }

    fn poll_discovery(&mut self, _context: &egui::Context) {
        let update = if let Some(update) = self.deferred_discovery.take() {
            update
        } else {
            let Some(job) = &self.discovery_job else {
                return;
            };
            match job.try_recv() {
                Ok(update) => update,
                Err(TryRecvError::Empty) => return,
                Err(TryRecvError::Disconnected) => {
                    self.discovery_job = None;
                    self.stop_worker();
                    self.status = "Discovery adoption job failed".into();
                    return;
                }
            }
        };
        let _install = crate::performance::span("gui_discovery_install_filter");
        self.discovery_job = None;
        if update.generation != self.generation {
            return;
        }
        let targeted = update.state.targeted();
        if targeted && !self.listing_refresh_current() {
            return;
        }
        let index = update
            .publication
            .as_ref()
            .ok()
            .and_then(|publication| publication.as_ref().map(|publication| &publication.index))
            .or(update.partial_index.as_ref());
        if let Some(index) = index {
            let preparation = crate::result_store::Retained::retained_bytes(update.saved.as_ref())
                .and_then(|snapshot| {
                    crate::result_store::Retained::retained_bytes(index.as_ref())
                        .and_then(|index| snapshot.checked_add(index))
                })
                .unwrap_or(usize::MAX);
            crate::performance::event(
                "result_store_discovery_preparation_bytes",
                preparation as u64,
            );
            let protect = self
                .view()
                .map(|view| view.address)
                .into_iter()
                .collect::<Vec<_>>();
            if let Some(old) = &self.call_index {
                let saved_owner = self
                    .discovery_saved
                    .as_ref()
                    .is_some_and(|saved| Arc::ptr_eq(saved, old.snapshot()));
                if !self
                    .results
                    .can_replace_discovery(index, old, saved_owner, &protect)
                {
                    self.deferred_discovery = Some(update);
                    _context.request_repaint_after(Duration::from_millis(20));
                    return;
                }
            }
            // The old evidence stays displayed through pressure. After the
            // swap preflight succeeds, release UI owners before reservation;
            // an in-flight save continues to pin and charge its old snapshot.
            self.call_index = None;
            self.discovery_saved = None;
            if !self.results.retain_discovery(index, &protect) {
                self.deferred_discovery = Some(update);
                _context.request_repaint_after(Duration::from_millis(20));
                return;
            }
        }
        crate::performance::event("result_store_discovery_preparation_bytes", 0);
        // Whether the listing evidence may take this commit in place.
        let evidence_current = self.program_evidence_current();
        self.discovery = Some(update.state);
        self.discovery_saved = Some(update.saved);
        if let Some(index) = update.partial_index {
            self.set_call_index(Some(index));
        }
        match update.publication {
            Ok(Some(publication)) if targeted => {
                // The disposable worker may discover more functions, but this
                // pass only republishes references for the requested owners.
                self.set_call_index(Some(publication.index));
                self.worker_inventory = None;
                self.inventory_synced = false;
                self.status =
                    "Updated affected references. Full analysis remains available.".into();
                self.program_evidence_commit(evidence_current);
                self.grant_listing_turn();
            }
            Ok(Some(publication)) => {
                self.set_call_index(Some(publication.index));
                let changed = publication.functions.is_some();
                if let Some(info) = &mut self.info {
                    if let Some(mut functions) = publication.functions {
                        // Discovery can finish after an undo, even after the worker
                        // was retired. Keep the newer name when its label is gone.
                        for &address in &self.discovery_renames {
                            if let Some(current) = function_at(&info.functions, address)
                                && let Ok(i) =
                                    functions.binary_search_by_key(&address, |f| f.address)
                            {
                                functions[i].name.clone_from(&current.name);
                            }
                        }
                        info.functions = functions;
                    }
                    if info.functions_truncated != publication.truncated {
                        self.source_epochs.bump_inventory();
                    }
                    info.functions_truncated = publication.truncated;
                }
                // A batch committed after its worker stopped is not a base for
                // the replacement worker.
                if self.discovery_renames.is_empty()
                    && publication.inventory.epoch() == self.worker_epoch
                {
                    self.worker_inventory = Some(publication.inventory);
                    self.inventory_synced = true;
                } else {
                    self.inventory_synced = false;
                }
                self.discovery_renames.clear();
                self.cached_functions &= self
                    .discovery
                    .as_ref()
                    .is_some_and(|state| state.remaining() != 0);
                if changed {
                    self.update_result_inputs(crate::function_results::Invalidation::Inventory);
                    self.result_revision = self.result_revision.wrapping_add(1);
                    self.rebuild_filter();
                }
                self.status = "Discovery batch committed".into();
                self.program_evidence_commit(evidence_current);
                self.grant_listing_turn();
            }
            Ok(None) if update.budget_exhausted => {
                self.inventory_synced = false;
                self.worker_inventory = None;
                self.status =
                    "Function-start pattern work budget exhausted; discovery is partial".into();
                self.program_evidence_commit(evidence_current);
                self.grant_listing_turn();
            }
            Ok(None) => {
                self.program_evidence_commit(evidence_current);
                self.grant_listing_turn();
            }
            Err(error) => {
                self.program_evidence_commit(evidence_current);
                self.stop_worker();
                self.status = format!("Invalid discovery batch: {error}");
            }
        }
        self.update_discovery_summary();
        if self
            .discovery
            .as_ref()
            .is_some_and(|state| state.remaining() == 0 && !state.scanning())
        {
            self.finish_discovery();
        }
    }

    fn pump_discovery(&mut self, _context: &egui::Context) {
        if !self.discovery_running
            || self.listing_turn_outstanding()
            || self.signature_replay.is_some()
            || self.discovery_job.is_some()
            || self.deferred_discovery.is_some()
            || self.pending.is_some()
            || self.opening.is_some()
            || !self.queue.is_empty()
            || self.discovery_bytes.is_some()
            || self.client.is_none()
        {
            return;
        }
        if self
            .discovery
            .as_ref()
            .is_some_and(|state| state.targeted())
            && !self.listing_refresh_current()
        {
            return;
        }
        if let Some(addresses) = &mut self.discovery_sync {
            let Some(info) = &self.info else { return };
            // Read current names at send time so a later rename is not replaced.
            let functions = next_sync_batch(addresses, &info.functions);
            if !functions.is_empty() {
                self.send_direct(Request::SyncFunctions { functions });
                return;
            }
            self.discovery_sync = None;
        }
        let base = self.inventory_base();
        let Some(state) = &mut self.discovery else {
            return;
        };
        if let Some(mut request) = state.begin(self.generation, self.worker_epoch, self.revision) {
            self.discovery_renames.clear();
            if let Request::DiscoverBatch { inventory_base, .. } = &mut request {
                *inventory_base = base;
            }
            self.send_direct(request);
        } else if state.remaining() == 0 && !state.scanning() {
            self.finish_discovery();
            self.status = "Discovery seed queue exhausted".into();
        }
        self.update_discovery_summary();
    }

    /// The adopted worker inventory revision `info.functions` still matches.
    fn inventory_base(&self) -> Option<u64> {
        let inventory = self
            .worker_inventory
            .as_ref()
            .filter(|inventory| self.inventory_synced && inventory.epoch() == self.worker_epoch)?;
        debug_assert!(
            self.info
                .as_ref()
                .is_some_and(|info| info.functions == inventory.functions()),
            "display inventory changed without clearing its worker base"
        );
        Some(inventory.revision())
    }

    fn start_auto_analysis(&mut self) {
        self.start_auto_analysis_at(Instant::now());
    }

    fn start_auto_analysis_at(&mut self, now: Instant) {
        let options = self.analysis_options;
        let packed = self
            .info
            .as_ref()
            .is_some_and(crate::packing::has_upx_warning);
        // Short whole-image scans first; discovery may continue for many batches.
        let steps: VecDeque<_> = [
            (options.strings, AnalysisStep::Strings),
            (options.crypto, AnalysisStep::Crypto),
            (options.functions && !packed, AnalysisStep::Functions),
        ]
        .into_iter()
        .filter_map(|(enabled, step)| enabled.then_some(step))
        .collect();
        self.analysis_plan = (!steps.is_empty()).then_some(AnalysisPlan {
            generation: self.generation,
            started: now,
            total: steps.len(),
            steps,
            current: None,
        });
    }

    fn pump_analysis(&mut self, context: &egui::Context) {
        let Some(plan) = &mut self.analysis_plan else {
            return;
        };
        if plan.generation != self.generation {
            self.analysis_plan = None;
            return;
        }
        if self.pending.is_some()
            || self.opening.is_some()
            || !self.queue.is_empty()
            || self.discovery_running
            || self.discovery_job.is_some()
            || self.discovery_bytes.is_some()
        {
            return;
        }
        // The previous step finished, failed, or was cancelled; each runs once
        // unless a user action preempted it.
        plan.current = plan.steps.pop_front();
        let Some(step) = plan.current else {
            self.analysis_plan = None;
            self.status = "Auto analysis finished".into();
            return;
        };
        let request = match step {
            AnalysisStep::Strings => self.string_request(),
            AnalysisStep::Crypto => Request::Crypto,
            AnalysisStep::Functions => Request::Discover,
        };
        self.request(request, context);
    }

    fn finish_auto_run(&mut self, step: AnalysisStep) {
        if self.analysis_plan.as_ref().is_some_and(|plan| {
            plan.generation == self.generation
                && plan.current == Some(step)
                && plan.steps.is_empty()
        }) {
            self.analysis_plan = None;
        }
    }

    fn automatic(&self, step: AnalysisStep) -> bool {
        self.analysis_plan
            .as_ref()
            .is_some_and(|plan| plan.current == Some(step))
    }

    fn record_debug_open_outcome(
        &mut self,
        info: &mut BinaryInfo,
        enabled: bool,
        preserve: bool,
        debug: Option<crate::debug_info::DebugSummary>,
    ) {
        if !enabled {
            if self.debug_fallback_pending {
                crate::debug_info::record_open_fallback(info);
            } else if let Some(project) = &self.opening_project {
                crate::debug_info::inherit_fallback(info, &project.project.data.info);
            } else if preserve && let Some(old) = &self.info {
                crate::debug_info::inherit_fallback(info, old);
            }
        } else {
            info.warnings
                .retain(|w| !crate::debug_info::is_fallback_warning(w));
        }
        self.debug_fallback_pending = false;
        self.debug_open_restore = None;
        let (state, source, names) = debug
            .map(|d| (d.state, d.source, d.names))
            .unwrap_or_default();
        if !self.debug_names.is_empty() || !names.is_empty() {
            self.symbol_revision = self.symbol_revision.wrapping_add(1);
        }
        self.debug_names = names;
        if enabled && source.is_none() {
            // Never retry a rejected path on subsequent worker restarts.
            self.debug_path = None;
        }
        // Save Project captures the displayed code separately from the
        // result store. A replacement can lose its debug source even on a
        // byte read. If a type edit already cleared the render, leave its
        // pending manual refresh intact.
        if preserve && self.debug_state != state && self.code.is_some() {
            self.clear_decompilation();
        }
        self.debug_state = state;
        self.debug_source = source;
    }

    /// After the worker stopped (`stopped`: it exited or missed the
    /// deadline) before a debug-enabled Decompile had its baseline, renders
    /// that one function once more in a fresh worker with ordinary inference
    /// only. A stop says nothing about debug work, so no skip is recorded,
    /// and the project and annotation revision are unchanged.
    fn retry_debug_decompile(&mut self, stopped: bool, context: &egui::Context) -> bool {
        // The restart needs the file worker; otherwise report the failure.
        if !stopped
            || !self.use_debug_info
            || self.debug_state.is_empty()
            || self.file_job.is_some()
        {
            return false;
        }
        let Some(pending) = &self.pending else {
            return false;
        };
        let sent = self
            .sent_intent
            .as_ref()
            .filter(|(id, _)| *id == pending.id)
            .map(|(_, intent)| intent);
        // A second stop, of the recovery itself, is terminal.
        if matches!(sent, Some(ScheduledAction::Recover(_))) {
            return false;
        }
        let refresh = sent.is_some_and(ScheduledAction::refresh);
        let address = match pending.request {
            Request::Decompile { address } | Request::DecompileWithLocals { address, .. } => {
                address
            }
            _ => return false,
        };
        let Some(path) = self.binary_path.clone() else {
            return false;
        };
        // Only a function still shown, in the context it was requested in,
        // is retried; otherwise the failure is reported normally.
        if pending.selection != self.selection_generation
            || pending.revision != self.revision
            || self.view().is_none_or(|v| v.address != address)
        {
            return false;
        }
        // The recovery is the follow-up itself, carrying the stopped
        // request's origin, binding and refresh bit (a stopped Refresh
        // re-sends its refresh once); the replacement's epoch is bound when
        // its Open is installed.
        let origin = RequestOrigin {
            selection: pending.selection,
            revision: pending.revision,
            byte_origin: pending.byte_origin,
            bytes: None,
        };
        let follow = Queued {
            request: Request::Decompile { address },
            intent: ScheduledAction::Recover(Box::new(DebugRetry {
                address,
                generation: self.generation,
                epoch: None,
                origin,
                result: pending.result.clone(),
                refresh,
                stopped: (pending.id, self.worker_epoch),
            })),
        };
        self.stop_worker();
        self.start_open_at(path, true, Some(follow), origin, context);
        self.status = RECOVERY_STATUS.into();
        true
    }

    /// Whether a recovery is waiting for its replacement's startup, Open,
    /// replay or final dispatch.
    fn recovery_waiting(&self) -> bool {
        let recovery = |queued: &Queued| matches!(queued.intent, ScheduledAction::Recover(_));
        self.opening
            .as_ref()
            .and_then(|opening| opening.follow.as_ref())
            .is_some_and(recovery)
            || self.queue.iter().any(recovery)
    }

    /// Whether Analysis → Cancel analysis has work to stop, including a
    /// recovery whose replacement worker is still starting.
    fn analysis_cancellable(&self) -> bool {
        self.current_index_job().is_some() || self.foreground_analysis_cancellable()
    }

    fn foreground_analysis_cancellable(&self) -> bool {
        self.pending.is_some()
            || self.discovery_running
            || self.discovery_job.is_some()
            || self.analysis_plan.is_some()
            || self.recovery_waiting()
    }

    fn cancel_analysis(&mut self) {
        if let Some(token) = self.current_index_job() {
            token.cancel();
            // A background-only cancellation must not retire the interactive
            // worker or supersede an unrelated cold read on the current tab.
            if self.opening.is_none() && !self.foreground_analysis_cancellable() {
                self.status = "Cancelling project index job…".into();
                return;
            }
        }
        // Stopping the worker also cancels a memory search and abandons a
        // starting replacement worker with its recovery.
        self.end_memory_search(SearchState::Canceled);
        if self.opening.is_some() {
            self.abort_worker_start();
        } else {
            self.stop_worker();
        }
        self.analysis_plan = None;
        self.status = "Analysis cancelled".into();
    }

    /// A failure that no retry handled ends any recovery; a recovery that
    /// failed too is the ordinary error and changes no saved state.
    fn debug_retry_failed(&mut self) {
        self.sent_intent = None;
        if let Some(previous) = self.debug_open_restore.take() {
            self.use_debug_info = previous;
            self.debug_fallback_pending = false;
        }
    }

    fn retry_debug_open(&mut self, context: &egui::Context) -> bool {
        if self.file_job.is_some()
            || !self
                .pending
                .as_ref()
                .is_some_and(|p| matches!(&p.request, Request::Open {debug, ..} if debug.enabled))
        {
            return false;
        }
        let Some(opening) = self.opening.take() else {
            return false;
        };
        let project = self.opening_project.take();
        let continue_discovery = self.discovery_running;
        self.stop_worker_inner();
        self.opening_project = project;
        self.debug_open_restore = Some(self.use_debug_info);
        self.use_debug_info = false;
        if opening.preserve {
            self.revision = self.revision.wrapping_add(1);
        }
        self.debug_open_override = Some(false);
        self.debug_fallback_pending = true;
        // A recovery bound to the lost replacement expires with it.
        let follow = opening
            .follow
            .filter(|follow| !matches!(follow.intent, ScheduledAction::Recover(_)));
        self.start_open_at(
            opening.path,
            opening.preserve,
            follow,
            opening.follow_origin,
            context,
        );
        self.resume_discovery_on_reopen(continue_discovery);
        self.status = "Worker stopped during Open; retrying with debug info disabled".into();
        true
    }

    fn poll_worker(&mut self, context: &egui::Context) {
        self.poll_files(context);
        // Discovery can finish while a type draft is bound to the current
        // decompilation. Keep its one pending inventory update until the
        // draft is applied or cancelled, then re-resolve the displayed code.
        let editing_code_type = self
            .type_manager
            .as_deref()
            .is_some_and(type_manager::Manager::editing_displayed_code);
        if !editing_code_type
            && self.results.poll_inputs()
            && self.data_location.is_none()
            && let Some(address) = self.view().map(|view| view.address)
        {
            // Publishing a different inventory drops all cached graphs. The
            // quiet navigation retires the old requests, including a type
            // edit's Decompile. Carry that demand to the replacement graph.
            let refresh = self.pending_type_refresh.filter(|&entry| entry == address);
            let linkage_focus = self.linkage_focus;
            self.reresolve_displayed(address, self.selected, context);
            self.pending_type_refresh = refresh;
            self.linkage_focus = linkage_focus;
        }
        if !self.results.preparing()
            && let Some(project) = self.deferred_restore.take()
        {
            self.restore_project(*project, context);
        }
        self.poll_discovery(context);
        self.poll_linkage();
        if !editing_code_type && self.results.preparing() {
            context.request_repaint_after(Duration::from_millis(10));
        }
        // A failed/canceled edit restores the committed state once. Recovery
        // has no staged edit, so another failure cannot start a retry loop.
        if self.client.is_none()
            && self.file_job.is_none()
            && self.opening.is_none()
            && let Some(function) = self.signature_recovery.take()
            && let Some(path) = self.binary_path.clone()
        {
            self.start_open(
                path,
                true,
                Some(Request::Graph { address: function }),
                context,
            );
        }
        // Each WorkerClient owns a fresh event channel; dropped clients cannot
        // deliver replies into this generation's queue.
        for _ in 0..8 {
            let Some((ready, event)) = self.client.as_mut().and_then(WorkerClient::poll_timed)
            else {
                break;
            };
            match event {
                WorkerEvent::Failed(error) => {
                    if self.preparing_baseline.is_some() {
                        self.poll_baseline(context);
                        if self.preparing_baseline.is_some() {
                            self.defer_baseline_failure(error);
                            break;
                        }
                    }
                    let stopped = self
                        .client
                        .as_ref()
                        .and_then(WorkerClient::failure)
                        .is_some_and(|kind| kind != crate::client::FailureKind::Rejected);
                    if self.retry_debug_open(context)
                        || self.retry_debug_decompile(stopped, context)
                    {
                        break;
                    }
                    self.debug_retry_failed();
                    let signature_failure = self.signature_change.is_some();
                    let resumable = self
                        .pending
                        .as_ref()
                        .is_some_and(|pending| resumes_discovery(&pending.request));
                    self.fail_pending_linkage();
                    self.fail_pending_search();
                    self.fail_pending_listing();
                    self.stop_after_failure(resumable, context);
                    if signature_failure {
                        self.signature_error = Some(format!("Signature change failed: {error}"));
                    }
                    self.status = error;
                    break;
                }
                WorkerEvent::Reply(reply) => {
                    if self.pending.as_ref().is_some_and(|pending| {
                        pending.id == reply.id && ready > pending.started + DEADLINE
                    }) {
                        break;
                    }
                    self.receive_worker_reply(*reply, context);
                }
            }
        }
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.started.elapsed() > DEADLINE)
        {
            if self.retry_debug_open(context) || self.retry_debug_decompile(true, context) {
                return;
            }
            self.debug_retry_failed();
            let resumable = self
                .pending
                .as_ref()
                .is_some_and(|pending| resumes_discovery(&pending.request));
            self.fail_pending_linkage();
            self.fail_pending_search();
            self.fail_pending_listing();
            self.stop_after_failure(resumable, context);
            self.status =
                "Analysis exceeded 30 seconds and was stopped. Choose an action to restart.".into();
        }
        self.poll_baseline(context);
        self.poll_upgrade(context);
        self.dispatch_queued(context);
        if self.poll_listing_change(context) {
            return;
        }
        // Foreground navigation can preempt a fork. Maintenance waits for
        // its bounded exchange so an idle table page cannot cancel it.
        if self.managed_preempts_maintenance() {
            context.request_repaint_after(Duration::from_millis(50));
            return;
        }
        self.pump_worker_turns(context);
        // Whole-image automatic scans wait until a memory search ends.
        if !self.searches.memory_searching() {
            self.pump_analysis(context);
        }
        // Program-listing views take the worker only when nothing else,
        // including maintenance, wants it. During discovery an outstanding
        // turn holds the next batch, so the turn goes between batches.
        let had_turn = self.listing_turn_outstanding();
        self.dispatch_listing();
        if had_turn && !self.listing_turn_outstanding() && self.pending.is_none() {
            // A turn dropped without a request releases discovery now,
            // not on the next 100 ms poll.
            context.request_repaint();
        }
        if self.pending.is_some()
            || self.discovery_job.is_some()
            || self.discovery_activity.is_some()
            || self.analysis_plan.is_some()
            || self.searches.memory_searching()
        {
            context.request_repaint_after(Duration::from_millis(100));
        }
    }

    fn receive_worker_reply(&mut self, reply: WorkerResponse, context: &egui::Context) {
        // Optional exchanges answer in send order like any request, but
        // never through the ordinary pending slot.
        let Some(reply) = self.take_optional_reply(reply) else {
            return;
        };
        let Some(pending) = &self.pending else { return };
        if pending.id != reply.id {
            self.stop_worker();
            self.status = "Worker replied with an unexpected request ID".into();
            return;
        }
        if let Response::Progress { progress } = reply.response {
            // Progress never completes a request or extends its wall-time deadline.
            self.progress_events += 1;
            if !matches!(
                pending.request,
                Request::Discover | Request::DiscoverBatch { .. }
            ) || progress
                .validate_event(self.progress_events, self.analysis_progress.as_ref())
                .is_err()
            {
                self.stop_worker();
                self.status = "Invalid worker analysis progress; worker stopped".into();
                return;
            }
            if matches!(pending.request, Request::DiscoverBatch { .. })
                || pending.selection == self.selection_generation
                    && pending.revision == self.revision
            {
                self.analysis_progress = Some(progress);
            }
            return;
        }
        let final_analysis = match &reply.response {
            Response::Functions { analysis, .. } => Some(analysis),
            Response::DiscoveryBatch { batch } => Some(&batch.analysis),
            _ => None,
        };
        if let Some(analysis) = final_analysis
            && analysis
                .validate_final(self.analysis_progress.as_ref())
                .is_err()
        {
            self.stop_worker();
            self.status = "Call analysis did not match its final progress; worker stopped".into();
            return;
        }
        let pending = self.pending.take().expect("Checked pending request");
        self.analysis_progress = None;
        self.progress_events = 0;
        self.receive(pending, reply.response, context);
    }

    fn receive(&mut self, pending: Pending, response: Response, context: &egui::Context) {
        let _trace_context = crate::performance::context(pending.id);
        let _adoption = crate::performance::span("gui_reply_adoption");
        if matches!(
            pending.request,
            Request::Disassemble { .. } | Request::PreviewData { .. }
        ) {
            self.receive_disassembly(pending, response, context);
            return;
        }
        if (matches!(pending.request, Request::SyncListing { .. })
            || self.listing_edit.checking_types())
            && let Response::Error { message } = &response
        {
            self.stop_worker();
            self.listing_error(format!(
                "Listing verification failed. {}",
                crop(message, 4096)
            ));
            return;
        }
        if let Request::DebugTypes { binding } = pending.request {
            self.receive_debug_types(pending.id, binding, response);
            self.dispatch_queued(context);
            return;
        }
        if let Response::Error { message } = response {
            if matches!(pending.request, Request::Bytes { .. }) {
                let origin = RequestOrigin {
                    selection: pending.selection,
                    revision: pending.revision,
                    byte_origin: pending.byte_origin,
                    bytes: pending.bytes,
                };
                self.fail_byte_request(&pending.request, origin, &message);
                self.dispatch_queued(context);
                return;
            }
            if let Request::SearchMemory { binding, .. } = &pending.request {
                // The worker answered in protocol; only this search stops.
                // Failed pages are never retried automatically.
                if let Some(memory) = self.searches.memory(binding.search_id)
                    && let Some(session) = &mut memory.session
                    && session.state() == SearchState::Searching
                {
                    session.unavailable();
                }
                self.status = crop(&message, 4096);
                self.dispatch_queued(context);
                return;
            }
            if matches!(pending.request, Request::ClassTables) {
                self.status = crop(&message, 4096);
                self.dispatch_queued(context);
                return;
            }
            if matches!(pending.request, Request::Linkage { .. }) {
                // The worker answered in protocol; only this table is lost.
                self.fail_linkage();
                self.status = crop(&message, 4096);
                self.dispatch_queued(context);
                return;
            }
            // Not retried under this context; the worker still stops, as
            // after any failed analysis request.
            self.fail_listing(&pending);
            if matches!(pending.request, Request::SymbolNames { .. })
                && let Some(fetch) = self.symbol_fetch.take()
            {
                // Raw/effective names stay usable; this table is not retried.
                self.symbol_failed = Some((fetch.generation, fetch.pages.summary().digest.clone()));
            }
            let signature_failure = self.signature_change.is_some();
            self.stop_after_failure(resumes_discovery(&pending.request), context);
            if signature_failure {
                self.signature_error =
                    Some(format!("Signature not applied: {}", crop(&message, 4096)));
            }
            self.status = crop(&message, 4096);
            return;
        }
        if let Err(error) = self.validate_reply(&response) {
            self.stop_worker();
            self.status = format!("Invalid worker response: {error}; worker stopped");
            return;
        }
        let Some((pending, response, decoded)) = self.verify_listing_open(pending, response) else {
            return;
        };
        if let Request::Bytes {
            address: expected,
            length,
        } = &pending.request
        {
            let Response::Bytes { address, bytes } = response else {
                self.stop_worker();
                self.status = "Unexpected worker response; worker stopped".into();
                return;
            };
            if address != *expected
                || bytes.len() > *length
                || *length > MAX_BYTE_READ
                || address.checked_add(*length as u64).is_none()
            {
                self.stop_worker();
                self.status = "Unexpected worker byte response; worker stopped".into();
                return;
            }
            let origin = RequestOrigin {
                selection: pending.selection,
                revision: pending.revision,
                byte_origin: pending.byte_origin,
                bytes: pending.bytes,
            };
            if !self.byte_request_current(&pending.request, origin) {
                self.retire_byte_request(&pending.request, origin);
                self.dispatch_queued(context);
                return;
            }
            match pending.bytes.expect("checked byte binding").destination {
                ByteDestination::Decode => {
                    self.decoder.set_source(address, bytes);
                    if self.tab == pending.byte_origin.1 {
                        self.tab = Tab::Decode;
                    }
                    self.status = "Bytes loaded into decoder".into();
                }
                ByteDestination::Listing { .. } => {
                    self.receive_listing_page(address, *length, bytes);
                    context.request_repaint();
                }
                ByteDestination::HexPage { token } => {
                    if bytes.len() != *length {
                        self.fail_byte_request(
                            &pending.request,
                            origin,
                            "Short Hex page reply. Retry to read this page.",
                        );
                    } else if let Err(error) = self.hex.accept(token, address, bytes) {
                        let message = crop(&error, 4096);
                        self.hex.fail(token, message.clone());
                        self.status = message;
                    } else {
                        self.status = "Hex page loaded".into();
                    }
                }
            }
            self.dispatch_queued(context);
            return;
        }
        match (pending.request, response) {
            (
                Request::Open {
                    debug: open_debug,
                    loader,
                    ..
                },
                Response::Opened {
                    debug,
                    mut info,
                    symbols,
                    macho_legacy,
                },
            ) => {
                let Some(opening) = self.opening.take() else {
                    return;
                };
                if loader != info.loader {
                    self.stop_worker();
                    self.status = "Worker opened a different image interpretation".into();
                    return;
                }
                if !self.listing_install_current() {
                    self.stop_worker();
                    self.listing_error(
                        "The selection or program changed. The listing edit was discarded.",
                    );
                    return;
                }
                let protection = match self
                    .client
                    .as_ref()
                    .ok_or_else(|| "Analysis worker disappeared while opening".to_string())
                    .and_then(|client| client.protection().bind_snapshot(&info))
                {
                    Ok(protection) => protection,
                    Err(error) => {
                        self.stop_worker();
                        self.status = error;
                        return;
                    }
                };
                if opening
                    .inspected
                    .as_ref()
                    .is_some_and(|source| !source.matches(&protection, &info))
                {
                    self.stop_worker();
                    self.status = "The inspected file changed. Choose the input again.".into();
                    return;
                }
                if opening.preserve
                    && self
                        .binary_protection
                        .as_ref()
                        .is_none_or(|old| !old.same_source(&protection))
                {
                    self.stop_worker();
                    self.status = "Input binary identity changed. Existing notes were retained; save them, then reopen explicitly.".into();
                    return;
                }
                if !opening.preserve && opening.revision != self.revision {
                    self.stop_worker();
                    self.status = "Annotations changed while opening the binary. Notes were retained; save them and reopen.".into();
                    return;
                }
                if opening.preserve
                    && self
                        .info
                        .as_ref()
                        .is_some_and(|old| !crate::project::same_image(old, &info))
                {
                    self.stop_worker();
                    self.status = "Binary changed on disk. Existing notes were retained; save them, then reopen explicitly.".into();
                    return;
                }
                if let Some(project) = &mut self.opening_project
                    && let Err(error) = project.project.accept_opened(&info, macho_legacy.as_ref())
                {
                    self.debug_retry_failed();
                    self.stop_worker();
                    self.status = error;
                    return;
                }
                // SyncListing projects the raw inventory using generated names.
                // For a migrated project the display projection below may
                // already contain saved names which still need worker replay.
                let replay =
                    self.opening_project.is_some() || opening.preserve && self.info.is_some();
                let worker_functions = if replay {
                    info.functions.clone()
                } else {
                    Vec::new()
                };
                if let Some(project) = &self.opening_project
                    && !project.project.cache_compatible
                    && let Err(error) = project.project.data.definitions.project_inventory(
                        &mut info.functions,
                        &project.project.data.info.functions,
                    )
                {
                    self.stop_worker();
                    self.status = error;
                    return;
                }
                if opening.preserve
                    && let Some(previous) = &self.binary_protection
                {
                    if let Err(error) = previous.inherit_debug_sources(&protection) {
                        self.debug_retry_failed();
                        self.stop_worker();
                        self.status = error;
                        return;
                    }
                } else {
                    self.binary_protection = Some(protection);
                }
                self.record_debug_open_outcome(
                    &mut info,
                    open_debug.enabled,
                    opening.preserve,
                    debug,
                );
                let mut project = self.opening_project.take();
                if let Some(p) = &mut project {
                    if p.project.data.debug_state != self.debug_state {
                        for saved in &mut p.function_results {
                            saved.code = None;
                        }
                    }
                    p.project.accept_debug(&self.debug_state);
                }

                if let Some(project) = &mut project
                    && !project.project.cache_compatible
                {
                    project.discovery_index = None;
                }
                if !opening.preserve {
                    self.use_debug_info = open_debug.enabled;
                    self.debug_skip = open_debug.skip.clone();
                    self.generation = self.generation.wrapping_add(1);
                    self.clear_views();
                    self.undo.clear();
                    self.redo.clear();
                    self.revision = 0;
                    self.saved_revision = 0;
                    self.result_revision = 0;
                    self.saved_result_revision = 0;
                    if project
                        .as_ref()
                        .is_some_and(|p| p.project.data.use_debug_info != open_debug.enabled)
                    {
                        self.revision = self.revision.wrapping_add(1);
                    }
                    self.session = Some(Session::new(info.sha256.clone()));
                    self.types = Default::default();
                    self.session_path = None;
                    self.project_path = None;
                    self.project_writer = Default::default();
                    self.reset_project_index();
                    self.project_binary = None;
                }
                let applied = self.adopt_listing_change();
                self.manual_code = decoded.instructions;
                self.manual_data = decoded.data;
                if let Some(project) = &project {
                    self.session = Some(project.project.data.session.clone());
                    self.types = project.project.data.types.clone();
                    self.definitions = project.project.data.definitions.clone();
                    self.program.evidence.replace_annotations();
                    if project.project.cache_compatible {
                        info.functions = project.project.data.info.functions.clone();
                        info.functions_truncated = project.project.data.info.functions_truncated;
                    }
                    info.path = project.project.source_hint.clone();
                } else if opening.preserve
                    && self.project_path.is_some()
                    && let Some(previous) = &self.info
                {
                    info.path = previous.path.clone();
                }
                if opening.preserve
                    && let Some(previous) = &mut self.info
                {
                    info.functions = std::mem::take(&mut previous.functions);
                    info.functions_truncated = previous.functions_truncated;
                }
                let reset = !self.reset_names.is_empty();
                for address in std::mem::take(&mut self.reset_names) {
                    if let Ok(index) = info.functions.binary_search_by_key(&address, |f| f.address)
                    {
                        info.functions[index].name = function_at(&worker_functions, address)
                            .map(|f| f.name.clone())
                            .unwrap_or_else(|| format!("FUN_{address:x}"));
                    }
                }
                if let Some(session) = &self.session
                    && !session.annotations.is_empty()
                {
                    for function in &mut info.functions {
                        if let Some(annotation) = session.annotations.get(&function.address)
                            && !annotation.label.is_empty()
                        {
                            function.name = annotation.label.clone();
                        }
                    }
                }
                self.discovery_sync =
                    replay.then(|| replay_addresses(&worker_functions, &info.functions));
                let first = start_address(&info);
                self.binary_path = Some(opening.path);
                self.cached_functions = (opening.preserve && self.cached_functions)
                    || project.as_ref().is_some_and(|p| p.project.cache_compatible);
                // Replayed names and display labels differ from the raw Opened
                // inventory; the first batch from this worker replaces it.
                self.worker_inventory = None;
                self.inventory_synced = false;
                self.info = Some(info);
                self.results.set_debug_state(&self.debug_state);
                // A replacement worker for the same verified image keeps the
                // stored results; a newly opened binary starts empty.
                if !opening.preserve
                    && let Some(info) = &self.info
                {
                    let committed = self
                        .session
                        .as_ref()
                        .map_or(&[][..], |session| session.signatures.as_slice());
                    self.results.open(&info.sha256, committed);
                    self.results.set_debug_state(&self.debug_state);
                    self.update_result_inputs(crate::function_results::Invalidation::Inventory);
                } else if reset {
                    self.update_result_inputs(crate::function_results::Invalidation::FunctionNames);
                }
                let signatures = self
                    .signature_change
                    .as_ref()
                    .map(|change| change.signatures.clone())
                    .or_else(|| {
                        self.session
                            .as_ref()
                            .map(|session| session.signatures.clone())
                    })
                    .unwrap_or_default();
                // A listing transaction installed its exact candidate types
                // before publication. Each worker accepts only one transfer.
                let types = if applied.is_some() {
                    None
                } else {
                    self.info.as_ref().and_then(|info| {
                        crate::type_replay::Replay::new(&self.types, &info.sha256, &signatures)
                    })
                };
                if types.is_some() || !signatures.is_empty() || self.signature_change.is_some() {
                    self.signature_replay = Some(SignatureReplay {
                        types,
                        context: signatures::state_digest(&signatures),
                        signatures,
                        generation: self.generation,
                        revision: self.revision,
                        epoch: self.worker_epoch,
                        sent: false,
                    });
                }
                self.begin_symbol_names(symbols);
                self.linkage.begin(self.generation, self.worker_epoch);
                // Same source and SHA are verified above: an interrupted page
                // restarts at the committed cursor on this worker's epoch.
                if let Some(SearchView {
                    kind: SearchKind::Memory(memory),
                    ..
                }) = &mut self.searches.current
                    && memory.interrupted
                {
                    if let Some(session) = &mut memory.session {
                        session.abandon_page();
                    }
                    memory.interrupted = false;
                }
                self.rebuild_filter();
                self.listing_worker_opened();
                self.status = if self
                    .info
                    .as_ref()
                    .is_some_and(crate::debug_info::has_fallback)
                {
                    self.info
                        .as_ref()
                        .unwrap()
                        .warnings
                        .iter()
                        .find(|w| crate::debug_info::is_fallback_warning(w))
                        .unwrap()
                        .as_str()
                } else if let Some(reason) = self.debug_companion_warning() {
                    reason
                } else if self
                    .debug_source
                    .as_ref()
                    .is_some_and(|s| s.pdb_age.is_some())
                {
                    "Matching PDB loaded. Review types in Data Type Manager → Import → Debug info."
                } else {
                    "Binary loaded"
                }
                .into();
                if let Some(applied) = applied {
                    self.finish_listing_change(applied, context);
                } else if let Some(project) = project {
                    if self.results.preparing() {
                        self.deferred_restore = Some(project);
                    } else {
                        self.restore_project(*project, context);
                    }
                } else if let Some(follow) = opening.follow {
                    if matches!(follow.request, Request::Discover) {
                        self.start_discovery(context);
                    } else {
                        self.schedule_open_follow(follow, opening.follow_origin);
                    }
                } else if !opening.preserve {
                    // Like Ghidra, offer analysis when a binary is first opened.
                    self.analyze_prompt = Some(AnalyzePrompt {
                        generation: self.generation,
                        first_open: true,
                    });
                    if let Some(first) = first {
                        self.navigate(first, true, context);
                    }
                }
            }
            (Request::Graph { address }, Response::Graph { view }) if view.address == address => {
                // Superseded replies are discarded, never stored opportunistically.
                if pending.selection != self.selection_generation
                    || pending.revision != self.revision
                    || pending
                        .result
                        .as_ref()
                        .is_some_and(|_| !self.results.current(pending.result.as_ref()))
                {
                    return;
                }
                // Indexes and geometry are prepared off this thread; adoption
                // repeats these checks.
                // A Refresh's Graph carries the refresh to its Decompile.
                let refresh = self
                    .sent_intent
                    .as_ref()
                    .is_some_and(|(id, intent)| *id == pending.id && intent.refresh());
                let continuation = graph_preparation::Continuation::Live {
                    generation: self.generation,
                    selection: pending.selection,
                    revision: pending.revision,
                    result: pending.result,
                    address,
                    refresh,
                };
                self.prepare_graph(view, continuation, 0, context);
            }
            (
                Request::Decompile { address: expected },
                Response::Decompiled {
                    address,
                    text,
                    mappings,
                    semantics,
                },
            ) if address == expected => {
                if self
                    .sent_intent
                    .as_ref()
                    .is_some_and(|(id, _)| *id == pending.id)
                {
                    self.sent_intent = None;
                }
                if pending.selection == self.selection_generation
                    && pending.revision == self.revision
                    && self.view().is_some_and(|view| view.address == address)
                    && (pending.result.is_none() || self.results.current(pending.result.as_ref()))
                {
                    let sections = self
                        .info
                        .as_ref()
                        .map(|i| i.sections.as_slice())
                        .unwrap_or(&[]);
                    // Errors and malformed output fail closed and are never stored.
                    let code = match PreparedDecompilation::validate(
                        address, text, mappings, semantics, sections,
                    ) {
                        Ok(code) => code,
                        Err(DecompilationError::Oversized) => {
                            self.stop_worker();
                            self.clear_decompilation();
                            self.pending_listing_scroll = None;
                            self.status =
                                "Decompiler response exceeded the 2 MiB limit; analysis worker stopped"
                                    .into();
                            return;
                        }
                        Err(DecompilationError::Mappings(error)) => {
                            self.stop_worker();
                            self.clear_decompilation();
                            self.status = format!("Invalid decompiler source mappings: {error}");
                            return;
                        }
                    };
                    self.result_revision = self.result_revision.wrapping_add(1);
                    let code = self.results.admit_decompilation(
                        pending.result.as_ref(),
                        code,
                        ResultOrigin::Computed,
                        Some(address),
                    );
                    self.adopt_decompilation(code, ResultOrigin::Computed);
                }
            }
            (
                request @ Request::Decompile { .. },
                response @ Response::PreparedDecompile { .. },
            ) => {
                let pending = Pending {
                    id: pending.id,
                    request,
                    started: pending.started,
                    selection: pending.selection,
                    revision: pending.revision,
                    byte_origin: pending.byte_origin,
                    bytes: pending.bytes,
                    result: pending.result,
                };
                self.receive_prepared(pending, response, context);
            }
            (Request::SyncFunctions { .. }, Response::FunctionsSynced) => {}
            (Request::SyncTypes { .. }, reply @ Response::TypesSynced { .. }) => {
                let Some(replay) = self.signature_replay.as_mut().filter(|r| {
                    !r.sent
                        && r.generation == self.generation
                        && r.revision == self.revision
                        && r.epoch == self.worker_epoch
                }) else {
                    self.stop_worker();
                    self.status = "Stale project type acknowledgement. Reopen the binary.".into();
                    return;
                };
                match replay
                    .types
                    .as_mut()
                    .ok_or_else(|| "Unexpected type acknowledgement".to_owned())
                    .and_then(|types| types.accept(reply))
                {
                    Err(message) => {
                        self.stop_worker();
                        self.status = message;
                        return;
                    }
                    Ok(Some(warnings)) => {
                        replay.types = None;
                        if let Some(manager) = self.type_manager.as_mut() {
                            manager.warnings.clone_from(&warnings);
                        }
                        self.type_warnings = warnings;
                        if replay.signatures.is_empty() && self.signature_change.is_none() {
                            self.signature_replay = None;
                            self.signature_unapplied.clear();
                        }
                        self.status = self
                            .type_warnings
                            .first()
                            .cloned()
                            .unwrap_or_else(|| "Project types loaded".into());
                    }
                    Ok(None) => {}
                }
            }
            (
                Request::SyncSignatures {
                    binary_sha256: expected_binary,
                    context: expected_context,
                    signatures,
                },
                Response::SignaturesSynced {
                    binary_sha256,
                    context: actual_context,
                    unapplied,
                },
            ) => {
                let valid = expected_binary == binary_sha256
                    && expected_context == actual_context
                    && actual_context == signatures::state_digest(&signatures)
                    && self
                        .info
                        .as_ref()
                        .is_some_and(|info| info.sha256 == binary_sha256)
                    && self.signature_replay.as_ref().is_some_and(|replay| {
                        replay.sent
                            && replay.types.is_none()
                            && replay.context == actual_context
                            && replay.generation == self.generation
                            && replay.revision == self.revision
                            && replay.epoch == self.worker_epoch
                    })
                    && signatures::valid_statuses(&signatures, &unapplied);
                if !valid {
                    self.stop_worker();
                    self.status = "Signature acknowledgement was stale or incompatible; saved signatures were retained".into();
                    return;
                }
                let committed_edit = self.signature_change.is_some();
                if let Some(change) = self.signature_change.take() {
                    // Undo restores the exact saved record even when the current
                    // engine cannot apply it. New edits still require application.
                    let restores_saved_signature = change
                        .undone
                        .as_ref()
                        .and_then(|edit| edit.signature.as_ref())
                        .is_some_and(|(function, before)| {
                            *function == change.function
                                && before.as_ref()
                                    == signatures.iter().find(|s| s.function == *function)
                        });
                    if change.generation != self.generation
                        || change.revision != self.revision
                        || change.selection != self.selection_generation
                        || change.epoch != self.worker_epoch
                        || change.signatures != signatures
                        || !restores_saved_signature
                            && unapplied.iter().any(|s| s.function == change.function)
                    {
                        if let Some(edit) = change.undone {
                            self.restore_source(edit);
                        }
                        self.stop_worker();
                        self.signature_recovery = Some(
                            self.signature_restore_pc
                                .map_or(change.function, |(function, _)| function),
                        );
                        let reason = unapplied
                            .iter()
                            .find(|s| s.function == change.function)
                            .map_or("the replay could not confirm the edited function", |s| {
                                s.reason.as_str()
                            });
                        self.signature_error =
                            Some(format!("Signature change was not committed: {reason}"));
                        self.status = self.signature_error.clone().unwrap_or_default();
                        return;
                    }
                    let refresh = self.pending_type_refresh;
                    self.invalidate_signature_analysis();
                    self.pending_type_refresh = refresh;
                    self.result_revision = self.result_revision.wrapping_add(1);
                    if let Some(session) = &mut self.session {
                        session.signatures = change.signatures;
                        session.upgrade_version();
                        // Only an acknowledged state becomes the result context.
                        self.results.signatures_committed(&session.signatures);
                    }
                    let inverse = Edit {
                        address: change.function,
                        signature: Some((change.function, change.before)),
                        ..Default::default()
                    };
                    if let Some(source) = change.undone {
                        self.record_inverse(inverse, source.from_redo);
                    } else {
                        self.record_edit(inverse);
                    }
                    self.revision = self.revision.wrapping_add(1);
                }
                self.signature_unapplied = unapplied;
                self.signature_replay = None;
                if committed_edit {
                    self.signature_error = None;
                }
                self.status = if self.signature_unapplied.is_empty() {
                    "Function signature state applied".into()
                } else {
                    "Saved signatures retained; incompatible signatures are not applied".into()
                };
            }
            (
                Request::DiscoverBatch {
                    binding,
                    inventory_base,
                    ..
                },
                Response::DiscoveryBatch { batch },
            ) => {
                if batch.binding != binding
                    || binding.generation != self.generation
                    || binding.epoch != self.worker_epoch
                {
                    self.stop_worker();
                    self.status = "Stale discovery reply rejected".into();
                    return;
                }
                if self
                    .discovery
                    .as_ref()
                    .is_some_and(|state| state.targeted())
                    && !self.listing_refresh_current()
                {
                    return;
                }
                let Some(state) = self.discovery.take() else {
                    self.stop_worker();
                    self.status = "Unexpected discovery batch".into();
                    return;
                };
                let Some(info) = &self.info else { return };
                // Evidence depends on immutable bytes, not selection or renamed
                // display labels. The batch must echo the revision it was sent
                // with; current annotations are applied after atomic adoption.
                let validation = info_without_functions(info);
                let generation = self.generation;
                let base = self.worker_inventory.clone();
                let (sender, receiver) = mpsc::sync_channel(1);
                self.discovery_job = Some(receiver);
                let context = context.clone();
                let scheduled = crate::performance::span("parent_adoption_schedule");
                let trace_id = pending.id;
                std::thread::spawn(move || {
                    scheduled.finish(0);
                    let _trace_context = crate::performance::context(trace_id);
                    let mut state = state;
                    let mut batch = batch;
                    let commit = crate::performance::span("parent_discovery_commit");
                    let committed =
                        state.commit_reply(&validation, base.as_ref(), inventory_base, &mut batch);
                    commit.finish(0);
                    let saved = Arc::new(state.save());
                    let budget_exhausted = matches!(
                        &committed,
                        Ok(crate::discovery::ReplyCommit::PatternBudgetExhausted)
                    );
                    // Only previously committed evidence enters this partial
                    // publication. Its index and saved snapshot share one
                    // accounted owner, including when a save pins the old one.
                    let partial_index = budget_exhausted.then(|| {
                        Arc::new(crate::call_analysis::CallIndex::from_snapshot(
                            saved.clone(),
                        ))
                    });
                    let publication = committed.map(|adopted| {
                        adopted.into_adopted().map(|(inventory, changed)| {
                            let _index = crate::performance::span("parent_reference_index");
                            DiscoveryPublication {
                                functions: changed.then(|| inventory.functions().to_vec()),
                                inventory,
                                truncated: batch.truncated,
                                index: Arc::new(crate::call_analysis::CallIndex::from_snapshot(
                                    saved.clone(),
                                )),
                            }
                        })
                    });
                    let saving = crate::performance::span("parent_discovery_snapshot");
                    saving.finish(0);
                    let _ = sender.send(DiscoveryUpdate {
                        budget_exhausted,
                        partial_index,
                        generation,
                        saved,
                        state,
                        publication,
                    });
                    context.request_repaint();
                });
            }
            (
                Request::Discover,
                Response::Functions {
                    functions,
                    truncated,
                    analysis,
                },
            ) => {
                if pending.selection != self.selection_generation
                    || pending.revision != self.revision
                {
                    return;
                }
                let Some(info) = &self.info else { return };
                if let Err(error) = analysis.validate(info, &functions) {
                    self.stop_worker();
                    self.status = format!("Invalid worker reference analysis: {error}");
                    return;
                }
                self.status = format!(
                    "{} calls · {} · {} function walks · {} decode attempts{}",
                    analysis.references.len(),
                    analysis.data.as_ref().map_or_else(
                        || "data not analyzed".into(),
                        |data| format!(
                            "{} data accesses · {} addresses",
                            data.references.len(),
                            analysis
                                .addresses
                                .as_ref()
                                .map_or(0, |addresses| addresses.references.len())
                        )
                    ),
                    analysis.functions_examined,
                    analysis.decode_attempts,
                    if truncated
                        || analysis.partial
                        || analysis.data.as_ref().is_some_and(|data| data.partial)
                        || analysis
                            .addresses
                            .as_ref()
                            .is_some_and(|addresses| addresses.partial)
                    {
                        " · partial coverage"
                    } else {
                        " · direct references analyzed"
                    }
                );
                self.set_call_index(Some(Arc::new(crate::call_analysis::CallIndex::new(
                    analysis,
                ))));
                self.result_revision = self.result_revision.wrapping_add(1);
                self.cached_functions = false;
                self.inventory_synced = false;
                if let Some(info) = &mut self.info {
                    info.functions = functions;
                    info.functions_truncated = truncated;
                }
                self.update_result_inputs(crate::function_results::Invalidation::Inventory);
                self.rebuild_filter();
            }
            (
                Request::Rename {
                    address: expected,
                    name: requested,
                },
                Response::Renamed { address, name },
            ) if address == expected && name == requested => {
                self.applied_names.insert(address, name.clone());
                // The worker may also have re-admitted entries; resend in full.
                self.inventory_synced = false;
                // An older acknowledgement still describes the worker, but
                // must never roll back a newer edit in the project.
                let mut changed = false;
                if pending.revision == self.revision
                    && let Some(info) = &mut self.info
                    && let Ok(index) = info
                        .functions
                        .binary_search_by_key(&address, |function| function.address)
                {
                    let function = &mut info.functions[index];
                    changed = function.name != name;
                    function.name = name;
                }
                // Replaying an existing label on a fresh worker does not
                // change the project inventory. Advancing its revision here
                // would cancel the reference pass for the new function.
                if changed {
                    self.update_result_inputs(crate::function_results::Invalidation::FunctionNames);
                    self.rebuild_filter();
                }
                self.status = "Function renamed".into();
                // Data navigation superseded the displayed function: it is
                // re-resolved when shown again, not reopened over the data.
                if self.queue.is_empty()
                    && self.data_location.is_none()
                    && let Some(current) = self.view().map(|view| view.address)
                {
                    self.reopen_after_rename(current, context);
                }
            }
            (
                request @ (Request::Strings | Request::StringsWithOptions { .. }),
                Response::Strings { strings, truncated },
            ) => {
                self.strings_minimum_used = Some(match request {
                    Request::StringsWithOptions { minimum_length } => minimum_length,
                    _ => MIN_STRING_LENGTH,
                });
                self.result_revision = self.result_revision.wrapping_add(1);
                self.cached_strings = false;
                self.source_epochs.bump_strings();
                self.strings = strings;
                self.strings_truncated = truncated;
                self.strings_scanned = true;
                self.rebuild_string_filter();
                if !self.automatic(AnalysisStep::Strings) {
                    self.tab = Tab::Strings;
                }
                self.status = if truncated {
                    format!(
                        "Showing {} string previews; raise the minimum length and rescan for fewer matches",
                        self.strings.len()
                    )
                } else {
                    format!("String scan complete: {} results", self.strings.len())
                };
                self.finish_auto_run(AnalysisStep::Strings);
            }
            (Request::SymbolNames { cursor }, Response::SymbolNames { page }) => {
                self.receive_symbol_names(cursor, page, context);
            }
            (Request::Linkage { cursor, digest }, Response::Linkage { summary, page }) => {
                self.receive_linkage(cursor, digest, summary, page, context);
            }
            (Request::ClassTables, Response::ClassTables { report }) => {
                self.decompiler_evidence.receive(self.generation, report);
            }
            (Request::SearchMemory { binding, .. }, Response::MemorySearch(page)) => {
                self.receive_memory_page(binding, page);
            }
            (request @ Request::Listing { .. }, Response::Listing { binding, outcomes }) => {
                self.receive_listing(&request, pending.result.as_ref(), binding, outcomes);
            }
            (Request::Crypto, Response::Crypto { matches, truncated }) => {
                self.result_revision = self.result_revision.wrapping_add(1);
                self.cached_crypto = false;
                self.crypto = matches;
                self.crypto_truncated = truncated;
                if !self.automatic(AnalysisStep::Crypto) {
                    self.tab = Tab::Crypto;
                }
                self.status = if truncated {
                    "FindCrypt result limit reached"
                } else {
                    "Constant scan complete; matches are heuristic evidence"
                }
                .into();
                self.finish_auto_run(AnalysisStep::Crypto);
            }
            _ => {
                self.stop_worker();
                self.status = "Unexpected worker response; worker stopped".into();
            }
        }
        self.dispatch_queued(context);
    }

    fn dispatch_queued(&mut self, context: &egui::Context) {
        if self.signature_replay.is_some() {
            self.pump_signature_replay();
            return;
        }
        // Adopt inventory before renames/navigation, then dispatch the newest
        // byte intent before starting another automatic batch or scan.
        if self.discovery_job.is_some()
            || self.deferred_discovery.is_some()
            || self.results.preparing()
            || self.pending.is_some()
            || self.opening.is_some()
        {
            return;
        }
        if let Some(queued) = self.queue.pop_front() {
            if self.client.is_none() || matches!(queued.request, Request::Discover) {
                self.request_action(queued, context);
            } else {
                self.schedule_action(queued);
            }
        }
        if self.pending.is_some() || self.opening.is_some() || !self.queue.is_empty() {
            return;
        }
        if let Some((request, origin)) = self.discovery_bytes.take() {
            if !self.byte_request_current(&request, origin) {
                self.retire_byte_request(&request, origin);
            } else if self.client.is_some() {
                self.schedule_open_follow(request.into(), origin);
            } else if let Some(path) = self.binary_path.clone() {
                // Open still proves retained identity and hash before this
                // original consumer/context is allowed to receive anything.
                let continue_discovery = self.discovery_running;
                self.start_open_at(path, true, Some(request.into()), origin, context);
                self.resume_discovery_on_reopen(continue_discovery);
            } else {
                self.fail_byte_request(
                    &request,
                    origin,
                    "No binary is available. Reopen it, then Retry.",
                );
            }
        }
    }

    /// Structural bounds for every reply before adoption clones, sorts, or
    /// indexes it. Request-specific checks remain at each adoption site.
    fn validate_reply(&self, response: &Response) -> Result<(), String> {
        use crate::project::{validate_crypto, validate_info, validate_strings, validate_view};
        let ranges = || {
            let info = self.info.as_ref().ok_or("No binary is open")?;
            crate::selection::MappedRanges::new(&info.sections)
        };
        match response {
            Response::Inspected { .. } => Err("Unexpected format inspection reply".into()),
            Response::Opened {
                info,
                macho_legacy,
                debug,
                ..
            } => {
                validate_info(info, MAX_FUNCTION_NAME_BYTES, true)?;
                if let Some(debug) = debug {
                    debug.validate_for(info)?;
                }
                if let Some(legacy) = macho_legacy {
                    crate::project::validate_macho_legacy(info, legacy)?;
                }
                Ok(())
            }
            Response::Graph { view } => {
                validate_view(
                    view,
                    &ranges()?,
                    self.info.as_ref().ok_or("No binary is open")?,
                )?;
                self.definitions.validate_live_view(view, &self.manual_code)
            }
            Response::Decompiled {
                address, mappings, ..
            }
            | Response::PreparedDecompile {
                address, mappings, ..
            } => self.definitions.validate_mappings(*address, mappings),
            Response::Functions {
                functions,
                analysis,
                ..
            } => {
                self.definitions.validate_inventory(functions)?;
                self.definitions.validate_evidence(analysis)
            }
            Response::Strings { strings, .. } => {
                validate_strings(strings, MAX_STRING_RESULTS, &ranges()?)
            }
            Response::Crypto { matches, .. } => validate_crypto(matches, &ranges()?),
            Response::ClassTables { report } => {
                report.validate(self.info.as_ref().ok_or("No binary is open")?)
            }
            Response::Listing { outcomes, .. } => {
                let info = self.info.as_ref().ok_or("No binary is open")?;
                let mapped = ranges()?;
                for outcome in outcomes {
                    if !self.definitions.allows_entry(outcome.entry)
                        || !crate::call_analysis::code_address(info, outcome.entry)
                    {
                        return Err("Listing entry is not executable file-backed code".into());
                    }
                    if let Some(view) = &outcome.view {
                        validate_view(view, &mapped, info)?;
                        self.definitions
                            .validate_live_view(view, &self.manual_code)?;
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Names or labels changed: drop cached search keys and refilter.
    fn rebuild_filter(&mut self) {
        self.source_epochs.bump_inventory();
        self.filter_keys.clear();
        self.restart_filter();
    }

    /// The query changed; cached keys remain valid.
    fn restart_filter(&mut self) {
        let query = self.function_filter.to_lowercase();
        self.table_sorts.function_rows = self.table_sorts.function_rows.wrapping_add(1);
        // A longer substring cannot introduce a new match. Refine a small
        // completed result in place, bounded by one normal work quantum.
        // Inventory replacement and label edits invalidate this shortcut.
        if self.filter_cursor.is_none()
            && !self.filter_query.is_empty()
            && query.starts_with(&self.filter_query)
            && !self.filter_keys.is_empty()
            && self.filter_keys_revision == (self.revision, self.symbol_revision)
            && self.filtered_functions.len() <= function_filter::QUANTUM
            && let Some(info) = &self.info
            && self.filter_keys.len() == info.functions.len()
        {
            let matcher = function_filter::Matcher::new(&query);
            self.filtered_functions.retain(|&index| {
                matcher.matches(&self.filter_keys[index], info.functions[index].address)
            });
            self.filter_query = query;
            return;
        }
        self.filter_query = query;
        self.filtered_functions.clear();
        self.filter_cursor = Some(0);
        self.step_filter(FILTER_FRAME_BUDGET);
    }

    /// Advances the function filter within `budget`; returns whether it is done.
    /// Inventories can hold 262,144 entries, so large filters span frames
    /// instead of blocking input. Keys are lowercased once per name revision.
    fn step_filter(&mut self, budget: Duration) -> bool {
        // Annotation edits, undo and adopted symbol names change effective labels.
        let revision = (self.revision, self.symbol_revision);
        if self.filter_keys_revision != revision {
            self.filter_keys_revision = revision;
            self.filter_keys.clear();
            self.filtered_functions.clear();
            self.table_sorts.function_rows = self.table_sorts.function_rows.wrapping_add(1);
            self.filter_cursor = Some(0);
        }
        let Some(mut index) = self.filter_cursor else {
            return true;
        };
        let Some(info) = &self.info else {
            self.filter_cursor = None;
            return true;
        };
        let functions = &info.functions;
        if self.filter_query.is_empty() {
            self.filtered_functions.extend(index..functions.len());
            self.filter_cursor = None;
            return true;
        }
        let matcher = function_filter::Matcher::new(&self.filter_query);
        let started = Instant::now();
        while index < functions.len() {
            let function = &functions[index];
            if index == self.filter_keys.len() {
                let symbols = self
                    .symbol_names
                    .as_ref()
                    .filter(|(generation, _)| *generation == self.generation)
                    .map(|(_, names)| names.as_ref());
                let (label, raw) = function_display(self.session.as_ref(), symbols, function);
                // A query cannot contain NUL, so it never spans both names.
                let mut key = label.to_lowercase();
                if let Some(raw) = raw {
                    key.push('\0');
                    key.push_str(&raw.to_lowercase());
                }
                if let Some(pdb) = self.pdb_name(function.address) {
                    key.push('\0');
                    key.push_str(&pdb.to_lowercase());
                }
                self.filter_keys.push(key);
            }
            if matcher.matches(&self.filter_keys[index], function.address) {
                self.filtered_functions.push(index);
            }
            index += 1;
            if index.is_multiple_of(function_filter::QUANTUM) && started.elapsed() >= budget {
                self.filter_cursor = Some(index);
                return false;
            }
        }
        self.filter_cursor = None;
        true
    }

    fn should_auto_decompile(&self) -> bool {
        self.auto_decompile
            && !self
                .info
                .as_ref()
                .is_some_and(crate::packing::has_upx_warning)
    }

    fn wants_decompilation(&self, address: u64) -> bool {
        self.should_auto_decompile()
            || self.pending_type_refresh == Some(address)
            || self
                .decompiler_tabs
                .requested(address, self.selection_generation)
    }

    fn string_request(&self) -> Request {
        Request::StringsWithOptions {
            minimum_length: self
                .string_minimum
                .clamp(MIN_STRING_LENGTH, MAX_STRING_MINIMUM),
        }
    }

    fn rebuild_string_filter(&mut self) {
        self.table_sorts.string_rows = self.table_sorts.string_rows.wrapping_add(1);
        let filter = self.string_filter.to_lowercase();
        self.filtered_strings = self
            .strings
            .iter()
            .enumerate()
            .filter(|(_, string)| filter.is_empty() || string.text.to_lowercase().contains(&filter))
            .map(|(index, _)| index)
            .collect();
    }

    /// Comments, labels and local names do not change the project types or
    /// committed signatures being installed on a fresh worker. Keep that
    /// transfer alive while still invalidating requests for rendered results.
    /// Never revive a stale transfer or rebase a pending signature edit.
    fn annotation_edited(&mut self) {
        let previous = self.revision;
        self.revision = previous.wrapping_add(1);
        if self.signature_change.is_none()
            && let Some(replay) = &mut self.signature_replay
            && replay.generation == self.generation
            && replay.epoch == self.worker_epoch
            && replay.revision == previous
        {
            replay.revision = self.revision;
        }
    }

    /// The project owns the effective name. A worker can be stopped at any
    /// point after this edit, including before its Rename request is sent.
    fn commit_function_name(&mut self, address: u64, name: &str) {
        if let Some(info) = &mut self.info
            && let Ok(index) = info.functions.binary_search_by_key(&address, |f| f.address)
        {
            info.functions[index].name = name.to_owned();
        }
        self.inventory_synced = false;
        if self.discovery_job.is_some()
            || self.deferred_discovery.is_some()
            || self
                .pending
                .as_ref()
                .is_some_and(|p| matches!(p.request, Request::DiscoverBatch { .. }))
        {
            self.discovery_renames.insert(address);
        }
        self.queue
            .retain(|q| !matches!(q.request, Request::Rename { address: a, .. } if a == address));
        self.update_result_inputs(crate::function_results::Invalidation::FunctionNames);
        self.result_revision = self.result_revision.wrapping_add(1);
        self.rebuild_filter();
    }

    fn edit_annotation(&mut self, address: u64, annotation: Annotation) {
        let Some(session) = &mut self.session else {
            return;
        };
        if session.annotations.get(&address) == Some(&annotation) {
            return;
        }
        let old_label = session
            .annotations
            .get(&address)
            .map(|a| a.label.as_str())
            .unwrap_or("");
        let function_name = self
            .info
            .as_ref()
            .and_then(|info| function_at(&info.functions, address))
            .map(|function| function.name.clone());
        let rename = (!annotation.label.is_empty()
            && old_label != annotation.label
            && function_name.is_some())
        .then(|| annotation.label.clone());
        let before = session.annotations.insert(address, annotation);
        self.record_edit(Edit {
            address,
            before,
            function_name,
            ..Default::default()
        });
        self.annotation_edited();
        if let Some(name) = rename {
            self.commit_function_name(address, &name);
        }
        self.program_evidence_annotation(address);
    }

    fn dialog_directory(&self) -> Option<PathBuf> {
        self.project_path
            .as_ref()
            .or(self.session_path.as_ref())
            .and_then(|path| path.parent())
            .or_else(|| self.binary_path.as_ref().and_then(|path| path.parent()))
            .map(std::path::Path::to_path_buf)
    }

    /// The exact selected listing address, never a Hex span: while Hex is
    /// shown, the selection it departed from. Only a file-backed address is
    /// kept; a reopen proves whether it is code before opening anything.
    fn project_selection(&self) -> Option<u64> {
        let info = self.info.as_ref()?;
        self.selected
            .filter(|_| self.data_location.is_none())
            .or(self.code_selection)
            .filter(|&address| {
                file_backed(info, address) || self.types.store().memory_at(address).is_some()
            })
            .or_else(|| self.view().map(|view| view.address))
            .or_else(|| start_address(info))
    }

    fn save_project(&mut self, save_as: bool, context: &egui::Context) {
        let (Some(info), Some(session), Some(protection)) = (
            self.info.clone(),
            self.session.clone(),
            self.binary_protection.clone(),
        ) else {
            return;
        };
        // The displayed function and a pinned snapshot share the save job lifetime.
        let function_snapshot = self.results.snapshot();
        let displayed_code = self.code.clone();
        let view = self
            .view()
            .map(|view| crate::project::persistable_view(view, &info.sections));
        let mut data = ProjectData {
            definitions: self.definitions.clone(),
            types: self.types.clone(),
            debug_source: self.debug_source.clone(),
            debug_state: self.debug_state.clone(),
            use_debug_info: self.use_debug_info,
            debug_skip: self.debug_skip.clone(),
            info,
            session,
            view,
            decompiled: None,
            mappings: Vec::new(),
            semantics: SemanticInfo::default(),
            strings: self.strings.clone(),
            strings_truncated: self.strings_truncated,
            crypto: self.crypto.clone(),
            crypto_truncated: self.crypto_truncated,
            selected_address: self.project_selection(),
            discovery: self.discovery_saved.clone(),
            function_results: Vec::new(),
        };
        let generation = self.generation;
        let revision = self.revision;
        let result_revision = self.result_revision;
        let previous = (!save_as).then(|| self.project_path.clone()).flatten();
        let writer = self.project_writer.clone();
        let embedded = self.embed_binary;
        let mut additional = self.other_tab_guards();
        additional.path(self.session_path.as_ref());
        let sender = self.file_dialogs.sender();
        let initial_dir = self.dialog_directory();
        self.file_task(context, move || {
            if let Some(code) = displayed_code {
                data.decompiled = (!code.text().is_empty()).then(|| code.text().to_owned());
                data.mappings = code.mappings().to_vec();
                data.semantics = code.semantics().clone();
            }
            data.function_results = crate::project::SavedFunction::capture(
                function_snapshot,
                data.view.as_ref().map(|view| view.address),
                &data.info.sections,
            );
            let path = previous
                .or_else(|| request_file(&sender, FileDialogKind::SaveProject, initial_dir));
            let result = path
                .map(|path| {
                    writer
                        .save_with_guards(
                            &data,
                            &path,
                            &protection,
                            embedded,
                            &additional.resolve()?,
                        )
                        .map(|_| path)
                })
                .transpose();
            FileEvent::ProjectSaved {
                generation,
                revision,
                result_revision,
                embedded,
                result,
            }
        });
    }

    /// Queues listing and base geometry preparation for an accepted view.
    /// `held` counts continuation data retained with the job.
    fn prepare_graph(
        &mut self,
        view: FunctionView,
        continuation: graph_preparation::Continuation,
        held: usize,
        context: &egui::Context,
    ) {
        let address = view.address;
        let bytes = PreparedGraph::estimated_bytes(&view).saturating_add(held);
        let Some(charge) = self.results.reserve_transient(bytes, &[address]) else {
            self.graph_preparation.cancel();
            self.status = "Graph presentation exceeds the memory budget".into();
            return;
        };
        if let Err(error) = self.graph_preparation.submit(
            graph_preparation::Work::Base(view),
            continuation,
            Some(charge),
            context,
        ) {
            self.status = error;
        }
    }

    /// Adopts finished presentation work still bound to the current state.
    fn poll_graph_preparation(&mut self, context: &egui::Context) {
        use graph_preparation::{Continuation, Output};
        let Some((continuation, output, charge)) = self.graph_preparation.poll() else {
            return;
        };
        // Recheck context before either publishing output or reporting a job
        // failure. A superseded job must not even replace the current status.
        let current = match &continuation {
            Continuation::Live {
                generation,
                selection,
                revision,
                result,
                ..
            } => {
                *generation == self.generation
                    && *selection == self.selection_generation
                    && *revision == self.revision
                    && result
                        .as_ref()
                        .is_none_or(|_| self.results.current(result.as_ref()))
            }
            Continuation::Saved(restore) => {
                restore.generation == self.generation
                    && restore.selection == self.selection_generation
            }
            Continuation::Annotation(key) => self.annotation_key().as_ref() == Some(key),
        };
        if !current {
            // The selected function may still be waiting for its first graph.
            // An inventory/name/comment change invalidates the reply binding,
            // but must not abandon that selection with nothing to display.
            if let Continuation::Live {
                generation,
                selection,
                address,
                refresh,
                ..
            } = continuation
                && generation == self.generation
                && selection == self.selection_generation
                && self.graph.is_none()
            {
                let queued = self.queue.iter().any(|queued| {
                    matches!(queued.request, Request::Graph { address: target } if target == address)
                });
                let in_flight = self.pending.as_ref().is_some_and(|pending| {
                    matches!(pending.request, Request::Graph { address: target } if target == address)
                        && pending.selection == self.selection_generation
                        && pending.revision == self.revision
                        && pending.result.as_ref().is_none_or(|_| self.results.current(pending.result.as_ref()))
                });
                if !queued && !in_flight {
                    // The normal dispatcher waits for result-input preparation
                    // and any in-flight maintenance before binding this request.
                    if self.queue.len() >= HISTORY_LIMIT {
                        self.queue.pop_back();
                    }
                    self.queue.push_front(Queued {
                        request: Request::Graph { address },
                        intent: if refresh {
                            ScheduledAction::Refresh
                        } else {
                            ScheduledAction::Ordinary
                        },
                    });
                }
            }
            return;
        }
        match (continuation, output) {
            (
                Continuation::Live {
                    result,
                    address,
                    refresh,
                    ..
                },
                Output::Base(graph),
            ) => {
                drop(charge);
                self.result_revision = self.result_revision.wrapping_add(1);
                let graph = self.results.admit_graph(
                    result.as_ref(),
                    graph,
                    ResultOrigin::Computed,
                    Some(address),
                );
                self.adopt_graph(graph, ResultOrigin::Computed);
                self.load_decompilation(address, refresh);
            }
            (Continuation::Saved(restore), Output::Base(graph)) => {
                drop(charge);
                self.finish_restore(graph, *restore, context);
            }
            (Continuation::Annotation(key), Output::Annotated(geometry)) => {
                let Some(charge) = charge else {
                    return;
                };
                let bytes = geometry.retained_bytes().unwrap_or(usize::MAX);
                let extra = bytes.saturating_sub(charge.capacity());
                let protect = self.graph.as_ref().map(|graph| graph.address());
                if extra > 0
                    && !self
                        .results
                        .grow_transient(&charge, extra, protect.as_slice())
                {
                    if let Some(canvas) = &mut self.canvas {
                        canvas.show_base(key.revisions(), false);
                    }
                    self.status = "Graph annotations exceed the memory budget".into();
                    return;
                }
                if let Some(canvas) = &mut self.canvas
                    && canvas.adopt_annotation(key.revisions(), geometry)
                {
                    self.graph_preparation.set_adopted_charge(Some(charge));
                }
            }
            (continuation, Output::Failed) => {
                if let Continuation::Annotation(key) = continuation
                    && let Some(canvas) = &mut self.canvas
                {
                    canvas.show_base(key.revisions(), false);
                }
                self.status = "Graph presentation failed".into();
            }
            _ => {}
        }
    }

    /// The saved graph, selection and decompilation of a restored project.
    fn finish_restore(
        &mut self,
        graph: PreparedGraph,
        restore: graph_preparation::SavedRestore,
        context: &egui::Context,
    ) {
        let address = graph.address();
        // Saved results enter the store with their provenance, so the
        // marker stays visible on revisits until each is recomputed.
        let binding = restore.binding;
        let graph =
            self.results
                .admit_graph(binding.as_ref(), graph, ResultOrigin::Saved, Some(address));
        self.adopt_graph(graph, ResultOrigin::Saved);
        self.history.push(crate::linkage_ui::Place::Code(address));
        self.history_index = 0;
        self.program.cursor = None;
        self.selected = restore.selected;
        self.address = format!("{:x}", restore.selected.unwrap_or(address));
        if let Some(pc) = restore.selected {
            self.pending_listing_scroll = self.listing().position(pc);
            if self.pending_listing_scroll.is_some()
                && let Some(canvas) = &mut self.canvas
            {
                // This survives annotation preparation and is consumed only
                // when the graph is shown with its final rows.
                canvas.reveal_instruction(pc);
            }
        }
        let sections = self
            .info
            .as_ref()
            .map(|info| info.sections.as_slice())
            .unwrap_or(&[]);
        let code = restore.decompiled.and_then(|text| {
            PreparedDecompilation::validate(
                address,
                text,
                restore.mappings,
                restore.semantics,
                sections,
            )
            .ok()
        });
        if let Some(code) = code {
            let code = self.results.admit_decompilation(
                binding.as_ref(),
                code,
                ResultOrigin::Saved,
                Some(address),
            );
            self.adopt_decompilation(code, ResultOrigin::Saved);
        } else if self.should_auto_decompile() && self.queue.len() < HISTORY_LIMIT {
            self.queue.push_front(Request::Decompile { address }.into());
        }
        self.saved_result_revision = self.result_revision;
        self.status = "Project opened · saved analysis".into();
        // The saved row supersedes the entry's own listing scroll.
        if let Some(address) = restore.listing
            && self.land_in_listing(address, 1, None, false, context)
        {
            self.pending_listing_scroll = None;
        }
    }

    /// Waits for presentation work and adopts it, as a later frame would.
    #[cfg(test)]
    fn settle_graph(&mut self) {
        self.graph_preparation.settle();
        self.poll_graph_preparation(&egui::Context::default());
    }

    /// The displayed graph and the revisions its comment rows depend on.
    fn annotation_key(&self) -> Option<graph_preparation::AnnotationKey> {
        Some(graph_preparation::AnnotationKey {
            generation: self.generation,
            selection: self.selection_generation,
            revision: self.revision,
            symbol_revision: self.symbol_revision,
            graph: Arc::downgrade(self.graph.as_ref()?),
        })
    }

    /// Requests comment and call-name geometry for the displayed graph when
    /// its revisions changed. Only the graph's own PCs are snapshotted, as
    /// bounded row prefixes.
    fn request_graph_annotations(&mut self, context: &egui::Context) {
        use graph_preparation::{Continuation, Work};
        let (Some(key), Some(graph)) = (self.annotation_key(), self.graph.clone()) else {
            return;
        };
        let Some(canvas) = &mut self.canvas else {
            return;
        };
        let revisions = key.revisions();
        let awaited = self.graph_preparation.awaits(
            |continuation| matches!(continuation, Continuation::Annotation(k) if *k == key),
        );
        if canvas.annotation() == Some(revisions) && (!canvas.awaiting() || awaited) {
            return;
        }
        let comments: BTreeMap<_, _> = graph
            .listing()
            .iter()
            .filter_map(|instruction| {
                let comment = self.annotation_browser.comments.get(&instruction.address)?;
                Some((instruction.address, crate::graph::row_prefix(comment)))
            })
            .collect();
        let symbols = self
            .symbol_names
            .as_ref()
            .filter(|(generation, _)| *generation == self.generation)
            .map(|(_, names)| names.as_ref());
        let call_names: BTreeMap<_, _> = graph
            .view()
            .calls
            .iter()
            .filter_map(|call| {
                let function =
                    function_at(&self.info.as_ref()?.functions, call.navigation_target()?)?;
                let name = function_display(self.session.as_ref(), symbols, function).0;
                let mut label = crate::graph::row_prefix(name);
                if call.inferred.is_some() {
                    label.insert_str(0, "? ");
                }
                Some((call.address, label))
            })
            .collect();
        if comments.is_empty() && call_names.is_empty() {
            canvas.show_base(revisions, false);
            self.graph_preparation.set_adopted_charge(None);
            return;
        }
        let held = comments
            .values()
            .chain(call_names.values())
            .map(|text| text.capacity() + size_of::<(u64, String)>() * 2)
            .sum::<usize>();
        let bytes = crate::graph::GraphGeometry::estimated_bytes(graph.view(), comments.len())
            .saturating_add(held);
        canvas.show_base(revisions, true);
        self.graph_preparation.set_adopted_charge(None);
        let address = graph.address();
        let Some(charge) = self.results.reserve_transient(bytes, &[address]) else {
            canvas.show_base(revisions, false);
            self.graph_preparation.cancel();
            self.status = "Graph annotations exceed the memory budget".into();
            return;
        };
        let work = Work::Annotated {
            graph,
            comments,
            call_names,
        };
        if let Err(error) = self.graph_preparation.submit(
            work,
            Continuation::Annotation(key),
            Some(charge),
            context,
        ) {
            if let Some(canvas) = &mut self.canvas {
                canvas.show_base(revisions, false);
            }
            self.status = error;
        }
    }

    fn restore_project(&mut self, project: ProjectOpen, context: &egui::Context) {
        let ProjectOpen {
            project,
            project_writer,
            project_path,
            discovery_index,
            function_results,
            ..
        } = project;
        let LoadedProject {
            data,
            binary,
            cache_compatible,
            displayed_entry,
            ..
        } = project;
        // Projects persist a Listing location, so reveal it even if the previous
        // binary was closed while Hex or another analysis tab was active.
        self.tab = Tab::Listing;
        self.embed_binary = binary.is_some();
        self.project_index.embedded = binary.is_some();
        self.project_binary = binary;
        self.project_writer = project_writer;
        self.project_path = Some(project_path);
        self.cached_strings = cache_compatible && !data.strings.is_empty();
        self.cached_crypto = cache_compatible && !data.crypto.is_empty();
        self.source_epochs.bump_strings();
        self.strings = data.strings;
        self.strings_truncated = data.strings_truncated;
        self.strings_scanned = self.cached_strings || data.strings_truncated;
        self.crypto = data.crypto;
        self.crypto_truncated = data.crypto_truncated;
        self.rebuild_string_filter();
        if let Some(saved) = data.discovery {
            if let Some(index) = discovery_index
                && self.results.retain_discovery(&index, &[])
            {
                self.set_call_index(Some(index));
            }
            self.discovery_summary = Some(discovery_summary(
                "Saved discovery",
                saved.report.functions_examined,
                saved.remaining(),
                saved.batches,
                saved.report.failed_functions,
                saved.report.partial,
                "",
            ));
            self.saved_references = true;
            self.discovery_saved = Some(saved);
        }
        if cache_compatible {
            for saved in function_results.into_iter().rev() {
                let address = saved.graph.address();
                let binding = self
                    .results
                    .binding(address, self.local_override_state(address));
                self.results
                    .admit_graph(binding.as_ref(), saved.graph, ResultOrigin::Saved, None);
                if let Some(code) = saved.code {
                    self.results.admit_decompilation(
                        binding.as_ref(),
                        code,
                        ResultOrigin::Saved,
                        None,
                    );
                }
            }
        }
        self.restore_place(
            data.selected_address,
            displayed_entry,
            project_restore::SavedResults {
                view: data.view,
                decompiled: data.decompiled,
                mappings: data.mappings,
                semantics: data.semantics,
            },
            cache_compatible,
            context,
        );
    }

    fn open_project(&mut self, project_path: PathBuf, context: &egui::Context) {
        let generation = self.generation;
        let revision = self.revision;
        let sender = self.file_dialogs.sender();
        // Only the user-selected project's directory is used. A source hint in
        // an untrusted project must never cause implicit network/file access.
        let initial_dir = project_path.parent().map(std::path::Path::to_path_buf);
        self.file_task(context, move || {
            let result = (|| {
                let (mut project, project_writer) =
                    crate::project::ProjectWriter::load(&project_path)?;
                let binary_path = if let Some(binary) = &project.binary {
                    binary.path().to_owned()
                } else {
                    let Some(path) =
                        request_file(&sender, FileDialogKind::LocateProjectBinary, initial_dir)
                    else {
                        return Ok(None);
                    };
                    BinaryProtection::open(&path)?.verify_sha256(&project.data.info.sha256)?;
                    path
                };
                let discovery_index = project.data.discovery.as_ref().map(|saved| {
                    Arc::new(crate::call_analysis::CallIndex::from_snapshot(
                        saved.clone(),
                    ))
                });
                let cached_listing = project.data.cached_listing()?;
                let function_results = crate::project::prepare_functions(&mut project.data);
                Ok(Some(Box::new(ProjectOpen {
                    project_writer,
                    function_results,
                    cached_listing,
                    project,
                    project_path,
                    binary_path,
                    discovery_index,
                })))
            })();
            FileEvent::ProjectLoaded {
                generation,
                revision,
                result,
            }
        });
    }

    fn file_task(
        &mut self,
        context: &egui::Context,
        task: impl FnOnce() -> FileEvent + Send + 'static,
    ) {
        // One file job at a time; a dropped request must still say so.
        if self.file_job.is_some() {
            self.status = FILE_BUSY.into();
            return;
        }
        let (sender, receiver) = mpsc::sync_channel(1);
        let context = context.clone();
        match std::thread::Builder::new()
            .name("desktop-files".into())
            .spawn(move || {
                let _ = sender.send(task());
                context.request_repaint();
            }) {
            Ok(_) => self.file_job = Some(receiver),
            Err(error) => self.status = format!("Cannot start file operation: {error}"),
        }
    }

    fn save_annotations(&mut self, context: &egui::Context) {
        if !self.sidecar_supported() {
            self.status = loader_dialog::PROJECT_REQUIRED.into();
            return;
        }
        let (Some(session), Some(protection)) =
            (self.session.clone(), self.binary_protection.clone())
        else {
            return;
        };
        let generation = self.generation;
        let revision = self.revision;
        let previous = self.session_path.clone();
        let mut additional = self.other_tab_guards();
        additional.path(self.project_path.as_ref());
        additional.binary(None, self.info.as_ref());
        let sender = self.file_dialogs.sender();
        let initial_dir = self.dialog_directory();
        self.file_task(context, move || {
            let path = previous
                .or_else(|| request_file(&sender, FileDialogKind::SaveAnnotations, initial_dir));
            let result = path
                .map(|path| {
                    session
                        .save_with_guards(&path, &protection, &additional.resolve()?)
                        .map(|_| path)
                })
                .transpose();
            FileEvent::Saved {
                generation,
                revision,
                result,
            }
        });
    }

    fn load_annotations(&mut self, context: &egui::Context) {
        if !self.sidecar_supported() {
            self.status = loader_dialog::PROJECT_REQUIRED.into();
            return;
        }
        let Some(session) = &self.session else {
            return;
        };
        let generation = self.generation;
        let revision = self.revision;
        let hash = session.binary_sha256.clone();
        let types = self.types.clone();
        let sections = self
            .info
            .as_ref()
            .map(|info| info.sections.clone())
            .unwrap_or_default();
        let architecture = self
            .info
            .as_ref()
            .map(|info| info.architecture.clone())
            .unwrap_or_default();
        let sender = self.file_dialogs.sender();
        let initial_dir = self.dialog_directory();
        self.file_task(context, move || {
            let path = request_file(&sender, FileDialogKind::OpenAnnotations, initial_dir);
            let result = path
                .map(|path| {
                    let session = Session::load(&path, &hash)?;
                    session.validate_ranges(&sections, &architecture)?;
                    for signature in &session.signatures {
                        signature.check_types(&types)?;
                    }
                    Ok((session, path))
                })
                .transpose();
            FileEvent::Loaded {
                generation,
                revision,
                hash,
                result,
            }
        });
    }

    fn poll_files(&mut self, context: &egui::Context) {
        let Some(receiver) = &self.file_job else {
            return;
        };
        let event = match receiver.try_recv() {
            Ok(event) => event,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => {
                self.file_job = None;
                if self.opening.is_some() && self.pending.is_none() {
                    self.abort_worker_start();
                }
                self.intent = self.after_save.take();
                self.status = "File operation stopped unexpectedly".into();
                return;
            }
        };
        self.file_job = None;
        self.apply_file_event(event, context);
    }

    fn apply_file_event(&mut self, event: FileEvent, context: &egui::Context) {
        match event {
            FileEvent::Extension(result) => self.review_extension(result),
            FileEvent::PreferencesSaved(result, change) => self.finish_preferences(result, change),
            FileEvent::TypeTransfer(reply) => self.finish_type_transfer(*reply),
            #[cfg(feature = "capture")]
            FileEvent::FixtureCaptured { key, result } => {
                self.finish_fixture_frame(key, result, context);
            }
            #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
            FileEvent::Trace { binding, result } => {
                if binding == self.trace_binding() {
                    self.live_debugger.history.finish_file(result);
                } else {
                    self.status = "Desktop selection changed during the trace operation".into();
                }
            }
            FileEvent::WorkerStarted { epoch, result } => {
                if epoch != self.worker_epoch || self.opening.is_none() {
                    if let Ok(started) = result {
                        self.workspace.workers.retire(started.0);
                    }
                    return;
                }
                match result {
                    Ok(started) => {
                        let (client, pending) = *started;
                        self.client = Some(client);
                        self.install_pending(pending);
                    }
                    Err(error) => {
                        self.abort_worker_start();
                        self.status = error;
                    }
                }
            }
            FileEvent::DebugChosen {
                generation,
                revision,
                path,
            } => {
                if generation == self.generation
                    && revision == self.revision
                    && self.debug_actions_enabled()
                    && let Some(path) = path
                {
                    self.debug_path = Some(path);
                    self.set_debug_info(true, context);
                }
            }
            FileEvent::LoaderChosen(selection) => {
                self.loader_dialog = selection.map(|dialog| *dialog);
            }
            FileEvent::Chosen(Some(path)) => self.open_program(path, false, context),
            FileEvent::ProjectChosen(Some(path)) => self.open_program(path, true, context),
            FileEvent::Chosen(None) | FileEvent::ProjectChosen(None) => {}
            FileEvent::ProjectLoaded {
                generation,
                revision,
                result,
            } if generation == self.generation && revision == self.revision => match result {
                Ok(Some(project)) => {
                    let path = project.binary_path.clone();
                    self.opening_project = Some(project);
                    self.start_open(path, false, None, context);
                    if self.opening.is_some() {
                        let project = self.opening_project.take().unwrap();
                        if let Some(binary) = &project.project.binary
                            && let Some(client) = &mut self.client
                        {
                            client.retain_source(std::sync::Arc::new(binary.clone()));
                        }
                        self.opening_project = Some(project);
                    }
                }
                Ok(None) => self.status = "Open project cancelled".into(),
                Err(error) => self.status = error,
            },
            FileEvent::ProjectSaved {
                generation,
                revision,
                result_revision,
                embedded,
                result,
            } if generation == self.generation => match result {
                Ok(Some(path)) => {
                    self.project_path = Some(path);
                    self.embed_binary = embedded;
                    self.project_index.embedded = embedded;
                    self.saved_revision = revision;
                    self.saved_result_revision = result_revision;
                    self.status = "Project saved (.grproj)".into();
                    self.finish_save(context);
                }
                Ok(None) => {
                    self.intent = self.after_save.take();
                    self.status = "Save cancelled".into();
                }
                Err(error) => {
                    self.intent = self.after_save.take();
                    self.status = error;
                }
            },
            FileEvent::Saved {
                generation,
                revision,
                result,
            } if generation == self.generation => match result {
                Ok(Some(path)) => {
                    self.session_path = Some(path);
                    // A JSON sidecar cannot persist project types or listing edits.
                    if self.project_path.is_none()
                        && self.types.pristine()
                        && self.definitions.is_empty()
                    {
                        self.saved_revision = revision;
                    }
                    self.status = "Annotations exported (JSON)".into();
                }
                Ok(None) => {
                    self.intent = self.after_save.take();
                    self.status = "Save cancelled".into();
                }
                Err(error) => {
                    self.intent = self.after_save.take();
                    self.status = error;
                }
            },
            FileEvent::Loaded {
                generation,
                revision,
                hash,
                result,
            } if generation == self.generation
                && self
                    .session
                    .as_ref()
                    .is_some_and(|session| session.binary_sha256 == hash) =>
            {
                if revision != self.revision {
                    self.status = "Annotations changed while the sidecar was loading; loaded notes were not applied".into();
                    return;
                }
                match result {
                    Ok(Some((session, path))) => {
                        let function = self.view().map(|view| view.address);
                        let selected_pc = self.selected;
                        let signature_changed = self.session.as_ref().is_none_or(|old| {
                            signatures::state_digest(&old.signatures)
                                != signatures::state_digest(&session.signatures)
                        });
                        let label_projection = |notes: &Session| {
                            notes
                                .annotations
                                .iter()
                                .filter(|(address, a)| {
                                    !a.label.is_empty()
                                        && self.info.as_ref().is_some_and(|info| {
                                            function_at(&info.functions, **address).is_some()
                                        })
                                })
                                .map(|(&address, a)| (address, a.label.clone()))
                                .collect::<BTreeMap<_, _>>()
                        };
                        let old_names = self
                            .session
                            .as_ref()
                            .map(&label_projection)
                            .unwrap_or_default();
                        let new_names = label_projection(&session);
                        let names_changed = old_names != new_names;
                        self.reset_names.extend(
                            old_names
                                .keys()
                                .filter(|address| !new_names.contains_key(address))
                                .copied(),
                        );
                        let selected_locals_changed = function.is_some_and(|function| {
                            let projection = |session: &Session| {
                                session
                                    .local_renames
                                    .iter()
                                    .filter(|r| r.identity.function == function)
                                    .cloned()
                                    .collect::<Vec<_>>()
                            };
                            self.session
                                .as_ref()
                                .is_none_or(|old| projection(old) != projection(&session))
                        });
                        let locals_changed = self
                            .session
                            .as_ref()
                            .is_none_or(|old| old.local_renames != session.local_renames);
                        self.reconcile_sidecar_history(&session, signature_changed, locals_changed);
                        self.session = Some(session);
                        self.program.evidence.replace_annotations();
                        self.session_path = Some(path);
                        if signature_changed || names_changed {
                            // A different worker inventory or prototype set
                            // requires a fresh replay below.
                            self.revision = self.revision.wrapping_add(1);
                        } else {
                            self.annotation_edited();
                        }
                        if self.project_path.is_none()
                            && self.types.pristine()
                            && self.definitions.is_empty()
                        {
                            self.saved_revision = self.revision;
                        }
                        self.editor_address = None;
                        if names_changed || locals_changed {
                            self.update_result_inputs(if names_changed {
                                crate::function_results::Invalidation::FunctionNames
                            } else {
                                crate::function_results::Invalidation::LocalNames
                            });
                        }
                        if signature_changed {
                            if let Some(session) = &self.session {
                                self.results.signatures_committed(&session.signatures);
                            }
                            self.invalidate_signature_analysis();
                            self.signature_restore_pc = function.zip(selected_pc);
                        }
                        self.status = "Annotations loaded".into();
                        self.rebuild_filter();
                        // A fresh engine also removes names absent from the newly
                        // loaded sidecar; current-function labels are replayed.
                        if (signature_changed || names_changed)
                            && let Some(path) = self.binary_path.clone()
                        {
                            self.clear_decompilation();
                            self.start_open(
                                path,
                                true,
                                function.map(|address| Request::Graph { address }),
                                context,
                            );
                        } else if selected_locals_changed && let Some(function) = function {
                            self.results.refresh_decompilation(
                                function,
                                crate::function_results::Invalidation::LocalNames,
                            );
                            self.clear_decompilation();
                            self.request(Request::Decompile { address: function }, context);
                        }
                    }
                    Ok(None) => {}
                    Err(error) => self.status = error,
                }
            }
            _ => {
                self.status = "Discarded a file result from a previously opened binary".into();
                self.after_save = None;
            }
        }
    }

    fn finish_save(&mut self, context: &egui::Context) {
        if !self.dirty()
            && let Some(intent) = self.after_save.take()
        {
            self.execute_intent(intent, context);
        } else if let Some(intent) = self.after_save.take() {
            self.intent = Some(intent);
        }
    }

    fn analyze_window(&mut self, context: &egui::Context) {
        let Some(prompt) = &self.analyze_prompt else {
            return;
        };
        let Some(info) = self
            .info
            .as_ref()
            .filter(|_| prompt.generation == self.generation)
        else {
            self.analyze_prompt = None;
            return;
        };
        let first_open = prompt.first_open;
        let packed = crate::packing::has_upx_warning(info);
        let name = crop(
            &std::path::Path::new(&info.path)
                .file_name()
                .unwrap_or_default()
                .to_string_lossy(),
            60,
        );
        let options = &mut self.analysis_options;
        let mut analyze = false;
        let mut dismiss = false;
        let modal = egui::Modal::new(egui::Id::unique("auto-analysis")).show(context, |ui| {
            ui.set_width(440.0);
            ui.heading(if first_open {
                "Analyze binary?"
            } else {
                "Auto Analysis"
            });
            ui.label(name);
            ui.add_space(8.0);
            ui.add_enabled(
                !packed,
                egui::Checkbox::new(&mut options.functions, "Function discovery and references"),
            )
            .on_hover_text(
                "Recovers functions from calls, patterns and ELF pointers; indexes references.",
            );
            if packed {
                ui.colored_label(theme::WARNING, "Discovery unavailable · UPX")
                    .on_hover_text("Unpack a separate copy; see status warnings.");
            }
            ui.checkbox(&mut options.strings, "Defined strings");
            ui.add_enabled_ui(options.strings, |ui| {
                ui.horizontal(|ui| {
                    ui.weak("Minimum characters");
                    ui.add(
                        egui::DragValue::new(&mut self.string_minimum)
                            .range(MIN_STRING_LENGTH..=MAX_STRING_MINIMUM)
                            .speed(1),
                    );
                });
            });
            ui.checkbox(&mut options.crypto, "FindCrypt constants")
                .on_hover_text("Heuristic matches for standardized cryptographic constants.");
            ui.add_space(4.0);
            ui.separator();
            ui.horizontal(|ui| {
                let selected = options.functions && !packed || options.strings || options.crypto;
                analyze = ui
                    .add_enabled(selected, egui::Button::new("Analyze"))
                    .on_hover_text("Run in background; cancel from Analysis.")
                    .clicked();
                dismiss = ui
                    .button(if first_open { "Not now" } else { "Cancel" })
                    .clicked();
            });
        });
        // The first Open queued a graph while the function inventory was
        // being digested. Give that job a nonblocking poll after layout so
        // the worker can build the graph while the prompt is painted.
        if first_open {
            self.poll_first_graph(context);
        }
        if analyze {
            self.analyze_prompt = None;
            self.start_auto_analysis();
            self.pump_analysis(context);
        } else if dismiss
            // Check first since ModalResponse consumes Escape. Backdrop
            // clicks and held keys must leave this one-time prompt open.
            || context.input(|input| input.events.iter().any(commands::plain_escape)) && modal.should_close()
        {
            self.analyze_prompt = None;
        }
    }

    fn poll_first_graph(&mut self, context: &egui::Context) {
        if !self.updater.installing()
            && self.client.is_some()
            && self.pending.is_none()
            && self.view().is_none()
            && self
                .queue
                .front()
                .is_some_and(|next| matches!(next.request, Request::Graph { .. }))
            && self.results.poll_inputs()
        {
            self.dispatch_queued(context);
        }
    }

    fn begin_rename(&mut self) {
        if self.decompiler_rename_context && self.selected_local.is_none() {
            self.status =
                "Local rename unsupported: select a verified local-variable token; refresh legacy pseudocode if needed".into();
            return;
        }
        if let Some(index) = self.selected_local
            && self.begin_local_rename(index)
        {
            return;
        }
        if let Some(address) = self.selected {
            self.begin_address_rename(address);
        }
    }

    /// Renames local `index` of the displayed pseudocode; parameters open
    /// the signature editor. False when the pseudocode has no such local.
    fn begin_local_rename(&mut self, index: usize) -> bool {
        let Some(local) = semantics_of(&self.code).locals.get(index) else {
            return false;
        };
        if local.signature_parameter.is_some() {
            self.status = "Parameter names are edited in the function signature".into();
            self.begin_signature_editor();
            return true;
        }
        self.browser_dialog = Some(BrowserDialog {
            kind: BrowserDialogKind::RenameLocal {
                identity: local.identity.clone(),
            },
            text: local.name.clone(),
            error: None,
            focus: true,
            generation: self.generation,
            menu_context: None,
        });
        true
    }

    /// Opens the label or function rename of exactly `address`.
    fn begin_address_rename(&mut self, address: u64) {
        let (Some(info), Some(session)) = (&self.info, &self.session) else {
            return;
        };
        let function = function_at(&info.functions, address);
        let text = session
            .annotations
            .get(&address)
            .map(|note| note.label.clone())
            .filter(|name| !name.is_empty())
            .or_else(|| {
                function.map(|function| {
                    let shown = function_display(Some(session), self.symbols(), function).0;
                    // A display name too long to commit as a label is not offered.
                    if shown.len() <= 256 {
                        shown
                    } else {
                        &function.name
                    }
                    .to_owned()
                })
            })
            .unwrap_or_default();
        self.browser_dialog = Some(BrowserDialog {
            kind: BrowserDialogKind::Rename {
                address,
                function: function.is_some(),
            },
            text,
            error: None,
            focus: true,
            generation: self.generation,
            menu_context: None,
        });
    }

    fn signature_status(&self, entry: u64) -> Option<&SignatureStatus> {
        // Replay admission requires strictly ascending status addresses.
        let i = self
            .signature_unapplied
            .binary_search_by_key(&entry, |s| s.function)
            .ok()?;
        self.signature_unapplied.get(i)
    }

    fn pump_signature_replay(&mut self) {
        if self.pending.is_some() || self.opening.is_some() || self.client.is_none() {
            return;
        }
        let Some(replay) = &self.signature_replay else {
            return;
        };
        if replay.sent {
            return;
        }
        if replay.generation != self.generation
            || replay.revision != self.revision
            || replay.epoch != self.worker_epoch
        {
            self.stop_worker();
            self.status = "Signature replay canceled because the annotation context changed".into();
            return;
        }
        if let Some(addresses) = &mut self.discovery_sync {
            let Some(info) = &self.info else {
                return;
            };
            let functions = next_sync_batch(addresses, &info.functions);
            if !functions.is_empty() {
                self.send_direct(Request::SyncFunctions { functions });
                return;
            }
            self.discovery_sync = None;
        }
        let Some(replay) = &mut self.signature_replay else {
            return;
        };
        if let Some(types) = &replay.types {
            let request = types.request();
            self.send_direct(request);
            return;
        }
        let Some(info) = &self.info else {
            return;
        };
        let request = Request::SyncSignatures {
            binary_sha256: info.sha256.clone(),
            context: replay.context.clone(),
            signatures: replay.signatures.clone(),
        };
        replay.sent = true;
        self.send_direct(request);
    }

    /// Prototypes can change caller types and CFG recovery. Retain only the
    /// immutable byte scans and exact inventory; every engine result is rebuilt.
    fn invalidate_signature_analysis(&mut self) {
        self.forget_listing_refresh();
        self.decision_book = Default::default();
        self.selection_generation = self.selection_generation.wrapping_add(1);
        self.keep_for_signature_restore();
        self.graph = None;
        self.canvas = None;
        self.graph_preparation.cancel();
        self.clear_decompilation();
        self.pending_listing_scroll = None;
        self.comment_rows = CommentRows::default();
        // Explicitly opened functions (also call targets outside the
        // inventory) stay code for the history that still lists them.
        let history = &self.history;
        self.comment_owners
            .retain(|pc, owner| pc == owner && history.iter().any(|place| place.address() == *pc));
        self.cached_graph = false;
        self.saved_analysis = false;
        self.discovery_activity = None;
        self.discovery = None;
        self.discovery_job = None;
        self.deferred_discovery = None;
        self.discovery_saved = None;
        self.discovery_running = false;
        self.discovery_summary = None;
        self.saved_references = false;
        self.set_call_index(None);
        self.reference_focus = None;
        self.undisplayed_call = None;
        self.analysis_plan = None;
        self.signature_editor = None;
        self.signature_unapplied.clear();
    }

    fn stage_signature(
        &mut self,
        function: u64,
        mut replacement: Option<FunctionSignature>,
        mut undone: Option<Edit>,
        context: &egui::Context,
    ) -> Result<(), String> {
        if self.signature_change.is_some() || self.file_job.is_some() || self.opening.is_some() {
            return Err("Wait for the current file or signature operation to finish".into());
        }
        let info = self.info.as_ref().ok_or("Open a binary first")?;
        if function_at(&info.functions, function).is_none() {
            return Err("Choose an exact known function entry".into());
        }
        let session = self.session.as_ref().ok_or("Open a binary first")?;
        if let Some(signature) = &mut replacement {
            if let Some(edit) = &mut undone {
                // Type history is independent. Restore the same referenced
                // IDs against the current definitions, never a stale layout.
                signature.bind_types(&self.types)?;
                if let Some((_, saved)) = &mut edit.signature {
                    *saved = Some(signature.clone());
                }
            } else {
                signature.check_types(&self.types)?;
            }
        }
        let before = session
            .signatures
            .iter()
            .find(|s| s.function == function)
            .cloned();
        if before == replacement {
            if undone.is_some() {
                return Err("The requested signature is already applied".into());
            }
            return Ok(());
        }
        let signatures = signatures::replacing(&session.signatures, function, replacement)?;
        let path = self.binary_path.clone().ok_or("No binary is available")?;
        let restore_function = self.view().map_or(function, |view| view.address);
        let restore_pc = self.selected.map(|pc| (restore_function, pc));
        let manual_refresh = self.code.is_some() && !self.auto_decompile;
        self.stop_worker();
        self.signature_recovery = None;
        // Pending signature edits cannot destroy committed discovery evidence.
        // Clear the displayed function while keeping committed store/publication
        // state until the worker acknowledges the complete new signature state.
        self.selection_generation = self.selection_generation.wrapping_add(1);
        self.keep_for_signature_restore();
        self.graph = None;
        self.canvas = None;
        self.graph_preparation.cancel();
        self.clear_decompilation();
        self.pending_listing_scroll = None;
        self.signature_restore_pc = restore_pc;
        self.start_open(
            path,
            true,
            Some(Request::Graph {
                address: restore_function,
            }),
            context,
        );
        // Worker startup is asynchronous. The client is only installed
        // once WorkerStarted arrives for this exact opening epoch.
        if self.opening.is_none() || self.file_job.is_none() {
            self.opening = None;
            self.signature_recovery = Some(restore_function);
            return Err(self.status.clone());
        }
        self.pending_type_refresh = manual_refresh.then_some(restore_function);
        self.signature_error = None;
        self.signature_change = Some(SignatureChange {
            function,
            before,
            signatures,
            generation: self.generation,
            revision: self.revision,
            selection: self.selection_generation,
            epoch: self.worker_epoch,
            undone,
        });
        self.status = "Applying complete signature state in a fresh worker…".into();
        Ok(())
    }

    fn begin_signature_editor(&mut self) {
        if self.file_job.is_some() || self.opening.is_some() || self.signature_replay.is_some() {
            return;
        }
        let Some(info) = &self.info else {
            return;
        };
        let Some(function) = self.view().map(|view| view.address) else {
            return;
        };
        let Some(entry) = function_at(&info.functions, function) else {
            self.status = "Signature editing requires an exact known function entry".into();
            return;
        };
        let abi = match signatures::layout_abi(info) {
            Ok(abi) => abi,
            Err(error) => {
                self.status = error;
                return;
            }
        };
        let saved = self
            .session
            .as_ref()
            .and_then(|s| s.signatures.iter().find(|s| s.function == function));
        let arguments = saved.map(|s| &s.arguments).or_else(|| {
            semantics_of(&self.code)
                .prototype
                .as_ref()
                .map(|p| &p.arguments)
        });
        let register = |index: usize| match arguments {
            Some(signatures::ArgumentMode::Registers(regs)) => regs.get(index).copied(),
            _ => None,
        };
        let (return_type, parameters, mut notes) = if let Some(saved) = saved {
            (
                Some(saved.return_type),
                saved
                    .parameters
                    .iter()
                    .enumerate()
                    .map(|(index, p)| DraftParameter {
                        register: register(index),
                        name: p.name.clone(),
                        ty: Some(p.ty),
                    })
                    .collect(),
                Vec::new(),
            )
        } else if let Some(inferred) = &semantics_of(&self.code).prototype {
            (
                inferred.return_type,
                inferred
                    .parameters
                    .iter()
                    .enumerate()
                    .map(|(index, p)| DraftParameter {
                        register: register(index),
                        name: p.name.clone(),
                        ty: p.ty,
                    })
                    .collect(),
                inferred.unsupported.clone(),
            )
        } else {
            (
                None,
                Vec::new(),
                vec!["No inferred prototype. Choose types or refresh decompilation.".into()],
            )
        };
        if let Some(status) = self.signature_status(function) {
            notes.push(status.reason.clone());
        }
        let convention = saved
            .map(|s| s.convention)
            .or_else(|| {
                semantics_of(&self.code)
                    .prototype
                    .as_ref()
                    .map(|p| p.convention)
            })
            .unwrap_or_default();
        self.signature_editor = Some(SignatureEditor {
            function,
            generation: self.generation,
            revision: self.revision,
            selection: self.selection_generation,
            name: entry.name.clone(),
            abi,
            convention,
            variadic: arguments == Some(&signatures::ArgumentMode::Variadic),
            preview: Default::default(),
            return_type,
            parameters,
            notes,
            error: None,
            has_override: saved.is_some(),
        });
    }

    fn signature_window(&mut self, context: &egui::Context) {
        if self.signature_change.is_some() {
            let modal =
                egui::Modal::new(egui::Id::unique("signature-applying")).show(context, |ui| {
                    ui.heading("Applying function signature");
                    ui.label("Verifying signatures…");
                    ui.spinner()
                        .on_hover_text("Verifying binary and replaying signatures.");
                    ui.button("Cancel").clicked()
                });
            if modal.inner || modal.should_close() {
                self.stop_worker();
                self.signature_error = Some(
                    "Signature change canceled; restoring the committed signature state.".into(),
                );
                self.status = self.signature_error.clone().unwrap_or_default();
            }
            return;
        }
        let Some(mut editor) = self.signature_editor.take() else {
            return;
        };
        if editor.generation != self.generation
            || editor.revision != self.revision
            || editor.selection != self.selection_generation
            || self.view().is_none_or(|v| v.address != editor.function)
        {
            return;
        }
        match editor.show(context, &self.types) {
            Some(SignatureAction::Cancel) => {}
            Some(SignatureAction::Apply(signature)) => {
                if let Err(error) =
                    self.stage_signature(editor.function, Some(signature), None, context)
                {
                    editor.error = Some(error);
                    self.signature_editor = Some(editor);
                }
            }
            Some(SignatureAction::Remove) => {
                if let Err(error) = self.stage_signature(editor.function, None, None, context) {
                    editor.error = Some(error);
                    self.signature_editor = Some(editor);
                }
            }
            None => self.signature_editor = Some(editor),
        }
    }

    fn rename_local(
        &mut self,
        identity: &LocalIdentity,
        name: &str,
        context: &egui::Context,
    ) -> Result<(), String> {
        crate::semantic::validate_name(name)?;
        // Local identity depends on the committed session, even with a cold cache.
        let has_signatures = self
            .session
            .as_ref()
            .is_some_and(|session| !session.signatures.is_empty());
        if identity.engine != crate::semantic::local_fingerprint_for_signatures(has_signatures)
            || !self
                .semantics()
                .locals
                .iter()
                .any(|v| &v.identity == identity)
            || self.view().is_none_or(|v| v.address != identity.function)
        {
            return Err(
                "Local identity is no longer present; refresh and select the variable again".into(),
            );
        }
        if self
            .semantics()
            .locals
            .iter()
            .any(|v| &v.identity == identity && v.signature_parameter.is_some())
        {
            return Err("This parameter name belongs to the function signature. Use Edit signature to rename it.".into());
        }
        if self
            .semantics()
            .locals
            .iter()
            .any(|v| v.identity != *identity && v.name == name)
        {
            return Err("Name is already used by another local variable".into());
        }
        let session = self.session.as_mut().ok_or("Open a binary first")?;
        let before = session
            .local_renames
            .iter()
            .find(|r| r.identity == *identity)
            .cloned();
        if before.as_ref().is_some_and(|r| r.name == name) {
            return Ok(());
        }
        let mut updated = session.local_renames.clone();
        updated.retain(|r| r.identity != *identity);
        updated.push(LocalRename {
            identity: identity.clone(),
            name: name.into(),
        });
        crate::semantic::validate_renames(&updated, None)?;
        session.local_renames = updated;
        session.upgrade_version();
        self.record_edit(Edit {
            address: identity.function,
            local: Some((identity.clone(), before)),
            ..Default::default()
        });
        self.annotation_edited();
        self.refresh_local_function(identity.function, context);
        Ok(())
    }

    /// A local-name edit or its undo changes only this function's pseudocode.
    fn refresh_local_function(&mut self, function: u64, context: &egui::Context) {
        self.update_result_inputs(crate::function_results::Invalidation::LocalNames);
        self.results
            .refresh_decompilation(function, crate::function_results::Invalidation::LocalNames);
        if self.view().is_some_and(|v| v.address == function) {
            self.clear_decompilation();
            self.request(Request::Decompile { address: function }, context);
        }
    }

    fn begin_go_to(&mut self) {
        if self.info.is_some() {
            self.browser_dialog = Some(BrowserDialog {
                kind: BrowserDialogKind::GoTo,
                text: self.address.clone(),
                error: None,
                focus: true,
                generation: self.generation,
                menu_context: None,
            });
        }
    }

    /// The address an exact label, function, raw symbol or display name
    /// denotes, in that order.
    fn named_location(&self, info: &BinaryInfo, name: &str) -> Option<u64> {
        self.session
            .as_ref()
            .and_then(|session| {
                session
                    .annotations
                    .iter()
                    .find(|(_, note)| !note.label.is_empty() && note.label == name)
                    .map(|(&address, _)| address)
            })
            .or_else(|| {
                info.functions
                    .iter()
                    .find(|function| function.name == name)
                    .map(|function| function.address)
            })
            // Exact original symbol, then exact demangled display name.
            .or_else(|| self.symbols()?.find(name))
    }

    /// Resolves a Go query to a mapped address. The whole query is looked up
    /// first, so names containing `+`, `-` or parentheses keep resolving.
    /// Then `file(offset)` maps a file offset through the section table.
    /// Otherwise 1–16 trailing hexadecimal `+`/`-` terms are peeled off,
    /// fewest first, until the rest is a strict hex address or exact name;
    /// the terms apply left to right with checked arithmetic. Mapping is
    /// checked after the arithmetic.
    fn resolve_location(&self, query: &str) -> Result<u64, String> {
        let info = self.info.as_ref().ok_or("Open a binary first")?;
        let query = query.trim();
        let address = match parse_address(query)
            .ok()
            .or_else(|| self.named_location(info, query))
        {
            Some(address) => address,
            None => match file_query(query) {
                Some(offset) => {
                    use crate::file_offsets::FileAddress;
                    match crate::file_offsets::address_at(&info.sections, info.file_len, offset?) {
                        FileAddress::One(address) => address,
                        FileAddress::Several {
                            first,
                            second,
                            more: false,
                        } => {
                            return Err(format!("File offset maps to {first:x} and {second:x}"));
                        }
                        FileAddress::Several { first, second, .. } => {
                            return Err(format!(
                                "File offset maps to {first:x}, {second:x} and more"
                            ));
                        }
                        FileAddress::Unmapped(reason) => return Err(reason.reason().into()),
                    }
                }
                None => self.offset_terms(info, query)?,
            },
        };
        if !info
            .sections
            .iter()
            .any(|section| address >= section.address && address - section.address < section.size)
        {
            return Err("Address is outside mapped program memory".into());
        }
        Ok(address)
    }

    /// `base ± term ± …`: the fewest trailing terms whose remaining text is a
    /// strict hex address or exact name. At most one lookup per term, and
    /// one more to name a query with too many terms.
    fn offset_terms(&self, info: &BinaryInfo, query: &str) -> Result<u64, String> {
        let mut terms = [(false, 0); MAX_OFFSET_TERMS + 1];
        let mut rest = query;
        for count in 1..=terms.len() {
            let (base, negative, offset) = split_offset(rest).ok_or(GO_UNKNOWN)?;
            terms[count - 1] = (negative, offset);
            if let Some(base) = strict_hex(base).or_else(|| self.named_location(info, base)) {
                if count > MAX_OFFSET_TERMS {
                    return Err("Use at most 16 +/- offsets".into());
                }
                return terms[..count]
                    .iter()
                    .rev()
                    .try_fold(base, |address, &(negative, offset)| {
                        if negative {
                            address.checked_sub(offset)
                        } else {
                            address.checked_add(offset)
                        }
                    })
                    .ok_or_else(|| "Offset leaves the address space".into());
            }
            if file_query(base).is_some() {
                return Err("Offsets apply to addresses, not file(…)".into());
            }
            rest = base;
        }
        Err(GO_UNKNOWN.into())
    }

    /// Go To from the dialog or toolbar. Code opens only at a known entry or
    /// an exactly observed instruction of its owner; any other mapped byte
    /// opens in Hex, never in a guessed function. A rejected query changes
    /// nothing. Graph stays Graph; other views switch to Listing for code.
    fn go_to(&mut self, query: &str, context: &egui::Context) -> Result<(), String> {
        let address = self.resolve_location(query)?;
        let info = self.info.as_ref().ok_or("Open a binary first")?;
        match crate::search_jobs::resolve(info, address, 1, |pc| self.observed_owner(pc))
            .ok_or("Address is outside mapped program memory")?
        {
            Destination::Code { address, owner } => {
                let graph = self.tab == Tab::Graph;
                self.navigate_location(address, Some(owner), true, context);
                if graph {
                    self.tab = Tab::Graph;
                }
            }
            Destination::Data { address, .. } if self.manual_instruction(address).is_some() => {
                self.show_defined_address(address, true, context);
            }
            Destination::Data { address, length } => {
                self.open_search_data(address, length, context);
            }
        }
        self.retire_go_error();
        Ok(())
    }

    /// Clears a toolbar Go rejection that is still the status once the
    /// user has navigated on; a message set since then stays.
    fn retire_go_error(&mut self) {
        if self
            .go_error
            .take()
            .is_some_and(|error| error == self.status)
        {
            self.status = "Ready".into();
        }
    }

    fn rename_at(
        &mut self,
        address: u64,
        name: &str,
        context: &egui::Context,
    ) -> Result<(), String> {
        let name = name.trim();
        if name.is_empty() || name.len() > 256 || name.chars().any(char::is_control) {
            return Err("Names must contain 1–256 bytes and no control characters".into());
        }
        let mut note = self
            .session
            .as_ref()
            .ok_or("Open a binary first")?
            .annotations
            .get(&address)
            .cloned()
            .unwrap_or_default();
        if note.label == name {
            return Ok(());
        }
        let function = self
            .info
            .as_ref()
            .is_some_and(|info| function_at(&info.functions, address).is_some());
        note.label = name.into();
        self.edit_annotation(address, note);
        self.editor_address = None;
        if function {
            self.clear_decompilation();
            self.pending_listing_scroll = None;
            self.request(
                Request::Rename {
                    address,
                    name: name.into(),
                },
                context,
            );
        } else {
            self.status = format!("Label set at {address:#x}");
        }
        Ok(())
    }

    fn history_step(&mut self, forward: bool, context: &egui::Context) {
        let index = if forward {
            self.history_index.checked_add(1)
        } else {
            self.history_index.checked_sub(1)
        };
        if let Some(index) = index {
            self.history_jump(index, context);
        }
    }

    /// Revisits history entry `index` as recorded: data keeps its span, and
    /// code opens in its observed owner (the open function first when it
    /// also contains the address). Nothing is recorded, truncated or
    /// resolved again; an invalid index does nothing.
    fn history_jump(&mut self, index: usize, context: &egui::Context) {
        if index == self.history_index {
            return;
        }
        let Some(&place) = self.history.get(index) else {
            return;
        };
        self.history_index = index;
        self.retire_go_error();
        match place {
            crate::linkage_ui::Place::Code(address) => self.restore_code_place(address, context),
            crate::linkage_ui::Place::Data { address, length } => {
                self.open_data(address, length, context)
            }
            crate::linkage_ui::Place::Listing { address, rank } => {
                self.restore_listing_place(address, rank, context);
            }
        }
    }

    /// Revisits a recorded code location only where Go To would open code:
    /// a known entry or an exactly observed instruction. Any other address
    /// lands on its Program row as Go To would, else opens Hex; no function
    /// is guessed and nothing is requested for it.
    fn restore_code_place(&mut self, address: u64, context: &egui::Context) {
        let Some(info) = self.info.as_ref() else {
            return;
        };
        let destination =
            crate::search_jobs::resolve(info, address, 1, |pc| self.observed_owner(pc));
        if let Some(Destination::Code { owner, .. }) = destination {
            // The owner the resolver proved, never the address itself.
            self.navigate_location(address, Some(owner), false, context);
            return;
        }
        if destination.is_some() && !self.land_in_listing(address, 1, None, false, context) {
            self.open_data(address, 1, context);
        }
    }

    /// Identifies the listed history and every input of its row names, so an
    /// open history list closes instead of activating a changed entry.
    fn history_key(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        (
            self.generation,
            self.revision,
            self.symbol_revision,
            self.history_index,
        )
            .hash(&mut hasher);
        for place in &self.history {
            match *place {
                crate::linkage_ui::Place::Code(address) => (0u8, address, 0).hash(&mut hasher),
                crate::linkage_ui::Place::Data { address, length } => {
                    (1u8, address, length).hash(&mut hasher)
                }
                crate::linkage_ui::Place::Listing { address, rank } => {
                    (2u8, address, rank as u64).hash(&mut hasher)
                }
            }
        }
        hasher.finish()
    }

    /// The Back or Forward history list, nearest destination first.
    fn history_menu(&mut self, ui: &mut egui::Ui, forward: bool, context: &egui::Context) {
        let index = self.history_index;
        let count = if forward {
            self.history.len().saturating_sub(index + 1)
        } else {
            index.min(self.history.len())
        };
        let target = |row: usize| {
            if forward {
                index + 1 + row
            } else {
                index - 1 - row
            }
        };
        let digits = theme::address_digits(
            self.history
                .iter()
                .copied()
                .map(crate::linkage_ui::Place::address)
                .max()
                .unwrap_or(0),
        );
        let chosen = theme::history_menu(
            ui,
            forward,
            !self.navigation_commands_blocked(),
            self.history_key(),
            count,
            digits,
            |row| {
                let place = self.history[target(row)];
                theme::HistoryRow {
                    address: place.address(),
                    name: self.history_name(place),
                    hex: matches!(place, crate::linkage_ui::Place::Data { .. }),
                }
            },
        );
        if let Some(row) = chosen {
            self.history_jump(target(row), context);
        }
    }

    /// A history row's name, resolved now: the exact label, else the
    /// function or symbol at that address, else for code the observed
    /// owner's name and offset. Neighboring symbols are never used.
    fn history_name(&self, place: crate::linkage_ui::Place) -> Option<String> {
        let address = place.address();
        let session = self.session.as_ref();
        if let Some(label) = session
            .and_then(|session| session.annotations.get(&address))
            .map(|note| note.label.as_str())
            .filter(|label| !label.is_empty())
        {
            return Some(crop(label, MAX_HOVER_NAME));
        }
        let info = self.info.as_ref()?;
        let symbols = self.symbols();
        if let Some(function) = function_at(&info.functions, address) {
            return Some(crop(
                function_display(session, symbols, function).0,
                MAX_HOVER_NAME,
            ));
        }
        if let Some(record) = symbols.and_then(|symbols| symbols.get(address)) {
            return Some(crop(
                record.display.as_deref().unwrap_or(&record.raw),
                MAX_HOVER_NAME,
            ));
        }
        let crate::linkage_ui::Place::Code(_) = place else {
            return None;
        };
        let owner = self.observed_owner(address)?;
        let function = function_at(&info.functions, owner)?;
        let name = crop(
            function_display(session, symbols, function).0,
            MAX_HOVER_NAME,
        );
        Some(match address.checked_sub(owner) {
            Some(offset) => format!("{name}+{offset:#x}"),
            None => format!("{name}-{:#x}", owner - address),
        })
    }

    /// The address Previous/Next function steps from: the selected Hex span
    /// or page while Hex is shown, else the selection, which already holds a
    /// pending navigation's destination. Toolbar drafts never count.
    fn function_step_origin(&self) -> Option<u64> {
        if self.tab == Tab::Hex
            && let Some((address, _)) = self.hex.location()
        {
            return Some(address);
        }
        self.selected
    }

    /// The file offset of the current location (the Hex selection while
    /// Hex is shown), when file bytes back it.
    fn location_file_offset(&self) -> Option<u64> {
        let sections = &self.info.as_ref()?.sections;
        crate::file_offsets::offset_of(sections, self.function_step_origin()?)
    }

    /// The nearest adopted function entry strictly before or after the
    /// current location, in the address-ordered inventory. Never wraps.
    fn adjacent_function(&self, forward: bool) -> Option<u64> {
        let functions = &self.info.as_ref()?.functions;
        adjacent_entry(functions, self.function_step_origin()?, forward)
    }

    /// Opens the previous/next function entry, recording the exact departure
    /// (including a Hex span) for Back. Graph stays Graph; other views
    /// switch to Listing. Does nothing at either end of the inventory.
    fn step_function(&mut self, forward: bool, context: &egui::Context) {
        let Some(entry) = self.adjacent_function(forward) else {
            return;
        };
        let departure = (self.tab == Tab::Hex)
            .then(|| self.hex.location())
            .flatten()
            .map(|(address, length)| crate::linkage_ui::Place::Data { address, length });
        self.record_departure(departure, crate::linkage_ui::Place::Code(entry), entry);
        // Not recording here keeps Graph and Listing as they are.
        self.navigate_location(entry, Some(entry), false, context);
    }

    fn browser_dialog(&mut self, context: &egui::Context) {
        let Some(mut dialog) = self.browser_dialog.take() else {
            return;
        };
        // A menu-origin draft cannot apply to a replaced source snapshot.
        if dialog.generation != self.generation
            || dialog
                .menu_context
                .as_ref()
                .is_some_and(|draft| !self.menu_draft_current(draft))
        {
            return;
        }
        let mut apply = false;
        let mut cancel = false;
        let modal = egui::Modal::new(egui::Id::unique("browser-command")).show(context, |ui| {
            ui.set_width(420.0);
            let title = match &dialog.kind {
                BrowserDialogKind::Rename { function: true, .. } => "Rename Function",
                BrowserDialogKind::Rename { .. } => "Set Label",
                BrowserDialogKind::GoTo => "Go To",
                BrowserDialogKind::RenameLocal { .. } => "Rename Local Variable",
            };
            ui.heading(title);
            match &dialog.kind {
                BrowserDialogKind::Rename { address, .. } => {
                    ui.label(format!("Address {address:#x}"));
                }
                BrowserDialogKind::GoTo => {
                    ui.label("Address or name");
                }
                BrowserDialogKind::RenameLocal { identity } => {
                    ui.label(format!("Local in function {:#x}", identity.function));
                }
            }
            let mut output = TextEdit::singleline(&mut dialog.text)
                .char_limit(512)
                .desired_width(f32::INFINITY)
                .show(ui);
            if matches!(dialog.kind, BrowserDialogKind::GoTo) {
                egui::Response::clone(&output.response).on_hover_text(
                    "Hex address or exact function/label name, optionally +/- hex offsets, or file(offset).",
                );
            }
            if dialog.focus {
                output.response.request_focus();
                output
                    .state
                    .cursor
                    .set_char_range(Some(egui::text::CCursorRange::select_all(&output.galley)));
                output.state.store(context, output.response.id);
                dialog.focus = false;
            }
            apply |= context.input(|input| input.key_pressed(egui::Key::Enter));
            if let Some(error) = &dialog.error {
                ui.colored_label(theme::ERROR, error);
            }
            ui.horizontal(|ui| {
                apply |= ui.button("OK").clicked();
                cancel |= ui.button("Cancel").clicked();
            });
        });
        if cancel || modal.should_close() {
            return;
        }
        if apply {
            let result = match &dialog.kind {
                BrowserDialogKind::Rename { address, .. } => {
                    self.rename_at(*address, &dialog.text, context)
                }
                BrowserDialogKind::RenameLocal { identity } => {
                    self.rename_local(identity, &dialog.text, context)
                }
                BrowserDialogKind::GoTo => self.go_to(&dialog.text, context),
            };
            match result {
                Ok(()) => return,
                Err(error) => dialog.error = Some(error),
            }
        }
        self.browser_dialog = Some(dialog);
    }

    fn toolbar(&mut self, ui: &mut egui::Ui) {
        let context = ui.ctx().clone();
        let loaded = self.info.is_some();
        egui::MenuBar::new().ui(ui, |ui| {
            theme::brand_mark(ui);
            self.command_menus(ui);
            // Paint inside the unused part of the title bar so dragging still
            // works across the filename on borderless Windows windows.
            let mut title = ui.available_rect_before_wrap();
            title.set_height(ui.spacing().interact_size.y);
            if cfg!(windows) {
                title.max.x -= 116.;
            }
            if title.width() >= 95. {
                let file = self
                    .info
                    .as_ref()
                    .and_then(|info| workspace::file_label(Path::new(&info.path), 45));
                let label = file.map_or_else(
                    || "Ghidra Rust".into(),
                    |name| format!("{name} — Ghidra Rust"),
                );
                ui.painter()
                    .with_clip_rect(title.intersect(ui.clip_rect()))
                    .text(
                        title.right_center(),
                        egui::Align2::RIGHT_CENTER,
                        label,
                        egui::TextStyle::Body.resolve(ui.style()),
                        theme::TEXT,
                    );
            }
            crate::window_chrome::menu_bar_controls(ui);
        });
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 2.;
            let spacing = ui.spacing().item_spacing.x;
            if Icon::Sidebar
                .button(
                    ui,
                    if self.docks.sidebar_hidden() {
                        "Show sidebar"
                    } else {
                        "Hide sidebar"
                    },
                    true,
                    !self.docks.sidebar_hidden(),
                )
                .clicked()
            {
                self.run_action(Command::Sidebar, &context);
            }
            #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
            {
                ui.separator();
                self.live_debugger
                    .workspaces(ui, !self.navigation_commands_blocked());
            }
            ui.separator();
            if Icon::Open
                .button(
                    ui,
                    &self.commands.tooltip(Command::Open),
                    !self.navigation_commands_blocked(),
                    false,
                )
                .clicked()
            {
                self.run_action(Command::Open, &context);
            }
            if Icon::Save
                .button(
                    ui,
                    &self.commands.tooltip(Command::Save),
                    loaded && self.file_job.is_none(),
                    false,
                )
                .clicked()
            {
                self.run_action(Command::Save, &context);
            }
            ui.separator();
            // Each history list arrow sits flush against its button.
            if theme::history_button_with_hint(
                ui,
                false,
                self.history_index > 0,
                &self.commands.tooltip(Command::Back),
            )
            .clicked()
            {
                self.run_action(Command::Back, &context);
            }
            ui.spacing_mut().item_spacing.x = 0.0;
            self.history_menu(ui, false, &context);
            ui.spacing_mut().item_spacing.x = spacing;
            if theme::history_button_with_hint(
                ui,
                true,
                self.history_index + 1 < self.history.len(),
                &self.commands.tooltip(Command::Forward),
            )
            .clicked()
            {
                self.run_action(Command::Forward, &context);
            }
            ui.spacing_mut().item_spacing.x = 0.0;
            self.history_menu(ui, true, &context);
            ui.spacing_mut().item_spacing.x = spacing;
            let entry = ui.add(
                TextEdit::singleline(&mut self.address)
                    .id(egui::Id::unique("toolbar-go-to"))
                    .desired_width(130.0)
                    .hint_text("Go to address")
                    .char_limit(512),
            );
            if Icon::Go
                .button(ui, "Go to address (Enter)", true, false)
                .clicked()
                || (entry.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
            {
                // The typed query stays in place when it is rejected.
                let query = self.address.clone();
                if let Err(error) = self.go_to(&query, &context) {
                    self.status = error.clone();
                    self.go_error = Some(error);
                }
            }
            ui.separator();
            if Icon::Annotate
                .button(ui, "Annotate", loaded, false)
                .clicked()
            {
                self.annotations_open = true;
            }
            if self.dirty() {
                ui.colored_label(theme::WARNING, "Unsaved");
            }
            #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
            let reserve = self.live_debugger.control_width();
            #[cfg(not(all(any(target_os = "linux", windows), target_arch = "x86_64")))]
            let reserve = 0.;
            let width = ui.available_size_before_wrap().x - reserve - 12.;
            if width > 85.
                && let Some(view) = self.view()
            {
                let entry = view.address;
                let section = self.info.as_ref().and_then(|info| {
                    info.sections.iter().take(512).find(|s| {
                        entry
                            .checked_sub(s.address)
                            .is_some_and(|offset| offset < s.size)
                    })
                });
                let name = self
                    .function_names(entry)
                    .map_or_else(|| format!("{entry:08x}"), |(label, _)| crop(label, 64));
                let (rect, _) =
                    ui.allocate_exact_size(egui::vec2(width, 22.), egui::Sense::hover());
                let p = ui.painter().with_clip_rect(rect.intersect(ui.clip_rect()));
                let mut start = rect.left_center() + egui::vec2(8., 0.);
                if width > 150.
                    && let Some(section) = section
                {
                    start.x = p
                        .text(
                            start,
                            egui::Align2::LEFT_CENTER,
                            format!("{} / ", crop(&section.name, 12)),
                            egui::TextStyle::Body.resolve(ui.style()),
                            theme::MUTED,
                        )
                        .right();
                }
                p.text(
                    start,
                    egui::Align2::LEFT_CENTER,
                    name,
                    egui::TextStyle::Monospace.resolve(ui.style()),
                    theme::TEXT,
                );
            }
            #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
            self.live_debugger
                .controls(ui, !self.navigation_commands_blocked());
        });
    }

    fn navigation_panel(&mut self, ui: &mut egui::Ui) {
        #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
        if self
            .live_debugger
            .session_sidebar(ui, !self.navigation_commands_blocked())
        {
            return;
        }
        self.tree_dock(ui);
        self.function_panel(ui);
    }

    fn symbol_tree(&mut self, ui: &mut egui::Ui) {
        let mut function = None;
        let mut read = None;
        let mut string_read = false;
        let mut section_index = None;
        let mut menu_opened = None;
        let mut menu_chosen = None;
        let mut scan_strings = false;
        let mut linkage_action = None;
        // Rendered beside borrowed program state, then returned unchanged.
        let mut linkage = std::mem::take(&mut self.linkage);
        let pointer = self.pointer_width();
        ScrollArea::both()
            .id_salt("symbol-tree-scroll")
            // Fill the resized dock rather than anchoring nested scrollbars to
            // the width of whichever tree label was painted last.
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let Some(info) = &self.info else {
                    ui.weak("No program loaded");
                    return;
                };
                let name = std::path::Path::new(&info.path)
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy();
                egui::CollapsingHeader::new(crop(&name, 100))
                    .default_open(true)
                    .show(ui, |ui| {
                        if !self.program_tree {
                            egui::CollapsingHeader::new(format!(
                                "Functions ({})",
                                info.functions.len()
                            ))
                            .show(ui, |ui| {
                                ScrollArea::vertical()
                                    .id_salt("tree-function-scroll")
                                    .auto_shrink([false, true])
                                    .max_height(180.0)
                                    .show_rows(ui, 20.0, info.functions.len(), |ui, rows| {
                                        for index in rows {
                                            let item = &info.functions[index];
                                            let (label, raw) = function_display(
                                                self.session.as_ref(),
                                                self.symbols(),
                                                item,
                                            );
                                            let response = ui
                                                .add(
                                                    egui::Button::selectable(
                                                        self.view().is_some_and(|v| {
                                                            v.address == item.address
                                                        }),
                                                        crop(label, 100),
                                                    )
                                                    .truncate(),
                                                )
                                                .on_hover_text(name_hover(label, raw));
                                            if response.clicked() {
                                                function = Some(item.address);
                                            }
                                            let source = MenuSource::TreeFunction(item.address);
                                            if let Some(source) =
                                                self.menu_shown(&response, source, &mut menu_opened)
                                            {
                                                response.context_menu(|ui| {
                                                    self.menu_body(ui, source, &mut menu_chosen)
                                                });
                                            }
                                        }
                                    });
                            });
                            egui::CollapsingHeader::new("Labels").show(ui, |ui| {
                                let mut found = false;
                                if let Some(session) = &self.session {
                                    for (address, annotation) in session
                                        .annotations
                                        .iter()
                                        .filter(|(_, a)| !a.label.is_empty())
                                        .take(512)
                                    {
                                        found = true;
                                        let response = ui
                                            .selectable_label(false, crop(&annotation.label, 100));
                                        if response.clicked() {
                                            if function_at(&info.functions, *address).is_some() {
                                                function = Some(*address);
                                            } else {
                                                read = Some((*address, 128));
                                            }
                                        }
                                        let source = MenuSource::TreeLabel(*address);
                                        if let Some(source) =
                                            self.menu_shown(&response, source, &mut menu_opened)
                                        {
                                            response.context_menu(|ui| {
                                                self.menu_body(ui, source, &mut menu_chosen)
                                            });
                                        }
                                    }
                                }
                                if !found {
                                    ui.weak("No user labels");
                                }
                            });
                            egui::CollapsingHeader::new(if self.strings_scanned {
                                format!("Strings ({})", self.strings.len())
                            } else {
                                "Strings (not scanned)".into()
                            })
                            .show(ui, |ui| {
                                if self.strings.is_empty() {
                                    if ui.small_button("Find strings").clicked() {
                                        scan_strings = true;
                                    }
                                } else {
                                    ScrollArea::vertical()
                                        .id_salt("tree-string-scroll")
                                        .auto_shrink([false, true])
                                        .max_height(160.0)
                                        .show_rows(ui, 20.0, self.strings.len(), |ui, rows| {
                                            for index in rows {
                                                let string = &self.strings[index];
                                                let response = ui
                                                    .add(
                                                        egui::Button::selectable(
                                                            self.string_focus
                                                                == Some((
                                                                    self.generation,
                                                                    string.address,
                                                                )),
                                                            crop(&string.text, 100),
                                                        )
                                                        .truncate(),
                                                    )
                                                    .on_hover_text(&string.text);
                                                let source = MenuSource::TreeString {
                                                    index,
                                                    address: string.address,
                                                };
                                                if let Some(source) = self.menu_shown(
                                                    &response,
                                                    source,
                                                    &mut menu_opened,
                                                ) {
                                                    response.context_menu(|ui| {
                                                        self.menu_body(ui, source, &mut menu_chosen)
                                                    });
                                                }
                                                if response.clicked() {
                                                    string_read = true;
                                                    read = Some((
                                                        string.address,
                                                        context_menu::string_span(string),
                                                    ));
                                                }
                                            }
                                        });
                                }
                            });
                            linkage_action = linkage.show(
                                ui,
                                self.session.as_ref(),
                                self.revision,
                                &self.filter_query,
                                self.client.is_some(),
                                pointer,
                            );
                        }
                        egui::CollapsingHeader::new(format!("Sections ({})", info.sections.len()))
                            .default_open(self.program_tree)
                            .show(ui, |ui| {
                                for (index, section) in info.sections.iter().enumerate().take(512) {
                                    let response = ui
                                        .selectable_label(
                                            false,
                                            format!(
                                                "{}  {:x}",
                                                crop(&section.name, 60),
                                                section.address
                                            ),
                                        )
                                        .on_hover_text(format!(
                                            "{} bytes{}",
                                            section.size,
                                            if section.executable {
                                                " · executable"
                                            } else {
                                                ""
                                            }
                                        ));
                                    if response.clicked() {
                                        section_index = Some(index);
                                    }
                                    let source = MenuSource::TreeSection(index);
                                    if let Some(source) =
                                        self.menu_shown(&response, source, &mut menu_opened)
                                    {
                                        response.context_menu(|ui| {
                                            self.menu_body(ui, source, &mut menu_chosen)
                                        });
                                    }
                                }
                            });
                    });
            });
        self.linkage = linkage;
        let context = ui.ctx().clone();
        if let Some(address) = function {
            self.navigate(address, true, &context);
        }
        self.linkage_action(linkage_action, &context);
        if let Some((address, length)) = read {
            if string_read {
                self.select_string(address);
            } else {
                self.select_instruction(address);
            }
            self.tab = Tab::Decode;
            self.request(Request::Bytes { address, length }, &context);
        }
        self.finish_menu(menu_opened, menu_chosen, &context);
        if let Some(index) = section_index {
            self.open_hex_section(index, &context);
        }
        if scan_strings {
            self.request(self.string_request(), &context);
        }
    }

    /// Applies a Symbol Tree or flat Imports/Exports interaction.
    fn linkage_action(
        &mut self,
        action: Option<crate::linkage_ui::TreeAction>,
        context: &egui::Context,
    ) {
        match action {
            Some(crate::linkage_ui::TreeAction::Select(item)) => self.select_linkage(item),
            Some(crate::linkage_ui::TreeAction::Open(item)) => self.open_linkage(item, context),
            Some(crate::linkage_ui::TreeAction::OpenPlace(item, place)) => {
                self.open_linkage_place(item, place, context);
            }
            Some(crate::linkage_ui::TreeAction::Xrefs(item)) => {
                self.select_linkage(item);
                self.show_selection_xrefs();
            }
            None => {}
        }
    }

    /// The Functions dock: Functions, Imports and Exports tabs.
    fn function_panel(&mut self, ui: &mut egui::Ui) {
        let filtered = self.step_filter(FILTER_FRAME_BUDGET);
        if !filtered {
            ui.ctx().request_repaint();
        }
        let table = match self.function_dock {
            FunctionDock::Functions => None,
            FunctionDock::Imports => Some(crate::linkage_ui::Table::Imports),
            FunctionDock::Exports => Some(crate::linkage_ui::Table::Exports),
        };
        if let Some(table) = table {
            self.linkage.refresh_flat(
                table,
                self.session.as_ref(),
                self.revision,
                &self.linkage_filters[table as usize],
            );
        }
        let mut dock = self.function_dock;
        let worker = self.client.is_some();
        let pane = self.draggable_pane(ui.ctx(), theme::DockPane::Sidebar);
        let changed = theme::pane_tabs(
            ui,
            &mut dock,
            &FUNCTION_DOCK_TABS,
            (table.is_none() && self.cached_functions).then_some((
                "Saved analysis",
                "Saved functions; run Discover to recompute.",
            )),
            pane,
            |ui| match table {
                Some(table) => self.linkage.flat_header(ui, table, worker),
                None => {
                    ui.weak(if filtered {
                        if self.recent_only {
                            self.recent_rows().len()
                        } else {
                            self.filtered_functions.len()
                        }
                        .to_string()
                    } else {
                        format!("Filtering… {}", self.filtered_functions.len())
                    });
                    if self
                        .info
                        .as_ref()
                        .is_some_and(|info| info.functions_truncated)
                    {
                        ui.colored_label(theme::WARNING, "Partial").on_hover_text(
                            "Incomplete function inventory; see References and status warnings.",
                        );
                    }
                }
            },
        );
        if changed {
            // This frame keeps the header it counted; the new tab follows.
            self.function_dock = dock;
            ui.ctx().request_repaint();
        }
        match table {
            None => self.function_list(ui),
            Some(table) => {
                let pointer = self.pointer_width();
                let action = self.linkage.show_flat(
                    ui,
                    table,
                    self.session.as_ref(),
                    self.revision,
                    &mut self.linkage_filters[table as usize],
                    pointer,
                );
                self.linkage_action(action, ui.ctx());
            }
        }
    }

    fn recent_rows(&self) -> Vec<usize> {
        let Some(info) = &self.info else {
            return Vec::new();
        };
        // Both the inventory and the unsorted filter result are address ordered.
        self.recent_functions
            .iter()
            .filter_map(|&entry| {
                info.functions
                    .binary_search_by_key(&entry, |f| f.address)
                    .ok()
            })
            .filter(|i| self.filtered_functions.binary_search(i).is_ok())
            .collect()
    }

    fn function_list(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui
                .selectable_label(self.recent_only, "Recent")
                .on_hover_text("Show only recently viewed functions, newest first")
                .clicked()
            {
                self.recent_only = !self.recent_only;
            }
            if ui
                .add(
                    TextEdit::singleline(&mut self.function_filter)
                        .id(egui::Id::unique("function-filter"))
                        .hint_text("Filter name or address")
                        .desired_width(f32::INFINITY)
                        .char_limit(256),
                )
                .changed()
            {
                self.restart_filter();
            }
        });
        let Some(info) = &self.info else {
            return;
        };
        let glyph = theme::glyph_width(ui);
        let digits = context_menu::function_digits(info);
        let name_x = (digits + 2) as f32 * glyph;
        let sort = &mut self.table_sorts.functions;
        let (_, clicked) = if self.recent_only {
            (
                theme::column_header(ui, &[("Address", 0.0), ("Name", name_x)], 0.0),
                None,
            )
        } else {
            theme::sortable_column_header(
                ui,
                "function-list-header",
                &[("Address", 0.0), ("Name", name_x)],
                0.0,
                sort.applied(),
            )
        };
        if let Some(column) = clicked {
            sort.click(column);
        }
        let generation = self.generation;
        let symbols = self
            .symbol_names
            .as_ref()
            .filter(|(names, _)| *names == generation)
            .map(|(_, names)| names.as_ref());
        sort.prepare(
            ui.ctx(),
            &(generation, self.table_sorts.function_rows),
            self.filter_cursor.is_none(),
            &self.filtered_functions,
            |column, &index| {
                let function = &info.functions[index];
                match column {
                    0 => SortKey::Number(function.address),
                    _ => {
                        SortKey::text(function_display(self.session.as_ref(), symbols, function).0)
                    }
                }
            },
        );
        let mut navigate = None;
        let mut menu_opened = None;
        let mut menu_chosen = None;
        let displayed = self.view().map(|view| view.address);
        let reveal = self.table_sorts.functions.take_reveal();
        let recent;
        let rows = if self.recent_only {
            recent = self.recent_rows();
            recent.as_slice()
        } else {
            self.table_sorts.functions.rows(&self.filtered_functions)
        };
        let reveal = reveal
            .then(|| {
                displayed.and_then(|address| {
                    if std::ptr::eq(rows, self.filtered_functions.as_slice()) {
                        rows.binary_search_by_key(&address, |&i| info.functions[i].address)
                            .ok()
                    } else {
                        rows.iter()
                            .position(|&index| info.functions[index].address == address)
                    }
                })
            })
            .flatten();
        theme::rows::<()>(
            ui,
            ("function-list", self.recent_only),
            rows.len(),
            theme::ROW_HEIGHT,
            0.0,
            reveal,
            |ui, row, rect| {
                let function = &info.functions[rows[row]];
                let (label, raw) =
                    function_display(self.session.as_ref(), self.symbols(), function);
                let response = theme::row_response(
                    ui,
                    ui.scope_id().with(("function-row", function.address)),
                    rect,
                    displayed == Some(function.address),
                    false,
                );
                theme::cell_text(
                    ui,
                    rect,
                    RichText::new(format!("{:0digits$x}", function.address)).monospace(),
                    theme::MUTED,
                );
                let witness = self
                    .discovery
                    .as_ref()
                    .and_then(|state| state.admission(function.address));
                let marker_width = if witness.is_some() { 12.0 } else { 0.0 };
                if witness.is_some() {
                    theme::cell_text(
                        ui,
                        rect.with_min_x(rect.left() + name_x),
                        RichText::new("◆"),
                        theme::MUTED,
                    );
                }
                theme::cell_text(
                    ui,
                    rect.with_min_x(rect.left() + name_x + marker_width),
                    RichText::new(label).monospace(),
                    theme::TEXT,
                );
                let mut detail = witness
                    .map(|w| format!("\n{}", w.hover_text()))
                    .unwrap_or_default();
                if let Some(name) = self.pdb_name(function.address) {
                    detail.push_str("\nPDB · ");
                    detail.push_str(name);
                }
                let response = response.on_hover_text(format!(
                    "{:x}  {}{}",
                    function.address,
                    name_hover(label, raw),
                    detail
                ));
                if response.clicked() {
                    navigate = Some(function.address);
                }
                let source = MenuSource::FunctionRow(function.address);
                if let Some(source) = self.menu_shown(&response, source, &mut menu_opened) {
                    response.context_menu(|ui| self.menu_body(ui, source, &mut menu_chosen));
                }
                None
            },
        );
        if let Some(address) = navigate {
            self.navigate(address, true, ui.ctx());
        }
        self.finish_menu(menu_opened, menu_chosen, ui.ctx());
    }

    fn update_comment_rows(&mut self) {
        let key = (
            self.generation,
            self.selection_generation,
            self.revision,
            self.symbol_revision,
        );
        if self.comment_rows_key == Some(key) {
            return;
        }
        self.pseudocode_folds.invalidate();
        let listing = listing_of(&self.graph);
        let lines = code_lines(&self.code);
        self.comment_rows = if let Some(session) = &self.session {
            self.annotation_browser
                .update(self.generation, self.revision, &session.annotations);
            CommentRows::new(
                graph_view(&self.graph).map(|view| view.address),
                lines,
                &self.semantic.mappings,
                listing.iter(),
                &session.annotations,
            )
        } else {
            CommentRows::new(
                None,
                lines,
                &self.semantic.mappings,
                listing.iter(),
                &BTreeMap::new(),
            )
        };
        if let Some(view) = graph_view(&self.graph) {
            for &address in &self.comment_rows.addresses {
                self.comment_owners.insert(address, view.address);
            }
            if let Some(session) = &self.session {
                for instruction in listing.iter() {
                    if session.annotations.contains_key(&instruction.address) {
                        self.comment_owners
                            .insert(instruction.address, view.address);
                    }
                }
            }
        }
        self.code_chars = self
            .comment_rows
            .rows
            .iter()
            .map(|row| match *row {
                CodeRow::Source(index) => lines.get(index).map_or(0, |&(start, end)| {
                    code_text(&self.code)
                        .get(start..end)
                        .map_or(0, |line| line.chars().take(2001).count())
                }),
                CodeRow::Comment(address) => self
                    .annotation_browser
                    .comments
                    .get(&address)
                    .map_or(0, |comment| comment.chars().count() + 14),
                CodeRow::UnmappedHeading => 0,
            })
            .max()
            .unwrap_or(0);
        if let Some(code) = &self.code {
            self.code_chars += self.integer_formats.extra_width(code);
        }
        self.comment_owners.retain(|pc, _| {
            self.history.iter().any(|place| place.address() == *pc)
                || self
                    .session
                    .as_ref()
                    .is_some_and(|session| session.annotations.contains_key(pc))
        });
        self.comment_rows_key = Some(key);
    }

    /// Opens `address`, inside `owner` when that is known from evidence.
    /// Recorded history keeps the exact departure and destination
    /// instructions and their observed owners for Back/Forward.
    fn navigate_location(
        &mut self,
        address: u64,
        owner: Option<u64>,
        record: bool,
        context: &egui::Context,
    ) {
        self.update_comment_rows();
        let owner = self.definitions.instruction_owner(address).or(owner);
        let explicit = owner.is_some();
        let current_owner = self
            .view()
            .filter(|view| {
                address == view.address
                    || self.listing().contains(address)
                    || self
                        .semantic
                        .mappings
                        .iter()
                        .any(|m| m.addresses.contains(&address))
            })
            .map(|view| view.address);
        let owner = owner
            .or(current_owner)
            .or_else(|| self.comment_owners.get(&address).copied())
            .unwrap_or(address);
        if record {
            // The departure keeps the Program row it leaves.
            self.record_location(address, owner);
        }
        // Explicit: a Program row click sets its row kind afterwards.
        self.program.cursor = None;
        if self
            .info
            .as_ref()
            .is_some_and(|info| !crate::call_analysis::code_address(info, address))
        {
            // Comments can belong to data as well as instructions. Never turn
            // an annotated string/global into a guessed function entry.
            self.reference_focus = None;
            self.select_instruction(address);
            self.tab = Tab::Decode;
            self.request(
                Request::Bytes {
                    address,
                    length: 128,
                },
                context,
            );
            return;
        }
        if record || !matches!(self.tab, Tab::Listing | Tab::Graph) {
            self.tab = Tab::Listing;
        }
        if self.view().is_some_and(|view| view.address == owner) {
            self.select_instruction(address);
            self.pending_listing_scroll = self.listing().position(address);
            if let Some(canvas) = &mut self.canvas {
                canvas.reveal_instruction(address);
            }
            if explicit {
                self.reference_focus = None;
                self.undisplayed_call = self.pending_listing_scroll.is_none().then_some(address);
            }
        } else {
            // The exact destination is bound before lookup, so a stored
            // result selects it as precisely as a delayed reply would.
            self.navigate_to(owner, Some(address), false, context);
        }
    }

    /// Records a Back/Forward step to `address` within `owner`, capturing the
    /// exact departure selection, including an instruction reached by a single
    /// click, for predictable Back/Forward behavior.
    fn record_location(&mut self, address: u64, owner: u64) {
        self.record_destination(crate::linkage_ui::Place::Code(address), owner);
    }

    fn record_destination(&mut self, destination: crate::linkage_ui::Place, owner: u64) {
        self.record_departure(None, destination, owner);
    }

    /// Like [`Self::record_destination`], but `departure`, when given,
    /// replaces the selection as the place being left.
    fn record_departure(
        &mut self,
        departure: Option<crate::linkage_ui::Place>,
        destination: crate::linkage_ui::Place,
        owner: u64,
    ) {
        let address = destination.address();
        if let Some(departure) = departure {
            match self.history.get_mut(self.history_index) {
                Some(previous) => *previous = departure,
                None => {
                    self.history.push(departure);
                    self.history_index = 0;
                }
            }
        }
        if let Some(selected) = self.selected {
            if let Some(view) = graph_view(&self.graph)
                && (selected == view.address
                    || listing_of(&self.graph).contains(selected)
                    || self
                        .semantic
                        .mappings
                        .iter()
                        .any(|m| m.addresses.contains(&selected)))
            {
                self.comment_owners.insert(selected, view.address);
            }
            if departure.is_none()
                && let Some(place) = self.current_place()
                && let Some(previous) = self.history.get_mut(self.history_index)
            {
                *previous = place;
            }
        }
        self.history.truncate(self.history_index + 1);
        if self.history.last() != Some(&destination) {
            self.history.push(destination);
        }
        if self.history.len() > 256 {
            self.history.remove(0);
        }
        self.history_index = self.history.len().saturating_sub(1);
        if owner != address {
            self.comment_owners.insert(address, owner);
        }
        self.comment_owners.retain(|pc, _| {
            self.history.iter().any(|place| place.address() == *pc)
                || self
                    .session
                    .as_ref()
                    .is_some_and(|s| s.annotations.contains_key(pc))
        });
    }

    fn open_comment(&mut self, address: u64) {
        self.select_instruction(address);
        self.annotations_open = true;
        self.focus_comment = true;
    }

    fn annotation_browser(&mut self, ui: &mut egui::Ui) {
        self.update_comment_rows();
        ui.horizontal(|ui| {
            ui.add(
                TextEdit::singleline(&mut self.annotation_browser.query)
                    .hint_text("Filter address, label or comment")
                    .char_limit(256),
            );
            ui.checkbox(&mut self.annotation_browser.comments_only, "Comments only");
        });
        if let Some(session) = &self.session {
            self.annotation_browser
                .update(self.generation, self.revision, &session.annotations);
        }
        ui.weak(format!(
            "{} annotations",
            self.annotation_browser.filtered.len()
        ));
        let mut jump = None;
        let row = ui.text_style_height(&egui::TextStyle::Monospace) + 5.0;
        ScrollArea::both()
            .id_salt("annotation-browser")
            .max_height(200.0)
            .auto_shrink([false, false])
            .show_rows(
                ui,
                row,
                self.annotation_browser.filtered.len(),
                |ui, rows| {
                    for row in rows {
                        let entry =
                            &self.annotation_browser.entries[self.annotation_browser.filtered[row]];
                        ui.horizontal(|ui| {
                            if ui
                                .selectable_label(
                                    self.selected == Some(entry.address),
                                    RichText::new(format!("{:08x}", entry.address)).monospace(),
                                )
                                .on_hover_text("Go to address.")
                                .clicked()
                            {
                                jump = Some((entry.address, false));
                            }
                            if ui.small_button("Edit").clicked() {
                                jump = Some((entry.address, true));
                            }
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!("{}  {}", entry.label, entry.comment))
                                        .color(theme::SYNTAX_COMMENT),
                                )
                                .wrap_mode(egui::TextWrapMode::Extend),
                            );
                        });
                    }
                },
            );
        if let Some((address, edit)) = jump {
            self.navigate_annotation(address, true, ui.ctx());
            if edit {
                self.open_comment(address);
            }
        }
    }

    fn decompiler_call_target(&self, byte: usize) -> Option<u64> {
        match self.semantics().token_at(byte)?.kind {
            TokenKind::Call { target } => Some(target),
            _ => None,
        }
    }

    /// Only reached for a verified call token or the open function. Show
    /// the formal declaration even when the printer exposes a hidden result.
    fn signature_hover(&self, ui: &mut egui::Ui, entry: u64) {
        let Some(sig) = self
            .session
            .as_ref()
            .and_then(|s| s.signatures.iter().find(|s| s.function == entry))
        else {
            return;
        };
        ui.set_max_width(460.0);
        if let Some(status) = self.signature_status(entry) {
            ui.colored_label(theme::WARNING, &status.reason);
        }
        ui.weak(format!("Saved prototype · {}", sig.convention.label()));
        let describe =
            |ty: signatures::SignatureType| crop(&self.types.store().describe_type(&ty.ty()), 96);
        let name = self
            .function_names(entry)
            .map_or("function", |(name, _)| name);
        let mut params = sig
            .parameters
            .iter()
            .map(|p| format!("{} {}", describe(p.ty), p.name))
            .collect::<Vec<_>>()
            .join(", ");
        if params.is_empty() {
            params = "void".into();
        }
        let declaration = format!(
            "{} {}({params})",
            describe(sig.return_type),
            crop(name, MAX_HOVER_NAME)
        );
        ui.add(egui::Label::new(egui::RichText::new(crop(&declaration, 1024)).monospace()).wrap());
    }

    fn side_panel(&mut self, ui: &mut egui::Ui) {
        let context = ui.ctx().clone();
        #[derive(Clone, Copy)]
        enum Action {
            Copy,
            Refresh,
            Auto,
            Signature,
            Pin,
            Evidence,
            ExpandAll,
            Warnings,
        }
        let warnings = &semantics_of(&self.code).warnings;
        let mut actions = vec![
            theme::DockAction {
                id: Action::Copy,
                label: "Copy",
                tooltip: "Copy full pseudocode",
                enabled: true,
                priority: 0,
                kind: theme::DockActionKind::Button,
            },
            theme::DockAction {
                id: Action::Refresh,
                label: "Refresh",
                tooltip: "Refresh pseudocode",
                enabled: true,
                priority: 1,
                kind: theme::DockActionKind::Button,
            },
            theme::DockAction {
                id: Action::Pin,
                label: if self.can_unpin_decompiler() {
                    "Unpin"
                } else {
                    "Pin"
                },
                tooltip: "Keep this function in a tab for this binary (up to 8)",
                enabled: self.can_pin_decompiler() || self.can_unpin_decompiler(),
                priority: 5,
                kind: theme::DockActionKind::Button,
            },
            theme::DockAction {
                id: Action::Signature,
                label: "Signature…",
                tooltip: "Edit return type, ordered parameters and current image ABI",
                enabled: self.graph.is_some() && self.signature_replay.is_none(),
                priority: 4,
                kind: theme::DockActionKind::Button,
            },
            theme::DockAction {
                id: Action::Auto,
                label: "Auto",
                tooltip: "Automatically decompile selected functions",
                enabled: true,
                priority: 3,
                kind: theme::DockActionKind::Toggle(self.auto_decompile),
            },
            theme::DockAction {
                id: Action::Evidence,
                label: "Evidence",
                tooltip: "Inspect inferred calls, variable storage and C++ virtual tables",
                enabled: self.can_toggle_decompiler_evidence(),
                priority: 7,
                kind: theme::DockActionKind::Toggle(self.decompiler_evidence_open()),
            },
        ];
        if self.can_expand_decompiler() {
            actions.push(theme::DockAction {
                id: Action::ExpandAll,
                label: "Expand all",
                tooltip: "Expand this function's collapsed pseudocode blocks",
                enabled: true,
                priority: 6,
                kind: theme::DockActionKind::Button,
            });
        }
        if !warnings.is_empty() {
            actions.push(theme::DockAction {
                id: Action::Warnings,
                label: "Warnings",
                tooltip: "Decompiler warnings",
                enabled: true,
                priority: 2,
                kind: theme::DockActionKind::Warnings(warnings),
            });
        }
        let pane = self.draggable_pane(ui.ctx(), theme::DockPane::Decompiler);
        let action = theme::pane_header(
            ui,
            "Decompiler",
            self.saved_analysis
                .then_some(("Saved analysis", "Saved pseudocode; Refresh to recompute.")),
            &actions,
            pane,
        );
        match action {
            Some(Action::Copy) => {
                if let Some(code) = &self.code {
                    context.copy_text(self.integer_formats.copy(code, 0..code.text().len()));
                }
            }
            Some(Action::Refresh) => self.refresh_decompilation(&context),
            Some(Action::Auto) => self.auto_decompile = !self.auto_decompile,
            Some(Action::Pin) if self.can_unpin_decompiler() => self.unpin_decompiler(),
            Some(Action::Pin) => self.pin_decompiler(),
            Some(Action::Evidence) => self.toggle_decompiler_evidence(),
            Some(Action::ExpandAll) => self.expand_decompiler(),
            Some(Action::Signature) => self.begin_signature_editor(),
            Some(Action::Warnings) | None => {}
        }
        self.show_decompiler_tabs(ui);
        self.show_decompiler_evidence(ui);
        self.update_comment_rows();
        if let Some(error) = &self.signature_error {
            ui.colored_label(theme::WARNING, error);
        }
        if self.signature_replay.is_some() {
            ui.weak("Verifying signatures…");
        }
        if let Some(view) = graph_view(&self.graph) {
            let entry = view.address;
            let (name, raw) = self.function_names(entry).unwrap_or(("function", None));
            let (response, step) = ui
                .horizontal(|ui| {
                    let step = self.variable_use_controls(ui);
                    (function_title(ui, name, raw, entry), step)
                })
                .inner;
            if let Some(forward) = step {
                self.step_variable_use(forward);
            }
            response.context_menu(|ui| {
                if ui.button("Edit signature…").clicked() {
                    self.begin_signature_editor();
                    ui.close();
                }
                if ui.button("Rename / comment…").clicked() {
                    self.open_comment(entry);
                    ui.close();
                }
                if ui.button("Xrefs to this function").clicked() {
                    self.open_xrefs(XrefTarget {
                        address: entry,
                        kind: TargetKind::Function,
                    });
                    ui.close();
                }
            });
            if let Some(name) = self.pdb_name(entry)
                && let Some(source) = &self.debug_source
            {
                ui.add(egui::Label::new(RichText::new(format!("PDB · {name}")).weak()).truncate())
                    .on_hover_text(format!("{name}\n{}", source.description()));
            }
            if let Some(status) = self.signature_status(entry) {
                ui.colored_label(theme::WARNING, "Signature not applied")
                    .on_hover_text(&status.reason);
            } else if self.results.has_signature(entry) {
                ui.weak(if self.signature_replay.is_some() {
                    "Signature pending"
                } else if self.client.is_none() {
                    "Saved signature · worker inactive"
                } else {
                    "Applied signature override"
                })
                .on_hover_ui(|ui| self.signature_hover(ui, entry));
            } else if self.semantics().prototype.is_some() {
                let label = ui.weak(
                    if self.semantics().prototype_source
                        == crate::semantic::PrototypeSource::DebugInfo
                    {
                        "Debug info signature"
                    } else {
                        "Inferred signature"
                    },
                );
                if let Some(source) = &self.debug_source {
                    label.on_hover_text(source.description());
                }
            }
        }
        if self.code.is_none() {
            if self
                .info
                .as_ref()
                .is_some_and(crate::packing::has_upx_warning)
            {
                ui.colored_label(theme::WARNING, "Decompilation unavailable · UPX")
                    .on_hover_text("Unpack a separate copy; see status warnings.");
            } else {
                ui.weak(if self.pending.is_some() {
                    "Decompilation pending…"
                } else {
                    "Select a function."
                });
            }
        }
        let mut navigate = None;
        let mut select_code = None;
        let mut edit_comment = None;
        let mut select_comment = None;
        let mut menu_opened = None;
        let mut menu_chosen = None;
        let code_target = self.pending_code_scroll.take().map(|target| {
            self.comment_rows
                .source_rows
                .get(target)
                .copied()
                .unwrap_or(target)
        });
        let comment_target = self
            .pending_comment_scroll
            .take()
            .and_then(|address| self.comment_rows.comment_rows.get(&address).copied());
        let mut reveal = comment_target.or(code_target);
        let mut toggle = None;
        let mut gutter = 0.0;
        if let Some(code) = self.code.as_deref() {
            reveal = self
                .pseudocode_folds
                .prepare(code, &self.comment_rows, reveal);
            if !code.folds().is_empty() {
                gutter = pseudocode_folds::GUTTER;
            }
        }
        let glyph = theme::glyph_width(ui);
        theme::rows::<()>(
            ui,
            ("decompiler-text", self.view().map(|view| view.address)),
            self.pseudocode_folds.count(&self.comment_rows),
            CODE_ROW_HEIGHT,
            self.code_chars as f32 * glyph + gutter + 12.0,
            reveal,
            |ui, display_row, rect| {
                let display_row = self.pseudocode_folds.row(display_row);
                let builder = egui::UiBuilder::new()
                    .id_salt(("code-row", display_row, self.code_text_revision))
                    .max_rect(rect.with_min_x(rect.left() + gutter + 6.0))
                    .layout(egui::Layout::left_to_right(egui::Align::Center));
                ui.scope_builder(builder, |ui| {
                    let index = match self.comment_rows.rows[display_row] {
                        CodeRow::Source(index) => index,
                        CodeRow::UnmappedHeading => {
                            ui.colored_label(theme::WARNING, "Comments without visible code");
                            return;
                        }
                        CodeRow::Comment(address) => {
                            if let Some(preview) = self.annotation_browser.comments.get(&address) {
                                let response = ui
                                    .add(
                                        egui::Label::new(
                                            RichText::new(format!("// {address:08x}: {preview}"))
                                                .monospace()
                                                .color(theme::SYNTAX_COMMENT),
                                        )
                                        .sense(egui::Sense::click())
                                        .wrap_mode(egui::TextWrapMode::Extend),
                                    )
                                    .on_hover_text("Double-click to view or edit the full comment");
                                if response.clicked() {
                                    select_comment = Some(address);
                                }
                                if response.double_clicked() {
                                    edit_comment = Some(address);
                                }
                                response.context_menu(|ui| {
                                    if ui.button("Edit comment…").clicked() {
                                        edit_comment = Some(address);
                                        ui.close();
                                    }
                                });
                            }
                            return;
                        }
                    };
                    let Some(code) = self.code.as_deref() else {
                        return;
                    };
                    let hidden = self
                        .pseudocode_folds
                        .control(ui, rect, code, index, &mut toggle);
                    let (start, end) = code.lines()[index];
                    let line = code.text()[start..end].trim_end_matches(['\n', '\r']);
                    let visible = decompiler_line_len(line);
                    let mut job = code.highlighted().selected_line_job(
                        code.text(),
                        start..start + visible,
                        13.0,
                        &self.semantic.ranges,
                    );
                    crate::highlight::HighlightedCode::overlay_uses(
                        &mut job,
                        start..start + visible,
                        &self.variable_uses.ranges,
                    );
                    let projection = self.integer_formats.layout(code, start, &mut job);
                    let display_len = job.text.len();
                    if visible < line.len() {
                        job.append(
                            "…",
                            0.0,
                            egui::TextFormat {
                                font_id: egui::FontId::monospace(13.0),
                                color: theme::TEXT,
                                ..Default::default()
                            },
                        );
                    }
                    if let Some(count) = hidden {
                        job.append(
                            &format!("  … {count} hidden"),
                            0.0,
                            egui::TextFormat {
                                font_id: egui::FontId::monospace(13.0),
                                color: theme::MUTED,
                                ..Default::default()
                            },
                        );
                    }
                    let galley = ui.fonts_mut(|fonts| fonts.layout_job(job));
                    let response = ui.add(
                        egui::Label::new(galley.clone())
                            .selectable(true)
                            .wrap_mode(egui::TextWrapMode::Extend),
                    );
                    let mut pointer_byte = None;
                    if response.hovered()
                        && let Some(pointer) = context.pointer_hover_pos()
                    {
                        pointer_byte = decompiler_byte_at(
                            &galley,
                            &galley.text()[..display_len],
                            pointer.x - response.rect.left(),
                        )
                        .map(|at| start + projection.source(at));
                        if let Some(target) =
                            pointer_byte.and_then(|byte| self.decompiler_call_target(byte))
                        {
                            let clicked = response.double_clicked();
                            let go = format!("Double-click to go to {target:#x}");
                            let hover = match self.function_names(target) {
                                Some((_, Some(raw))) => {
                                    format!("{}\n{go}", crop(raw, MAX_HOVER_NAME))
                                }
                                _ => go,
                            };
                            response
                                .clone()
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .on_hover_ui(|ui| {
                                    self.signature_hover(ui, target);
                                    ui.label(hover);
                                });
                            if clicked {
                                navigate = Some(target);
                            }
                        } else if let Some(byte) = pointer_byte {
                            self.decompiler_type_hover(&response, byte);
                        }
                    }
                    // Clear any previous token when clicking past the text or on
                    // the ellipsis. Only EOF is guaranteed outside all mappings.
                    let tail = rect.with_min_x(response.rect.right());
                    let tail_clicked = tail.is_positive()
                        && ui
                            .interact(tail, response.id.with("line-end"), egui::Sense::CLICK)
                            .clicked();
                    if response.clicked() || tail_clicked {
                        select_code = Some(pointer_byte.unwrap_or(code.text().len()));
                    }
                    // Egui retains context menus after the pointer leaves the row,
                    // so the clicked line and byte are captured once.
                    let source = MenuSource::Code {
                        entry: code.address(),
                        line: index,
                        byte: pointer_byte,
                    };
                    if let Some(source) = self.menu_shown(&response, source, &mut menu_opened) {
                        response.context_menu(|ui| self.menu_body(ui, source, &mut menu_chosen));
                    }
                });
                None
            },
        );
        self.finish_menu(menu_opened, menu_chosen, &context);
        if let Some(index) = toggle
            && let Some(code) = &self.code
        {
            if self.pseudocode_folds.toggle(code, index) {
                self.code_text_revision = self.code_text_revision.wrapping_add(1);
            } else {
                self.status = "Collapse limit reached. Expand a block first.".into();
            }
        } else if let Some(target) = navigate {
            self.navigate(target, true, &context);
        } else if let Some(address) = edit_comment {
            self.open_comment(address);
        } else if let Some(address) = select_comment {
            self.select_instruction(address);
            self.pending_listing_scroll = self.listing().position(address);
            if let Some(canvas) = &mut self.canvas {
                canvas.reveal_instruction(address);
            }
        } else if let Some(byte) = select_code {
            self.select_decompiled_byte(byte);
            if matches!(
                self.semantics().token_at(byte).map(|t| &t.kind),
                Some(TokenKind::Local { local: None })
            ) {
                self.status =
                    "Local rename unsupported: select a verified local-variable token; refresh legacy pseudocode if needed".into();
            }
        }
    }

    fn annotation_editor(&mut self, ui: &mut egui::Ui) {
        let context = ui.ctx().clone();
        let Some(address) = self.selected else {
            return;
        };
        if self.editor_address != Some(address) {
            self.editor_address = Some(address);
            self.comment_edit = self
                .session
                .as_ref()
                .and_then(|session| session.annotations.get(&address))
                .map(|annotation| annotation.comment.clone())
                .unwrap_or_default();
            self.name_edit = self
                .view()
                .and_then(|view| function_at(&self.info.as_ref()?.functions, view.address))
                .map(|function| function.name.clone())
                .unwrap_or_default();
        }
        ui.label(format!("Selected address {address:#x}"));
        if let Some(function) = self.view().map(|view| view.address) {
            ui.label(format!("Function {function:#x}"));
            ui.add(
                TextEdit::singleline(&mut self.name_edit)
                    .hint_text("Function name")
                    .char_limit(256),
            );
            if ui.button("Rename function").clicked() {
                let name = self.name_edit.clone();
                if let Err(error) = self.rename_at(function, &name, &context) {
                    self.status = error;
                }
            }
            if ui.button("Edit function signature…").clicked() {
                self.begin_signature_editor();
            }
        }
        let comment = ScrollArea::vertical()
            .id_salt("comment-editor")
            .max_height(180.0)
            .show(ui, |ui| {
                ui.add(
                    TextEdit::multiline(&mut self.comment_edit)
                        .hint_text("Comment at selected address")
                        .desired_rows(4)
                        .char_limit(crate::session::MAX_COMMENT_BYTES),
                )
            })
            .inner;
        if self.focus_comment {
            comment.request_focus();
            self.focus_comment = false;
        }

        if ui.button("Apply comment").clicked() {
            let mut annotation = self
                .session
                .as_ref()
                .and_then(|session| session.annotations.get(&address))
                .cloned()
                .unwrap_or_default();
            annotation.comment = self.comment_edit.clone();
            if annotation.comment.len() > crate::session::MAX_COMMENT_BYTES {
                self.status = "Comment exceeds the 64 KiB limit".into();
            } else if self.session.as_ref().is_some_and(|s| {
                !s.annotations.contains_key(&address)
                    && s.annotations.len() >= crate::session::MAX_ANNOTATIONS
            }) {
                self.status = "Annotation limit reached (10000)".into();
            } else {
                self.edit_annotation(address, annotation);
            }
        }
        if ui.button("Decode 128 bytes here").clicked() {
            self.request(
                Request::Bytes {
                    address,
                    length: 128,
                },
                &context,
            );
        }
        if let Some(annotation) = self
            .session
            .as_ref()
            .and_then(|session| session.annotations.get(&address))
        {
            ScrollArea::vertical()
                .id_salt("decoded-annotations")
                .max_height(120.0)
                .show(ui, |ui| {
                    for decoded in &annotation.decoded {
                        ui.label(format!(
                            "{}: {}",
                            decoded.operation,
                            crop(&decoded.text, 400)
                        ));
                    }
                });
        }
    }

    /// Opens the exact source instruction of reference evidence in its owner,
    /// recording that instruction rather than the owner's entry in history.
    fn navigate_reference(&mut self, caller: u64, pc: u64, context: &egui::Context) {
        self.navigate_location(pc, Some(caller), true, context);
        self.tab = Tab::Listing;
    }

    fn xref_key(&self) -> XrefKey {
        (
            self.generation,
            self.selection_generation,
            self.revision,
            self.reference_revision,
        )
    }

    /// Inspects references to exactly `target`, independent of the displayed
    /// function, until Current function is chosen.
    fn open_xrefs(&mut self, target: XrefTarget) {
        self.xref_choices = None;
        self.xref_target = Some(target);
        self.reference_query = format!("{:x}", target.address);
        self.reference_filter.clear();
        let data_address = self
            .info
            .as_ref()
            .is_some_and(|info| !crate::call_analysis::code_address(info, target.address));
        self.reference_data = match self.call_index.as_deref() {
            _ if target.kind.prefers_data() || data_address => true,
            Some(index) => {
                let counts = crate::xrefs::counts(index, target.address);
                counts.calls == 0 && counts.data() > 0
            }
            None => false,
        };
        self.tab = Tab::References;
    }

    /// Exact targets of the current selection: a chosen call token, else the
    /// call and data evidence of every selected instruction in the displayed
    /// function, else the selected address itself.
    fn selection_xref_targets(&self) -> TargetSet {
        if let Some(item) = self.linkage_target() {
            return self.linkage_xref_targets(item);
        }
        if let Some(address) = self.string_target() {
            return TargetSet::single(XrefTarget {
                address,
                kind: TargetKind::StringStart,
            });
        }
        if let Some(target) = self.selected_call {
            return TargetSet::single(XrefTarget {
                address: target,
                kind: TargetKind::CallTarget,
            });
        }
        let mut set = TargetSet::default();
        let pcs: Vec<u64> = if self.semantic.addresses.is_empty() {
            self.selected.into_iter().collect()
        } else {
            self.semantic.addresses.iter().copied().collect()
        };
        if let Some(view) = self.view() {
            set = crate::xrefs::instruction_targets(
                self.info.as_ref().map(|info| (info, view)),
                self.call_index.as_deref(),
                view.address,
                pcs.iter().copied().filter(|pc| {
                    *pc == view.address
                        || self.listing().contains(*pc)
                        || self
                            .semantic
                            .mappings
                            .iter()
                            .any(|m| m.addresses.contains(pc))
                }),
            );
        }
        if set.targets.is_empty() {
            let function = self.view().map(|view| view.address);
            if let Some(address) = self.selected.or(function) {
                let entry = Some(address) == function
                    || self
                        .info
                        .as_ref()
                        .is_some_and(|info| function_at(&info.functions, address).is_some());
                set = TargetSet::single(XrefTarget {
                    address,
                    kind: if entry {
                        TargetKind::Function
                    } else {
                        TargetKind::Address
                    },
                });
            }
        }
        set
    }

    /// The exact start of the string row last chosen in Strings or the
    /// program tree, while it is still the selection and no code view has
    /// taken focus. Listing and Graph keep their code-selection scope.
    fn string_target(&self) -> Option<u64> {
        self.string_focus
            .filter(|&(generation, address)| {
                generation == self.generation
                    && self.selected == Some(address)
                    && !matches!(self.tab, Tab::Listing | Tab::Graph)
            })
            .map(|(_, address)| address)
    }

    /// Selects a string row's start and makes it the X target.
    fn select_string(&mut self, address: u64) {
        self.select_instruction(address);
        self.string_focus = Some((self.generation, address));
    }

    /// The linkage row last selected in the Symbol Tree, while it is still
    /// the selection.
    fn linkage_target(&self) -> Option<crate::linkage_ui::LinkageItem> {
        self.linkage.selected().filter(|_| self.linkage_focus)
    }

    fn show_selection_xrefs(&mut self) {
        let set = self.selection_xref_targets();
        if set.targets.is_empty() && self.linkage_target().is_some() {
            // Forwarders and unresolved entries have no address to query.
            return;
        }
        match set.targets.as_slice() {
            [] => self.status = "Select an instruction, function or address first".into(),
            [target] if set.omitted() == 0 => self.open_xrefs(*target),
            _ => {
                self.xref_choices = Some(XrefChoices {
                    key: self.xref_key(),
                    set,
                });
                self.tab = Tab::References;
            }
        }
    }

    /// Display label for an exact function entry; never reference evidence.
    fn reference_name(&self, address: u64) -> Option<&str> {
        self.function_names(address).map(|(shown, _)| shown)
    }

    /// [`function_display`] for an exact inventory entry.
    fn pdb_name(&self, address: u64) -> Option<&str> {
        let i = self
            .debug_names
            .binary_search_by_key(&address, |name| name.entry)
            .ok()?;
        Some(&self.debug_names[i].name)
    }

    fn function_names(&self, address: u64) -> Option<(&str, Option<&str>)> {
        let function = function_at(&self.info.as_ref()?.functions, address)?;
        Some(function_display(
            self.session.as_ref(),
            self.symbols(),
            function,
        ))
    }

    /// The adopted symbol-name table of the displayed binary.
    fn symbols(&self) -> Option<&crate::symbol_names::SymbolNames> {
        self.symbol_names
            .as_ref()
            .filter(|(generation, _)| *generation == self.generation)
            .map(|(_, names)| names.as_ref())
    }

    /// A worker announced its open-time table. A replacement worker for the
    /// same image keeps an adopted table or continues an unfinished one.
    fn begin_symbol_names(&mut self, summary: Option<crate::model::SymbolNameSummary>) {
        let Some(summary) = summary else {
            self.symbol_fetch = None;
            return;
        };
        let generation = self.generation;
        if self
            .symbols()
            .is_some_and(|names| names.digest() == summary.digest)
            || self
                .symbol_failed
                .as_ref()
                .is_some_and(|failed| *failed == (generation, summary.digest.clone()))
        {
            self.symbol_fetch = None;
            return;
        }
        if let Some(fetch) = &mut self.symbol_fetch
            && fetch.generation == generation
            && *fetch.pages.summary() == summary
        {
            fetch.epoch = self.worker_epoch;
            return;
        }
        self.symbol_fetch = match crate::symbol_names::SymbolNameFetch::new(summary) {
            Ok(pages) => Some(SymbolFetch {
                generation,
                epoch: self.worker_epoch,
                pages,
            }),
            Err(error) => {
                self.status = error;
                None
            }
        };
        self.adopt_symbol_names();
    }

    /// Adopts a completely received table; partial pages are never displayed.
    fn adopt_symbol_names(&mut self) {
        if self
            .symbol_fetch
            .as_ref()
            .is_none_or(|fetch| fetch.pages.cursor().is_some())
        {
            return;
        }
        let fetch = self.symbol_fetch.take().expect("checked symbol fetch");
        if let Some(names) = fetch.pages.finish() {
            crate::performance::event("symbol_names_retained_bytes", names.retained_bytes() as u64);
            self.symbol_names = Some((fetch.generation, Arc::new(names)));
            self.symbol_revision = self.symbol_revision.wrapping_add(1);
            self.rebuild_filter();
        }
    }

    /// Requests the next page while the worker is otherwise idle; user
    /// actions and replays go first, discovery and scans afterwards.
    fn pump_symbol_names(&mut self) {
        if self.client.is_none()
            || self.pending.is_some()
            || self.opening.is_some()
            || !self.queue.is_empty()
            || self.signature_replay.is_some()
            || self.discovery_job.is_some()
            || self.deferred_discovery.is_some()
            || self.discovery_bytes.is_some()
            || self.results.preparing()
        {
            return;
        }
        let Some(cursor) = self
            .symbol_fetch
            .as_ref()
            .filter(|fetch| fetch.generation == self.generation && fetch.epoch == self.worker_epoch)
            .and_then(|fetch| fetch.pages.cursor())
        else {
            return;
        };
        self.send_direct(Request::SymbolNames { cursor });
    }

    fn receive_symbol_names(
        &mut self,
        cursor: usize,
        page: crate::model::SymbolNamePage,
        context: &egui::Context,
    ) {
        let Some(fetch) = self.symbol_fetch.as_mut().filter(|fetch| {
            fetch.generation == self.generation
                && fetch.epoch == self.worker_epoch
                && fetch.pages.cursor() == Some(cursor)
        }) else {
            // Another binary or table replaced this request; drop the page.
            return;
        };
        let accepted = if page.cursor != cursor {
            Err("Symbol-name page answers another cursor".into())
        } else if let Some(info) = &self.info {
            fetch.pages.accept(page, info)
        } else {
            Err("Symbol-name page has no image".into())
        };
        if let Err(error) = accepted {
            let digest = fetch.pages.summary().digest.clone();
            self.symbol_failed = Some((fetch.generation, digest));
            self.symbol_fetch = None;
            self.stop_worker();
            self.status = format!("Invalid worker response: symbol names: {error}; worker stopped");
            return;
        }
        self.adopt_symbol_names();
        context.request_repaint();
    }

    /// Requests the next import/export page while the worker is otherwise
    /// idle, after symbol names; user actions, replays and adoption go first.
    fn pump_linkage(&mut self) {
        if self.client.is_none()
            || self.pending.is_some()
            || self.opening.is_some()
            || !self.queue.is_empty()
            || self.signature_replay.is_some()
            || self.discovery_job.is_some()
            || self.deferred_discovery.is_some()
            || self.discovery_bytes.is_some()
            || self.results.preparing()
        {
            return;
        }
        if let Some(request) = self.linkage.request(self.generation, self.worker_epoch) {
            self.send_direct(request);
        }
    }

    fn receive_linkage(
        &mut self,
        cursor: usize,
        digest: Option<String>,
        summary: crate::linkage::LinkageSummary,
        page: crate::linkage::LinkagePage,
        context: &egui::Context,
    ) {
        let Some(info) = &self.info else {
            return;
        };
        let received = self.linkage.receive(
            self.generation,
            self.worker_epoch,
            cursor,
            digest.as_deref(),
            summary,
            page,
            info,
        );
        match received {
            Ok(crate::linkage_ui::Received::Stale | crate::linkage_ui::Received::Pending) => {}
            Ok(crate::linkage_ui::Received::Complete(linkage)) => {
                // Charged while the presentation is prepared from it.
                if self.results.set_linkage_bytes(linkage.retained_bytes()) {
                    self.linkage.build(linkage, context);
                } else {
                    self.fail_linkage();
                }
            }
            Err(error) => {
                self.fail_linkage();
                self.stop_worker();
                self.status = format!("Invalid worker response: linkage: {error}; worker stopped");
                return;
            }
        }
        context.request_repaint();
    }

    /// Adopts a finished background presentation within the session budget.
    fn poll_linkage(&mut self) {
        match self.linkage.poll() {
            crate::linkage_ui::Polled::Idle => {}
            crate::linkage_ui::Polled::Ready(bytes) => {
                self.source_epochs.bump_linkage();
                crate::performance::event("linkage_retained_bytes", bytes as u64);
                if !self.results.set_linkage_bytes(bytes) {
                    self.fail_linkage();
                }
            }
            crate::linkage_ui::Polled::Failed => self.fail_linkage(),
        }
    }

    /// A worker that timed out or died serving the table is not asked again
    /// for this binary, so the table cannot keep restarting workers.
    fn fail_pending_linkage(&mut self) {
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| matches!(pending.request, Request::Linkage { .. }))
        {
            self.fail_linkage();
        }
    }

    fn fail_linkage(&mut self) {
        self.source_epochs.bump_linkage();
        self.linkage.fail();
        self.linkage_focus = false;
        self.results.set_linkage_bytes(0);
    }

    fn pointer_width(&self) -> u64 {
        self.info
            .as_ref()
            .and_then(|info| crate::architecture::properties(&info.architecture))
            .map_or(1, |(pointer, _)| pointer)
    }

    /// Single click on a linkage row: it becomes the X target. The code
    /// selection, and so the Back/Forward departure point, stays where it was;
    /// tokens chosen in code views no longer apply.
    fn select_linkage(&mut self, item: crate::linkage_ui::LinkageItem) {
        self.clear_variable_uses();
        self.string_focus = None;
        self.selected_call = None;
        self.selected_call_byte = None;
        self.xref_choices = None;
        self.selected_local = None;
        self.selected_global = None;
        self.decompiler_rename_context = false;
        self.linkage.select(item);
        self.linkage_focus = true;
    }

    /// Double click: code through function navigation, slots and data in Hex.
    /// Entries without an address only become selected.
    fn open_linkage(&mut self, item: crate::linkage_ui::LinkageItem, context: &egui::Context) {
        let place = self.linkage.prepared().and_then(|prepared| {
            crate::linkage_ui::destination(prepared.linkage(), item, self.pointer_width())
        });
        match place {
            Some(place) => self.open_linkage_place(item, place, context),
            None => self.select_linkage(item),
        }
    }

    fn open_linkage_place(
        &mut self,
        item: crate::linkage_ui::LinkageItem,
        place: crate::linkage_ui::Place,
        context: &egui::Context,
    ) {
        self.linkage.select(item);
        match place {
            crate::linkage_ui::Place::Code(address) => {
                self.navigate_location(address, None, true, context);
            }
            crate::linkage_ui::Place::Data { address, length } => {
                // A slot or data export lands on its Program row.
                if address == 0 || !self.land_destination(address, length, true, context) {
                    self.navigate_data(address, length, context);
                }
            }
            crate::linkage_ui::Place::Listing { address, .. } => {
                if address == 0 || !self.land_destination(address, 1, true, context) {
                    self.navigate_data(address, 1, context);
                }
            }
        }
        // X now follows the destination's selection.
        self.linkage_focus = false;
    }

    /// Opens a slot or data object in Hex at exactly `address`, selecting up
    /// to `length` file-backed bytes. It is recorded for Back/Forward and is
    /// never treated as a function entry.
    fn navigate_data(&mut self, address: u64, length: u64, context: &egui::Context) {
        if address == 0 {
            return;
        }
        self.record_destination(crate::linkage_ui::Place::Data { address, length }, address);
        self.open_data(address, length, context);
    }

    fn open_data(&mut self, address: u64, length: u64, context: &egui::Context) {
        if self.data_location.is_none() {
            self.code_selection = self.selected;
        }
        self.selection_generation = self.selection_generation.wrapping_add(1);
        // Data navigation supersedes function work, a recovery included,
        // before any Hex bytes are requested.
        self.retire_function_work();
        self.reference_focus = None;
        self.set_selected_address(address);
        self.semantic.addresses.clear();
        self.semantic.ranges.clear();
        self.data_location = Some((address, length));
        let action = {
            let Some(info) = &self.info else { return };
            self.hex.go_to_span(address, length, &info.sections)
        };
        self.tab = Tab::Hex;
        if let Some(action) = action {
            self.handle_hex_action(action, context);
        }
    }

    /// Exact X targets of the selected linkage row: one address opens
    /// References directly, several use the bounded chooser.
    fn linkage_xref_targets(&self, item: crate::linkage_ui::LinkageItem) -> TargetSet {
        let Some(prepared) = self.linkage.prepared() else {
            return TargetSet::default();
        };
        let functions = self.info.as_ref().map(|info| info.functions.as_slice());
        TargetSet::from_targets(
            crate::linkage_ui::places(prepared.linkage(), item, self.pointer_width())
                .into_iter()
                .map(|place| match place {
                    crate::linkage_ui::Place::Code(address) => XrefTarget {
                        address,
                        kind: if functions.is_some_and(|f| function_at(f, address).is_some()) {
                            TargetKind::Function
                        } else {
                            TargetKind::Address
                        },
                    },
                    crate::linkage_ui::Place::Data { address, .. } => XrefTarget {
                        address,
                        kind: TargetKind::DataAccess,
                    },
                    crate::linkage_ui::Place::Listing { address, .. } => XrefTarget {
                        address,
                        kind: TargetKind::Address,
                    },
                }),
        )
    }

    fn read_data_reference(&mut self, target: u64, size: u32, context: &egui::Context) {
        // This action requests bytes; a memory target never becomes a function
        // or a guessed instruction/pseudocode link. Retain code selection and
        // project context; Decode carries the byte source's own exact address.
        self.xref_target = Some(XrefTarget {
            address: target,
            kind: TargetKind::DataAccess,
        });
        self.reference_query = format!("{target:x}");
        self.request(
            Request::Bytes {
                address: target,
                length: size as usize,
            },
            context,
        );
    }

    /// Target controls, explicit choices and the inspected scope shared by
    /// the call and data views. Returns the scope address and whether it was
    /// chosen explicitly rather than followed from the displayed function.
    fn reference_scope(&mut self, ui: &mut egui::Ui) -> Option<(u64, bool)> {
        if self
            .xref_choices
            .as_ref()
            .is_some_and(|choices| choices.key != self.xref_key())
        {
            self.xref_choices = None;
        }
        if let Some(choices) = &self.xref_choices {
            let mut chosen = None;
            let mut dismiss = false;
            ui.horizontal_wrapped(|ui| {
                ui.label("Targets");
                for target in &choices.set.targets {
                    let name = self
                        .reference_name(target.address)
                        .map_or(String::new(), |name| format!("  {}", crop(name, 60)));
                    if ui
                        .button(format!(
                            "{} {:x}{name}",
                            target.kind.label(),
                            target.address
                        ))
                        .clicked()
                    {
                        chosen = Some(*target);
                    }
                }
                if choices.set.omitted() > 0 {
                    ui.weak(format!("+{} omitted", choices.set.omitted()))
                        .on_hover_text("Select fewer instructions to list every target.");
                }
                if ui.small_button("Dismiss").clicked() {
                    dismiss = true;
                }
            });
            if let Some(target) = chosen {
                self.open_xrefs(target);
            } else if dismiss {
                self.xref_choices = None;
            }
        }
        if let Some(target) = self.xref_target {
            let name = self
                .reference_name(target.address)
                .map_or(String::new(), |name| format!("  {}", crop(name, 80)));
            ui.label(
                RichText::new(format!(
                    "References to {} {:#x}{name}",
                    target.kind.label(),
                    target.address
                ))
                .monospace()
                .color(theme::BLUE),
            );
            if target.kind == TargetKind::StringStart {
                ui.weak("Exact start").on_hover_text(
                    "First-byte references only; excludes interior bytes and loaded pointers.",
                );
            }
            Some((target.address, true))
        } else if let Some(function) = self.view().map(|view| view.address) {
            let name = self
                .reference_name(function)
                .map_or(String::new(), |name| format!("  {}", crop(name, 80)));
            ui.label(
                RichText::new(format!("Function {function:#x}{name}"))
                    .monospace()
                    .color(theme::BLUE),
            );
            Some((function, false))
        } else {
            theme::empty_state(ui, "Select a function or enter an address");
            None
        }
    }

    /// Rows for the current inputs, recomputed only when one changes.
    fn refresh_reference_rows(&mut self, scope: u64, explicit: bool) {
        let key = ReferenceRowsKey {
            generation: self.generation,
            references: self.reference_revision,
            revision: self.revision,
            names: self.symbol_revision,
            data: self.reference_data,
            scope: Some(scope),
            explicit,
            direction: self.reference_direction,
            access: self.reference_access,
            filter: self.reference_filter.clone(),
        };
        if self
            .reference_rows
            .as_ref()
            .is_some_and(|rows| rows.key == key)
        {
            return;
        }
        let Some(index) = &self.call_index else {
            self.reference_rows = None;
            return;
        };
        let filter = crate::xrefs::TextFilter::new(&self.reference_filter);
        let name = |address| self.reference_name(address);
        let (calls, data) = if self.reference_data {
            let scope = if explicit {
                crate::xrefs::DataScope::StartingAt(scope)
            } else {
                crate::xrefs::DataScope::From(scope)
            };
            (
                Vec::new(),
                crate::xrefs::data_rows(index, scope, self.reference_access, &filter, name),
            )
        } else {
            (
                crate::xrefs::call_rows(index, scope, self.reference_direction, &filter, name),
                Vec::new(),
            )
        };
        self.reference_rows = Some(ReferenceRows { key, calls, data });
    }

    fn reference_filter_field(&mut self, ui: &mut egui::Ui) {
        ui.add(
            TextEdit::singleline(&mut self.reference_filter)
                .hint_text("Filter name or address")
                .desired_width(200.0)
                .char_limit(256),
        )
        .on_hover_text("Names are display labels only; they never create references");
    }

    fn data_references_panel(&mut self, ui: &mut egui::Ui, scope: Option<(u64, bool)>) {
        let context = ui.ctx().clone();
        let Some(index) = &self.call_index else {
            theme::empty_state(ui, "Data references not analyzed");
            return;
        };
        if index.report.data.is_none() && index.report.addresses.is_none() {
            theme::empty_state(ui, "Data references unavailable");
            return;
        }
        let report = &index.report;
        ui.horizontal_wrapped(|ui| {
            // Long coverage summaries wrap within the panel.
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
            if self.saved_references {
                ui.colored_label(theme::WARNING, "Saved analysis")
                    .on_hover_text("Saved references; run Discover to recompute.");
            }
            if let Some(data) = &report.data {
                ui.weak(format!(
                    "{} direct accesses · {} unresolved · {} omitted · {} unsupported",
                    data.references.len(),
                    data.unresolved_accesses,
                    data.omitted_accesses,
                    data.unsupported_instructions
                ))
                .on_hover_text(format!(
                    "Examined functions · {} p-code operations · {} candidates. Excludes loaded pointers.",
                    data.operations_charged, data.accesses_examined
                ));
            }
            match &report.addresses {
                Some(addresses) => {
                    ui.weak(format!(
                        "· {} addresses taken",
                        addresses.references.len()
                    ))
                    .on_hover_text(format!(
                        "Concrete addresses formed in registers or stored values · {} candidates · {} omitted. Not proof of pointer use.",
                        addresses.candidates_examined, addresses.omitted_candidates
                    ));
                }
                None => {
                    ui.weak("· Addresses not analyzed")
                        .on_hover_text("Run Discover to recompute.");
                }
            }
            if report.partial
                || report.data.as_ref().is_some_and(|data| data.partial)
                || report.addresses.as_ref().is_some_and(|addresses| addresses.partial)
            {
                ui.colored_label(theme::WARNING, "Partial")
                    .on_hover_text("Work limits, unsupported instructions or incomplete function walks.");
            }
        });
        let Some((address, explicit)) = scope else {
            return;
        };
        ui.horizontal(|ui| {
            theme::tab(ui, &mut self.reference_access, AccessFilter::All, "All");
            theme::tab(ui, &mut self.reference_access, AccessFilter::Read, "Read");
            theme::tab(ui, &mut self.reference_access, AccessFilter::Write, "Write");
            theme::tab(
                ui,
                &mut self.reference_access,
                AccessFilter::Address,
                "Address",
            );
            ui.separator();
            self.reference_filter_field(ui);
        });
        self.refresh_reference_rows(address, explicit);
        let (Some(index), Some(rows)) = (&self.call_index, &self.reference_rows) else {
            return;
        };
        let report = &index.report;
        let rows = rows.data.as_slice();
        ui.horizontal(|ui| {
            ui.label(if explicit {
                format!("{} references starting at {address:#x}", rows.len())
            } else {
                format!("{} references from this function", rows.len())
            })
            .on_hover_text("Examined functions only; empty does not mean no references.");
        });
        let mut source = None;
        let mut read = None;
        let mut target = None;
        let mut open = None;
        let glyph = theme::glyph_width(ui);
        let size_x = 11.0 * glyph;
        let target_x = size_x + 6.0 * glyph;
        let source_x = target_x + 18.0 * glyph;
        let mut sort = std::mem::take(&mut self.table_sorts.data);
        let (_, clicked) = theme::sortable_column_header(
            ui,
            "data-references-header",
            &[
                ("Kind", 0.0),
                ("Size", size_x),
                ("Target", target_x),
                ("Source", source_x),
            ],
            0.0,
            sort.applied(),
        );
        if let Some(column) = clicked {
            sort.click(column);
        }
        let key = self.reference_rows.as_ref().map(|rows| &rows.key);
        if let Some(key) = key {
            sort.prepare(ui.ctx(), key, true, rows, |column, row| {
                data_sort_key(report, *row, column)
            });
        }
        self.table_sorts.data = sort;
        let (Some(index), Some(rows)) = (&self.call_index, &self.reference_rows) else {
            return;
        };
        let report = &index.report;
        let rows = self.table_sorts.data.rows(&rows.data);
        let functions = self.info.as_ref().map(|info| info.functions.as_slice());
        theme::rows::<()>(
            ui,
            "data-references",
            rows.len(),
            theme::ROW_HEIGHT,
            source_x + 60.0 * glyph,
            None,
            |ui, row, rect| {
                let identity = match rows[row] {
                    DataRow::Access(i) => (false, i),
                    DataRow::Address(i) => (true, i),
                };
                // Rows are validated indices into the same immutable report.
                let (function, pc, destination, size, provenance, kind, color) = match rows[row] {
                    DataRow::Access(i) => {
                        let reference = &report.data.as_ref()?.references[i];
                        let (kind, color) = match reference.access {
                            DataAccess::Read => ("Read", theme::EDGE_TRUE),
                            DataAccess::Write => ("Write", theme::SYNTAX_VARIABLE),
                        };
                        (
                            reference.function,
                            reference.address,
                            reference.target,
                            Some(reference.size),
                            reference.provenance,
                            kind,
                            color,
                        )
                    }
                    DataRow::Address(i) => {
                        let reference = &report.addresses.as_ref()?.references[i];
                        (
                            reference.function,
                            reference.address,
                            reference.target,
                            None,
                            reference.provenance,
                            "Address",
                            theme::SYNTAX_KEYWORD,
                        )
                    }
                };
                let propagated = provenance == DataProvenance::Propagated;
                let over_kind = ui
                    .input(|input| input.pointer.hover_pos())
                    .is_some_and(|pos| pos.x < rect.left() + size_x);
                let response = theme::row_response(
                    ui,
                    ui.scope_id().with(("data-reference", identity)),
                    rect,
                    false,
                    false,
                )
                .on_hover_text(match (over_kind, propagated, size) {
                    (true, true, _) => {
                        "* Address from register constants carried from earlier instructions."
                    }
                    (true, false, None) => "Address taken",
                    _ => "Click to open the source instruction",
                });
                let cell = |x: f32, width: f32| {
                    egui::Rect::from_x_y_ranges(
                        rect.left() + x..=rect.left() + x + width,
                        rect.y_range(),
                    )
                };
                let kind = if propagated {
                    format!("{kind}*")
                } else {
                    kind.to_owned()
                };
                theme::cell_text(
                    ui,
                    cell(0.0, size_x),
                    RichText::new(&kind).monospace(),
                    color,
                );
                theme::cell_text(
                    ui,
                    cell(size_x, target_x - size_x),
                    RichText::new(size.map_or_else(|| "—".to_owned(), |size| format!("{size}B")))
                        .monospace(),
                    theme::MUTED,
                );
                theme::cell_text(
                    ui,
                    cell(target_x, source_x - target_x),
                    RichText::new(format!("{destination:x}")).monospace(),
                    theme::SYNTAX_CONSTANT,
                );
                let name = self.reference_name(function);
                theme::cell_text(
                    ui,
                    rect.with_min_x(rect.left() + source_x),
                    RichText::new(format!(
                        "{pc:x} @ {function:x}{}",
                        name.map_or(String::new(), |name| format!(" {}", crop(name, 40)))
                    ))
                    .monospace(),
                    theme::TEXT,
                );
                if response.clicked() {
                    source = Some((function, pc));
                }
                response.context_menu(|ui| {
                    if ui.button("Go to source instruction").clicked() {
                        source = Some((function, pc));
                        ui.close();
                    }
                    // A taken code address opens only an established entry;
                    // other bytes are inspected, never made a function.
                    if functions
                        .is_some_and(|functions| function_at(functions, destination).is_some())
                        && ui
                            .button(format!("Open function {destination:x}"))
                            .clicked()
                    {
                        open = Some(destination);
                        ui.close();
                    }
                    let length = size.unwrap_or(ADDRESS_DECODE_BYTES);
                    if ui
                        .button(format!("Decode {length} bytes at {destination:x}"))
                        .clicked()
                    {
                        read = Some((destination, length));
                        ui.close();
                    }
                    if ui
                        .button(format!("References starting at {destination:x}"))
                        .clicked()
                    {
                        target = Some((destination, size.is_none()));
                        ui.close();
                    }
                    if ui.button("Copy row").clicked() {
                        let size = size.map_or_else(|| "—".to_owned(), |size| format!("{size}B"));
                        let destination = format!("{destination:x}");
                        let source = match name {
                            Some(name) => format!("{pc:x} @ {function:x} {name}"),
                            None => format!("{pc:x} @ {function:x}"),
                        };
                        ui.ctx()
                            .copy_text(tsv_row([kind.as_str(), &size, &destination, &source]));
                        ui.close();
                    }
                });
                None
            },
        );
        if let Some((function, pc)) = source {
            self.navigate_reference(function, pc, &context);
        } else if let Some(address) = open {
            self.navigate(address, true, &context);
        } else if let Some((address, size)) = read {
            self.read_data_reference(address, size, &context);
        } else if let Some((address, taken)) = target {
            self.open_xrefs(XrefTarget {
                address,
                kind: if taken {
                    TargetKind::TakenAddress
                } else {
                    TargetKind::DataAccess
                },
            });
        }
    }

    fn references_panel(&mut self, ui: &mut egui::Ui) {
        let context = ui.ctx().clone();
        let mut open = None;
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    self.info.is_some() && self.file_job.is_none(),
                    egui::Button::new("Discover"),
                )
                .on_hover_text("Run Discover to populate references.")
                .clicked()
            {
                self.request(Request::Discover, &context);
            }
            ui.separator();
            theme::tab(ui, &mut self.reference_data, false, "Calls");
            theme::tab(ui, &mut self.reference_data, true, "Data references");
            ui.separator();
            let response = ui.add(
                TextEdit::singleline(&mut self.reference_query)
                    .hint_text("Exact hex address")
                    .desired_width(130.0)
                    .char_limit(18),
            );
            let entered =
                response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
            if ui
                .small_button("Show xrefs")
                .on_hover_text("References to exactly this address")
                .clicked()
                || entered
            {
                match parse_address(&self.reference_query) {
                    Ok(address) => open = Some(address),
                    Err(error) => self.status = error,
                }
            }
            if ui
                .add_enabled(
                    self.xref_target.is_some(),
                    egui::Button::new("Current function").small(),
                )
                .on_hover_text("Follow the displayed function again")
                .clicked()
            {
                self.xref_target = None;
                self.reference_query.clear();
            }
            if let (Some(index), Some(target)) = (&self.call_index, self.xref_target) {
                let counts = crate::xrefs::counts(index, target.address);
                ui.weak(format!(
                    "{} calls · {} data refs",
                    counts.calls,
                    counts.data()
                ))
                .on_hover_text(format!(
                    "{} accesses · {} address taken",
                    counts.accesses, counts.addresses
                ));
            }
        });
        if let Some(address) = open {
            let function = self
                .info
                .as_ref()
                .is_some_and(|info| function_at(&info.functions, address).is_some());
            self.open_xrefs(XrefTarget {
                address,
                kind: if function {
                    TargetKind::Function
                } else {
                    TargetKind::Address
                },
            });
        }
        let scope = self.reference_scope(ui);
        if let Some((address, _)) = scope
            && self.pointer_references(ui, address)
        {
            return;
        }
        if self.reference_data {
            self.data_references_panel(ui, scope);
            return;
        }
        let Some(index) = &self.call_index else {
            theme::empty_state(ui, "Calls not analyzed");
            return;
        };
        let report = &index.report;
        ui.horizontal_wrapped(|ui| {
            // Long coverage summaries wrap within the panel.
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
            if self.saved_references {
                ui.colored_label(theme::WARNING, "Saved analysis")
                    .on_hover_text("Saved references; run Discover to recompute.");
            }
            ui.weak(format!(
                "{} functions examined · {} unresolved calls · {} failed walks",
                report.functions_examined, report.unresolved_calls, report.failed_functions,
            ))
            .on_hover_text(format!(
                "Confirmed direct calls · {} decode attempts · {} fallthrough calls excluded. Indirect targets may remain unresolved.",
                report.decode_attempts, report.skipped_fallthrough_calls
            ));
            if report.partial {
                ui.colored_label(theme::WARNING, "Partial call coverage")
                    .on_hover_text("Limits, unresolved flow, or recovery failures.");
            }
        });
        let Some((address, explicit)) = scope else {
            return;
        };
        let (incoming, outgoing) = (
            index.incoming.get(&address).map_or(0, Vec::len),
            index.outgoing.get(&address).map_or(0, Vec::len),
        );
        ui.horizontal(|ui| {
            theme::tab(ui, &mut self.reference_direction, CallDirection::All, "All");
            theme::tab(
                ui,
                &mut self.reference_direction,
                CallDirection::Incoming,
                &format!("Incoming {incoming}"),
            );
            theme::tab(
                ui,
                &mut self.reference_direction,
                CallDirection::Outgoing,
                &format!("Outgoing {outgoing}"),
            );
            ui.separator();
            self.reference_filter_field(ui);
        });
        self.refresh_reference_rows(address, explicit);
        let (Some(index), Some(rows)) = (&self.call_index, &self.reference_rows) else {
            return;
        };
        let report = &index.report;
        let rows = rows.calls.as_slice();
        ui.horizontal(|ui| {
            ui.label(format!("{} matching calls", rows.len()))
                .on_hover_text("Examined functions only; empty does not mean no references.");
        });
        let mut source = None;
        let mut target = None;
        let mut inspect = None;
        let glyph = theme::glyph_width(ui);
        let function_x = 6.0 * glyph;
        let site_x = function_x + 44.0 * glyph;
        let mut sort = std::mem::take(&mut self.table_sorts.calls);
        let (_, clicked) = theme::sortable_column_header(
            ui,
            "call-references-header",
            &[
                ("Dir", 0.0),
                ("Function", function_x),
                ("Call site", site_x),
            ],
            0.0,
            sort.applied(),
        );
        if let Some(column) = clicked {
            sort.click(column);
        }
        if let Some(key) = self.reference_rows.as_ref().map(|rows| &rows.key) {
            sort.prepare(ui.ctx(), key, true, rows, |column, row| {
                let Some(call) = report.references.get(row.reference) else {
                    return SortKey::Missing;
                };
                match column {
                    0 => SortKey::Number(u64::from(!row.incoming)),
                    1 => self
                        .reference_name(if row.incoming {
                            call.caller
                        } else {
                            call.target
                        })
                        .map_or(SortKey::Missing, SortKey::text),
                    _ => SortKey::Number(call.address),
                }
            });
        }
        self.table_sorts.calls = sort;
        let (Some(index), Some(rows)) = (&self.call_index, &self.reference_rows) else {
            return;
        };
        let report = &index.report;
        let rows = self.table_sorts.calls.rows(&rows.calls);
        theme::rows::<()>(
            ui,
            "call-references",
            rows.len(),
            theme::ROW_HEIGHT,
            site_x + 20.0 * glyph,
            None,
            |ui, row, rect| {
                let CallRow {
                    reference: evidence,
                    incoming,
                } = rows[row];
                let reference = &report.references[evidence];
                let counterpart = if incoming {
                    reference.caller
                } else {
                    reference.target
                };
                let names = self.function_names(counterpart);
                let (shown, raw) = names.unwrap_or(("function", None));
                let action =
                    "Click to open the call instruction · double-click to open the function";
                let response = theme::row_response(
                    ui,
                    ui.scope_id().with(("call-reference", evidence, incoming)),
                    rect,
                    false,
                    false,
                )
                .on_hover_text(match raw {
                    Some(raw) => format!("{}\n{action}", crop(raw, MAX_HOVER_NAME)),
                    None => action.to_owned(),
                });
                let cell = |x: f32, width: f32| {
                    egui::Rect::from_x_y_ranges(
                        rect.left() + x..=rect.left() + x + width,
                        rect.y_range(),
                    )
                };
                theme::cell_text(
                    ui,
                    cell(0.0, function_x),
                    if incoming { "From" } else { "To" },
                    theme::MUTED,
                );
                theme::cell_text(
                    ui,
                    cell(function_x, site_x - function_x),
                    RichText::new(format!("{counterpart:x} {}", crop(shown, 60))).monospace(),
                    theme::SYNTAX_FUNCTION,
                );
                theme::cell_text(
                    ui,
                    rect.with_min_x(rect.left() + site_x),
                    RichText::new(format!("{:x}", reference.address)).monospace(),
                    theme::TEXT,
                );
                if response.double_clicked() {
                    target = Some(counterpart);
                } else if response.clicked() {
                    source = Some((reference.caller, reference.address));
                }
                response.context_menu(|ui| {
                    if ui.button("Go to call instruction").clicked() {
                        source = Some((reference.caller, reference.address));
                        ui.close();
                    }
                    if ui.button(format!("Open {counterpart:x}")).clicked() {
                        target = Some(counterpart);
                        ui.close();
                    }
                    if ui.button("Xrefs to this function").clicked() {
                        inspect = Some(counterpart);
                        ui.close();
                    }
                    if ui.button("Copy row").clicked() {
                        let function = match names {
                            Some((shown, _)) => format!("{counterpart:x} {shown}"),
                            None => format!("{counterpart:x}"),
                        };
                        let site = format!("{:x}", reference.address);
                        ui.ctx().copy_text(tsv_row([
                            if incoming { "From" } else { "To" },
                            &function,
                            &site,
                        ]));
                        ui.close();
                    }
                });
                None
            },
        );
        if let Some(address) = target {
            self.navigate(address, true, &context);
        } else if let Some((caller, pc)) = source {
            self.navigate_reference(caller, pc, &context);
        } else if let Some(address) = inspect {
            self.open_xrefs(XrefTarget {
                address,
                kind: TargetKind::Function,
            });
        }
    }

    #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
    fn paint_live_pc(&self, ui: &egui::Ui, rect: egui::Rect, owner: u64, pc: u64) {
        // Use the same verified instruction as the graph. Browsing a live
        // address or a recorded stop is never evidence of current execution.
        if !self.live_debugger.history.open && self.debug_follow.active == Some((owner, pc)) {
            let p = ui.painter();
            let c = rect.left_center();
            p.rect_filled(rect, 0, theme::WARNING.gamma_multiply(0.12));
            p.add(egui::Shape::convex_polygon(
                vec![
                    c - egui::vec2(0., 5.),
                    c + egui::vec2(6., 0.),
                    c + egui::vec2(0., 5.),
                ],
                theme::WARNING,
                egui::Stroke::NONE,
            ));
        }
    }

    fn main_panel(&mut self, ui: &mut egui::Ui) {
        self.main_tabs(ui);
    }

    fn main_tabs(&mut self, ui: &mut egui::Ui) {
        self.update_comment_rows();
        let saved_search = self.tab == Tab::Search
            && matches!(
                &self.searches.current,
                Some(SearchView { kind: SearchKind::Text(text), .. }) if text.saved()
            );
        let saved = (matches!(self.tab, Tab::Graph | Tab::Listing) && self.cached_graph)
            || (self.tab == Tab::Strings && self.cached_strings)
            || (self.tab == Tab::Crypto && self.cached_crypto)
            || saved_search;
        let saved_tooltip = if matches!(self.tab, Tab::Graph | Tab::Listing) {
            "Saved graph/listing; Refresh to recompute."
        } else if saved_search {
            "Includes saved names or strings."
        } else {
            "Saved scan results; rescan to recompute."
        };
        let mut tabs = vec![
            (Tab::Listing, "Listing"),
            (Tab::Graph, "Function Graph"),
            (Tab::Strings, "Strings"),
            (Tab::Crypto, "FindCrypt"),
            (Tab::Decode, "Decode"),
            (Tab::Hex, "Hex / Memory Map"),
            (Tab::References, "References"),
        ];
        if self.searches.current.is_some() {
            tabs.push((Tab::Search, "Search"));
        }
        let previous_tab = self.tab;
        theme::dock_tabs(
            ui,
            &mut self.tab,
            &tabs,
            saved.then_some(("Saved analysis", saved_tooltip)),
            |_| {},
        );
        let context = ui.ctx().clone();
        match self.tab {
            Tab::References => self.references_panel(ui),
            Tab::Search => self.search_panel(ui),
            Tab::Graph => {
                self.request_graph_annotations(&context);
                let mut navigate = None;
                let mut xrefs = None;
                if let Some(view) = graph_view(&self.graph) {
                    if !view.calls.is_empty() {
                        egui::CollapsingHeader::new(format!("{} call sites", view.calls.len()))
                            .show(ui, |ui| {
                                ScrollArea::vertical().max_height(100.0).show(ui, |ui| {
                                    for call in view.calls.iter().take(256) {
                                        if let Some(target) = call.navigation_target() {
                                            let (name, raw) = self
                                                .function_names(target)
                                                .map_or((None, None), |(name, raw)| {
                                                    (Some(name), raw)
                                                });
                                            let evidence = call
                                                .inferred
                                                .map(IndirectTarget::description)
                                                .or_else(|| call.no_return.map(|e| e.description()))
                                                .unwrap_or_else(|| "Direct call".into());
                                            let label = format!(
                                                "{:x} → {:x}{}{}",
                                                call.address,
                                                target,
                                                name.map_or(String::new(), |name| format!(
                                                    "  {}",
                                                    crop(name, 80)
                                                )),
                                                if call.inferred.is_some() {
                                                    " [inferred]"
                                                } else if call.no_return.is_some() {
                                                    " [no return]"
                                                } else {
                                                    ""
                                                }
                                            );
                                            if ui
                                                .add(egui::Button::new(label).truncate())
                                                .on_hover_text(match name {
                                                    Some(name) => {
                                                        format!(
                                                            "{}\n{evidence}",
                                                            name_hover(name, raw)
                                                        )
                                                    }
                                                    None => evidence,
                                                })
                                                .clicked()
                                            {
                                                navigate = Some(target);
                                            }
                                        } else {
                                            ui.weak(format!(
                                                "{:x} → unresolved{}",
                                                call.address,
                                                if call.no_return.is_some() {
                                                    " [no return]"
                                                } else {
                                                    ""
                                                }
                                            ))
                                            .on_hover_text(call.no_return.map_or_else(
                                                || "Unresolved indirect call".into(),
                                                |e| e.description(),
                                            ));
                                        }
                                    }
                                });
                            });
                    }
                    if let Some(canvas) = &mut self.canvas {
                        let call_index = self.call_index.as_deref();
                        let info = self.info.as_ref();
                        let menu = |ui: &mut egui::Ui, pc: Option<u64>| {
                            let call = pc.and_then(|pc| view.call_at(pc));
                            if let Some(call) = call
                                && let Some(target) = call.navigation_target()
                                && ui
                                    .button(if call.inferred.is_some() {
                                        format!("Go to inferred target {target:x}")
                                    } else {
                                        format!("Go to {target:x}")
                                    })
                                    .clicked()
                            {
                                navigate = Some(target);
                                ui.close();
                            }
                            let targets = pc.map_or_else(TargetSet::default, |pc| {
                                crate::xrefs::instruction_targets(
                                    info.map(|info| (info, view)),
                                    call_index,
                                    view.address,
                                    [pc],
                                )
                            });
                            xref_menu_items(ui, &targets, Some(view.address), &mut xrefs);
                        };
                        #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
                        if self.live_debugger.history.open {
                            let counts = if self.cached_graph {
                                None
                            } else {
                                self.live_debugger
                                    .history
                                    .recorded_blocks(self.generation, self.definitions.digest())
                            };
                            canvas.set_recorded_stops(counts);
                        } else {
                            canvas.set_debug_stops(
                                self.debug_follow.active,
                                self.debug_follow.blocks.clone(),
                            );
                        }
                        if let Some(action) = canvas.show_selected(
                            ui,
                            view,
                            self.selected,
                            &self.semantic.addresses,
                            menu,
                        ) {
                            match action {
                                GraphAction::Select(address) => {
                                    self.program.cursor = None;
                                    self.select_instruction(address);
                                }
                                GraphAction::Navigate(target) => navigate = Some(target),
                            }
                        }
                    }
                } else {
                    theme::empty_state(ui, "Select a function");
                }
                if let Some(target) = xrefs {
                    self.open_xrefs(target);
                } else if let Some(address) = navigate {
                    self.navigate(address, true, &context);
                }
            }
            Tab::Listing => {
                self.listing_cursor_input(ui);
                let mut listing_xrefs = None;
                if let Some(pc) = self.undisplayed_call {
                    ui.colored_label(theme::WARNING, format!("Outside graph: {pc:#x}"))
                        .on_hover_text("Use Go to inspect the referenced instruction's address.");
                }
                if self.info.is_none() {
                    theme::empty_state(ui, "No binary loaded");
                    ui.vertical_centered(|ui| {
                        if ui.button("Open binary…").clicked() {
                            self.request_intent(Intent::OpenDialog, &context);
                        }
                    });
                    return;
                }
                let program = self.program_scope();
                let mut scope = self.program.scope;
                ui.horizontal(|ui| {
                    theme::segmented(
                        ui,
                        &mut scope,
                        &[
                            (program_listing::ListingScope::Function, "Function"),
                            (program_listing::ListingScope::Program, "Program"),
                        ],
                    );
                    let Some(view) = graph_view(&self.graph).filter(|_| !program) else {
                        return;
                    };
                    let entry = view.address;
                    let (name, raw) = self.function_names(entry).unwrap_or(("function", None));
                    function_title(ui, name, raw, entry).context_menu(|ui| {
                        if ui.button("Xrefs to this function").clicked() {
                            listing_xrefs = Some(XrefTarget {
                                address: entry,
                                kind: TargetKind::Function,
                            });
                            ui.close();
                        }
                    });
                });
                if let Some(target) = listing_xrefs.take() {
                    self.open_xrefs(target);
                }
                self.set_listing_scope(scope);
                if self.program_scope() {
                    self.program_listing_pane(ui, &context);
                    return;
                }
                let Some(view) = graph_view(&self.graph) else {
                    theme::empty_state(ui, "Select a function");
                    return;
                };
                let listing = listing_of(&self.graph);
                let entry = view.address;
                let digits = theme::address_digits(listing.last().map_or(0, |i| i.address));
                let glyph = theme::glyph_width(ui);
                let (header, _) = ui.allocate_exact_size(
                    egui::vec2(ui.available_width(), theme::ROW_HEIGHT),
                    egui::Sense::hover(),
                );
                let mut selected = None;
                let mut follow = None;
                let mut menu_opened = None;
                let mut menu_chosen = None;
                let reveal = self.pending_listing_scroll.take();
                let (_, output) = theme::rows::<()>(
                    ui,
                    ("instruction-list", entry),
                    listing.len(),
                    theme::ROW_HEIGHT,
                    0.0,
                    reveal,
                    |ui, index, rect| {
                        let instruction = listing.get(index)?;
                        let response = theme::row_response(
                            ui,
                            ui.scope_id().with(("listing-row", instruction.address)),
                            rect,
                            self.selected == Some(instruction.address),
                            self.semantic.addresses.contains(&instruction.address),
                        );
                        #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
                        self.paint_live_pc(ui, rect, entry, instruction.address);
                        let call = view.call_at(instruction.address);
                        let callee = call
                            .and_then(CallSite::navigation_target)
                            .and_then(|target| self.function_names(target));
                        let inferred = call.and_then(|call| call.inferred);
                        let suggestion =
                            inferred.map(|hint| hint.label(callee.map(|(name, _)| name)));
                        let columns = theme::listing_columns(
                            rect.width(),
                            glyph,
                            digits,
                            ui.pixels_per_point(),
                        );
                        let elided = theme::listing_cells(
                            ui,
                            rect,
                            &columns,
                            &theme::ListingRow {
                                address: instruction.address,
                                address_digits: digits,
                                bytes: &instruction.bytes,
                                mnemonic: &instruction.mnemonic,
                                operands: &instruction.operands,
                                callee: suggestion
                                    .as_deref()
                                    .or_else(|| callee.map(|(name, _)| name)),
                                comment: self
                                    .annotation_browser
                                    .comments
                                    .get(&instruction.address)
                                    .map(String::as_str),
                            },
                        );
                        let mut hover = Vec::new();
                        if let Some((_, Some(raw))) = callee {
                            hover.push(crop(raw, MAX_HOVER_NAME));
                        }
                        if elided.address || elided.bytes || elided.code {
                            hover.push(format!(
                                "{:0digits$x}  {}  {} {}",
                                instruction.address,
                                hex(&instruction.bytes),
                                instruction.mnemonic,
                                instruction.operands
                            ));
                            if let Some((name, _)) = callee {
                                hover.push(crop(name, MAX_HOVER_NAME));
                            }
                        }
                        if let Some(note) = self
                            .session
                            .as_ref()
                            .and_then(|session| session.annotations.get(&instruction.address))
                        {
                            hover.push(format!(
                                "{}\n{}",
                                crate::annotation_display::preview(&note.label, 80),
                                crate::annotation_display::preview(&note.comment, 400)
                            ));
                        }
                        if let Some(hint) = inferred {
                            hover.push(hint.description());
                        }
                        if let Some(evidence) = call.and_then(|call| call.no_return) {
                            hover.push(evidence.description());
                        }
                        let response = if hover.is_empty() {
                            response
                        } else {
                            response.on_hover_text(hover.join("\n\n"))
                        };
                        if response.clicked() {
                            selected = Some(instruction.address);
                        }
                        if response.double_clicked() {
                            follow = self.listing_follow_target(instruction.address);
                        }
                        let source = MenuSource::Instruction {
                            entry,
                            pc: instruction.address,
                        };
                        if let Some(source) = self.menu_shown(&response, source, &mut menu_opened) {
                            response
                                .context_menu(|ui| self.menu_body(ui, source, &mut menu_chosen));
                        }
                        None
                    },
                );
                let columns = theme::listing_columns(
                    output.inner_rect.width(),
                    glyph,
                    digits,
                    ui.pixels_per_point(),
                );
                theme::paint_listing_header(ui, header, &columns);
                if let Some(address) = selected {
                    self.select_instruction(address);
                    if let Some(canvas) = &mut self.canvas {
                        canvas.reveal_instruction(address);
                    }
                }
                self.listing_cursor_drawn(ui, output.inner_rect);
                if let Some(target) = follow {
                    self.follow_listing_target(target, &context);
                }
                self.finish_menu(menu_opened, menu_chosen, &context);
                if let Some(target) = listing_xrefs {
                    self.open_xrefs(target);
                }
            }
            Tab::Strings => {
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(self.info.is_some(), egui::Button::new("Find strings"))
                        .clicked()
                    {
                        self.request(self.string_request(), &context);
                    }
                    ui.label("Min. length");
                    ui.add(
                        egui::DragValue::new(&mut self.string_minimum)
                            .range(MIN_STRING_LENGTH..=MAX_STRING_MINIMUM)
                            .speed(1),
                    );
                    ui.separator();
                    if ui
                        .add(
                            TextEdit::singleline(&mut self.string_filter)
                                .hint_text("Filter strings")
                                .desired_width(200.0)
                                .char_limit(256),
                        )
                        .changed()
                    {
                        self.rebuild_string_filter();
                    }
                    if self.strings_scanned {
                        ui.weak(format!(
                            "{} of {}{}",
                            self.filtered_strings.len(),
                            self.strings.len(),
                            self.strings_minimum_used
                                .map_or(String::new(), |minimum| format!(" · min. {minimum}"))
                        ));
                    }
                    if self.strings_truncated {
                        ui.colored_label(theme::WARNING, "Partial scan")
                        .on_hover_text(
                            "10,000 previews / 64 MiB limit. Increase minimum length and rescan.",
                        );
                    }
                });
                let mut read = None;
                let mut menu_opened = None;
                let mut menu_chosen = None;
                let glyph = theme::glyph_width(ui);
                let digits = context_menu::string_digits(self.info.as_ref());
                let type_x = (digits + 2) as f32 * glyph;
                let text_x = type_x + 10.0 * glyph;
                let sort = &mut self.table_sorts.strings;
                let (_, clicked) = theme::sortable_column_header(
                    ui,
                    "strings-header",
                    &[("Address", 0.0), ("Type", type_x), ("String", text_x)],
                    0.0,
                    sort.applied(),
                );
                if let Some(column) = clicked {
                    sort.click(column);
                }
                sort.prepare(
                    ui.ctx(),
                    &(self.generation, self.table_sorts.string_rows),
                    true,
                    &self.filtered_strings,
                    |column, &index| {
                        let string = &self.strings[index];
                        match column {
                            0 => SortKey::Number(string.address),
                            1 => SortKey::text(&string.encoding),
                            _ => SortKey::text(&string.text),
                        }
                    },
                );
                let selected = self.selected;
                let reveal = self.table_sorts.strings.take_reveal();
                let rows = self.table_sorts.strings.rows(&self.filtered_strings);
                let reveal = reveal
                    .then(|| {
                        selected.and_then(|address| {
                            rows.iter()
                                .position(|&index| self.strings[index].address == address)
                        })
                    })
                    .flatten();
                theme::rows::<()>(
                    ui,
                    "strings-list",
                    rows.len(),
                    theme::ROW_HEIGHT,
                    0.0,
                    reveal,
                    |ui, index, rect| {
                        let string = &self.strings[rows[index]];
                        let response = theme::row_response(
                            ui,
                            ui.scope_id().with(("string-row", string.address)),
                            rect,
                            selected == Some(string.address),
                            false,
                        )
                        .on_hover_text("Click to load into Decode · X for xrefs");
                        theme::cell_text(
                            ui,
                            rect,
                            RichText::new(format!("{:0digits$x}", string.address)).monospace(),
                            theme::MUTED,
                        );
                        theme::cell_text(
                            ui,
                            rect.with_min_x(rect.left() + type_x),
                            RichText::new(&string.encoding).monospace(),
                            theme::SYNTAX_TYPE,
                        );
                        theme::cell_text(
                            ui,
                            rect.with_min_x(rect.left() + text_x),
                            RichText::new(crop(&string.text, 240)).monospace(),
                            theme::SYNTAX_CONSTANT,
                        );
                        let source = MenuSource::StringRow {
                            index: rows[index],
                            address: string.address,
                        };
                        if let Some(source) = self.menu_shown(&response, source, &mut menu_opened) {
                            response
                                .context_menu(|ui| self.menu_body(ui, source, &mut menu_chosen));
                        }
                        if response.clicked() {
                            read = Some((string.address, context_menu::string_span(string)));
                        }
                        None
                    },
                );
                if let Some((address, length)) = read {
                    self.select_string(address);
                    self.request(Request::Bytes { address, length }, &context);
                }
                self.finish_menu(menu_opened, menu_chosen, &context);
            }
            Tab::Crypto => {
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(self.info.is_some(), egui::Button::new("Scan constants"))
                        .clicked()
                    {
                        self.request(Request::Crypto, &context);
                    }
                    ui.weak(format!("{} candidates", self.crypto.len()))
                        .on_hover_text("Constant matches do not prove algorithm use.");
                });
                let mut read = None;
                let glyph = theme::glyph_width(ui);
                let digits = theme::address_digits(
                    self.crypto.iter().map(|hit| hit.address).max().unwrap_or(0),
                );
                let widest = |text: fn(&CryptoMatch) -> &str, cap: usize| {
                    self.crypto
                        .iter()
                        .map(|hit| text(hit).chars().count().min(cap))
                        .max()
                        .unwrap_or(0)
                        .max(10) as f32
                        + 2.0
                };
                let algorithm_x = (digits + 2) as f32 * glyph;
                let signature_x = algorithm_x + widest(|hit| &hit.algorithm, 32) * glyph;
                let size_x = signature_x + widest(|hit| &hit.signature, 64) * glyph;
                theme::column_header(
                    ui,
                    &[
                        ("Address", 0.0),
                        ("Algorithm", algorithm_x),
                        ("Signature", signature_x),
                        ("Bytes", size_x),
                    ],
                    0.0,
                );
                let selected = self.selected;
                theme::rows::<()>(
                    ui,
                    "crypto-list",
                    self.crypto.len(),
                    theme::ROW_HEIGHT,
                    size_x + 10.0 * glyph,
                    None,
                    |ui, index, rect| {
                        let hit = &self.crypto[index];
                        let response = theme::row_response(
                            ui,
                            ui.scope_id().with(("crypto-row", index)),
                            rect,
                            selected == Some(hit.address),
                            false,
                        )
                        .on_hover_text("Click to load the matched bytes into Decode");
                        let cell = |x: f32, width: f32| {
                            egui::Rect::from_x_y_ranges(
                                rect.left() + x..=rect.left() + x + width,
                                rect.y_range(),
                            )
                        };
                        theme::cell_text(
                            ui,
                            cell(0.0, algorithm_x),
                            RichText::new(format!("{:0digits$x}", hit.address)).monospace(),
                            theme::MUTED,
                        );
                        theme::cell_text(
                            ui,
                            cell(algorithm_x, signature_x - algorithm_x),
                            RichText::new(&hit.algorithm).monospace(),
                            theme::SYNTAX_TYPE,
                        );
                        theme::cell_text(
                            ui,
                            cell(signature_x, size_x - signature_x),
                            RichText::new(&hit.signature).monospace(),
                            theme::TEXT,
                        );
                        theme::cell_text(
                            ui,
                            cell(size_x, 10.0 * glyph),
                            RichText::new(hit.length.to_string()).monospace(),
                            theme::SYNTAX_CONSTANT,
                        );
                        if response.clicked() {
                            read = Some((hit.address, hit.length));
                        }
                        None
                    },
                );
                if let Some((address, length)) = read {
                    self.select_instruction(address);
                    self.request(Request::Bytes { address, length }, &context);
                }
            }
            Tab::Hex => {
                if previous_tab != Tab::Hex
                    || (ui.rect_contains_pointer(ui.available_rect_before_wrap())
                        && ui.input(|i| i.pointer.primary_pressed()))
                {
                    self.focus_hex();
                }
                let action = {
                    let sections = self
                        .info
                        .as_ref()
                        .map(|info| info.sections.as_slice())
                        .unwrap_or(&[]);
                    self.hex.show(ui, sections, &self.definitions)
                };
                if let Some(action) = action {
                    self.handle_hex_action(action, &context);
                }
            }
            Tab::Decode => {
                let action = ScrollArea::vertical()
                    .id_salt("decoder-workspace-scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| self.decoder.show(ui))
                    .inner;
                if let Some(action) = action {
                    match action {
                        DecoderAction::Read { address, length } => {
                            self.request(Request::Bytes { address, length }, &context)
                        }
                        DecoderAction::Annotate { annotation } => {
                            let count = self
                                .session
                                .as_ref()
                                .map(|session| {
                                    session
                                        .annotations
                                        .values()
                                        .map(|annotation| annotation.decoded.len())
                                        .sum::<usize>()
                                })
                                .unwrap_or(0);
                            if count >= 128 {
                                self.status =
                                    "Decoded annotation limit reached (128 per session)".into();
                            } else {
                                let address = annotation.source_address;
                                let mut existing = self
                                    .session
                                    .as_ref()
                                    .and_then(|session| session.annotations.get(&address))
                                    .cloned()
                                    .unwrap_or_default();
                                existing.decoded.push(annotation);
                                self.edit_annotation(address, existing);
                                self.status =
                                    "Decoded annotation added; save annotations to persist".into();
                            }
                        }
                    }
                }
            }
        }
    }
}

impl DesktopApp {
    /// Display-only filtering keeps old project warning data intact.
    fn status_notes(&self) -> impl Iterator<Item = &str> {
        self.info
            .iter()
            .flat_map(|info| info.warnings.iter().map(String::as_str))
            .filter(|note| !is_legacy_load_note(note))
            .chain(self.discovery_summary.as_deref().filter(|_| {
                self.discovery.as_ref().is_some_and(|state| state.partial())
                    || self.discovery_saved.as_ref().is_some_and(|saved| {
                        saved.report.partial
                            || saved.remaining() != 0
                            || saved.report.data.as_ref().is_some_and(|data| data.partial)
                            || saved
                                .report
                                .addresses
                                .as_ref()
                                .is_some_and(|addresses| addresses.partial)
                    })
            }))
    }

    /// Live run state takes precedence over the disposable worker's current job.
    fn analysis_presentation(&self, now: Instant) -> Option<RunPresentation> {
        let plan = self
            .analysis_plan
            .as_ref()
            .filter(|plan| plan.generation == self.generation);
        let discovery = self
            .discovery_activity
            .as_ref()
            .filter(|run| run.generation == self.generation);
        let pending = self.pending.as_ref();
        let started = plan
            .map(|plan| plan.started)
            .or_else(|| discovery.map(|run| run.started))
            .or_else(|| pending.map(|pending| pending.started))?;
        let elapsed = now.saturating_duration_since(started);
        if elapsed < Duration::from_millis(200) {
            return None;
        }
        let selected = plan.and_then(|plan| plan.current.or(plan.steps.front().copied()));
        let step = plan.map(|plan| {
            let ordinal = plan.total - plan.steps.len() + usize::from(plan.current.is_none());
            (ordinal.min(plan.total), plan.total)
        });
        let known = discovery.and_then(|run| run.known);
        let mut display = RunPresentation {
            phase: "Analysis",
            elapsed,
            step,
            progress: theme::BarProgress::Activity,
            known,
            foreground: None,
        };
        if plan.is_none() && discovery.is_none() {
            let pending = pending?;
            display.phase = self
                .analysis_progress
                .as_ref()
                .map(|progress| match progress.stage {
                    AnalysisStage::Seeds => "Seeding analysis",
                    AnalysisStage::Calls => "Analyzing references",
                    AnalysisStage::Publish => "Publishing results",
                })
                .unwrap_or_else(|| pending_task(pending));
            return Some(display);
        }
        if let Some(pending) = pending
            && matches!(
                pending.request,
                Request::Graph { .. }
                    | Request::Decompile { .. }
                    | Request::DecompileWithLocals { .. }
                    | Request::Bytes { .. }
                    | Request::Rename { .. }
            )
            && !is_listing_bytes(pending)
        {
            display.phase = if discovery.is_some() {
                "Discovery waiting"
            } else {
                "Analysis waiting"
            };
            display.foreground = Some(request_task(&pending.request));
        } else if self.opening.is_some()
            || self.signature_replay.is_some()
            || self
                .discovery_sync
                .as_ref()
                .is_some_and(|addresses| !addresses.is_empty())
            || pending.is_some_and(|pending| {
                matches!(
                    pending.request,
                    Request::Open { .. }
                        | Request::SyncFunctions { .. }
                        | Request::SyncTypes { .. }
                        | Request::SyncSignatures { .. }
                )
            })
        {
            display.phase = "Restoring";
        } else if let Some(task) = pending.and_then(|pending| match pending.request {
            Request::Strings | Request::StringsWithOptions { .. } => Some("Strings"),
            Request::Crypto => Some("Constants"),
            _ => None,
        }) {
            display.phase = task;
        } else if discovery.is_some()
            && self
                .analysis_progress
                .as_ref()
                .is_some_and(|progress| matches!(progress.stage, AnalysisStage::Publish))
        {
            display.phase = "Publishing";
        } else if let Some(discovery) = discovery {
            if self.discovery_job.is_some() {
                display.phase = if known.is_some() {
                    "Adopting"
                } else {
                    "Preparing discovery"
                };
            } else if pending.is_some_and(|pending| {
                matches!(
                    pending.request,
                    Request::DiscoverBatch {
                        patterns: Some(_),
                        ..
                    }
                )
            }) || discovery.scanning
                && known.is_some_and(|work| work.processed == work.total)
            {
                display.phase = "Patterns";
            } else if let Some(work) =
                known.filter(|work| work.total != 0 && work.processed < work.total)
            {
                display.phase = "Functions";
                display.progress = theme::BarProgress::KnownFunctions {
                    processed: work.processed,
                    total: work.total,
                };
            } else {
                display.phase = "Preparing discovery";
            }
        } else {
            display.phase = match selected {
                Some(AnalysisStep::Strings) => "Strings",
                Some(AnalysisStep::Crypto) => "Constants",
                Some(AnalysisStep::Functions) => "Preparing discovery",
                None => "Analysis",
            };
        }
        Some(display)
    }

    fn status_bar(&self, ui: &mut egui::Ui) {
        self.status_bar_at(ui, Instant::now());
    }

    fn status_bar_at(&self, ui: &mut egui::Ui, now: Instant) {
        let (row, _) = ui.allocate_exact_size(
            egui::vec2(ui.available_width(), theme::ROW_HEIGHT),
            egui::Sense::hover(),
        );
        ui.scope_builder(
            egui::UiBuilder::new()
                .max_rect(row)
                .layout(egui::Layout::right_to_left(egui::Align::Center)),
            |ui| {
                ui.set_clip_rect(row.intersect(ui.clip_rect()));
                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
                if let Some(display) = self.analysis_presentation(now) {
                    let label = display.label();
                    let activity = ui.allocate_ui_with_layout(
                        egui::vec2((row.width() * 0.45).min(420.0), row.height()),
                        egui::Layout::right_to_left(egui::Align::Center),
                        |ui| theme::analysis_activity(ui, &label, display.elapsed, display.progress),
                    );
                    activity.response.on_hover_ui(|ui| {
                        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
                        ui.label(&label);
                        if let Some(step) = self.analysis_plan.as_ref().and_then(|plan| plan.current.or(plan.steps.front().copied())) {
                            ui.label(step.label());
                        }
                        ui.label("Cancel: Analysis → Cancel analysis.");
                        ui.label("Elapsed includes waits · step count is not time progress.");
                        if let Some(work) = display.known {
                            ui.label(format!("{}/{} known functions processed", work.processed, work.total));
                            ui.label("Includes failed/limited attempts; excludes in-flight work. Total may grow; not whole-program coverage.");
                        }
                        if let Some(task) = display.foreground {
                            ui.label(task);
                        }
                        if let Some(progress) = &self.analysis_progress {
                            ui.label(format!("Current batch: {} functions examined · {} decode attempts.", progress.functions_examined, progress.decode_attempts));
                        }
                        if let Some(summary) = &self.discovery_summary {
                            ui.label(summary);
                        }
                    });
                }
                let count = self.status_notes().count();
                if count != 0 {
                    theme::warning_menu(ui, count, |ui| {
                        ui.set_max_width(520.0);
                        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
                        for note in self.status_notes().take(64) {
                            ui.label(crop(note, 1024));
                        }
                    });
                }
                let identity = self.info.as_ref().map(|info| format!(
                    "{} · {} · {} bytes", info.format, info.architecture, info.file_len,
                ));
                let wide = ui.available_width() >= 600.0;
                if wide && let Some(identity) = &identity {
                    ui.add(egui::Label::new(RichText::new(identity).weak()).truncate())
                        .on_hover_text(identity);
                }
                #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
                if wide && let Some(snapshot) = self.live_debugger.snapshot()
                    && let Some(pid) = snapshot.pid && !self.live_debugger.history.open {
                    ui.weak(format!("PID {pid}"));
                }
                if wide && let Some(offset) = self.location_file_offset() {
                    theme::status_token(ui, &format!("file({offset:#x})"));
                }
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width().max(0.0), row.height()),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        if self.file_job.is_some() {
                            ui.spinner();
                        }
                        let status = ui.add(egui::Label::new(&self.status).truncate());
                        status.on_hover_ui(|ui| {
                            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
                            ui.label(&self.status);
                            if let Some(identity) = &identity {
                                ui.weak(identity);
                            }
                            if let Some(summary) = &self.discovery_summary {
                                ui.label(summary);
                            }
                        });
                    },
                );
            },
        );
    }

    fn draw(&mut self, ui: &mut egui::Ui) {
        let redraw_deadline = Instant::now() + cache_redraw::DRAW_BUDGET;
        let context = ui.ctx().clone();
        self.poll_preferences();
        if let Some(path) = self.initial_path.take() {
            self.request_intent(Intent::OpenPath(path), &context);
        }
        self.receive_dropped_programs(&context);
        self.poll_files(&context);
        if !self.updater.installing() {
            self.poll_graph_preparation(&context);
            self.poll_project_index(&context);
            self.poll_worker(&context);
        }
        #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
        self.follow_debug_stop(&context);
        self.pump_text_search(&context);
        self.settle_program_open(&context);
        self.resume_program(&context);
        if let Some(installed) = self.updater.poll(&context) {
            self.status = "Update ready. Restarting…".into();
            self.restart.set(crate::updater::Restart {
                installed,
                project: self.project_path.clone(),
            });
            self.quit_confirmed = true;
            context.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        self.viewport_close(&context);
        egui::Panel::top("toolbar")
            .frame(theme::toolbar_frame(ui.style()))
            .show(ui, |ui| {
                self.toolbar(ui);
                self.program_tabs(ui);
            });
        egui::Panel::bottom("status")
            .frame(theme::status_frame(ui.style()))
            .show(ui, |ui| self.status_bar(ui));
        self.advance_ready_search(&context, redraw_deadline);
        #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
        self.live_debugger
            .toolbar(ui, !self.navigation_commands_blocked());
        self.mark_function_panes(&context, redraw_deadline);
        self.desktop_panes(ui);
        self.advance_ready_search(&context, redraw_deadline);
        let mut annotations_open = self.annotations_open;
        egui::Window::new("Annotations")
            .open(&mut annotations_open)
            .default_width(420.0)
            .resizable(true)
            .show(&context, |ui| {
                self.annotation_browser(ui);
                ui.separator();
                if self.selected.is_none() {
                    ui.weak("Select an address.");
                } else {
                    self.annotation_editor(ui);
                }
            });
        self.annotations_open = annotations_open;
        if let Some(dialog) = self.help_dialog
            && !dialog.show(&context, self.commands.help())
        {
            self.help_dialog = None;
        }
        self.layout_dialog(&context);
        self.extension_dialog(&context);
        self.comparison_dialog(&context);
        self.project_index_window(&context);
        self.unsaved_window(&context);
        self.analyze_window(&context);
        self.file_dialogs.show(&context);

        self.show_loader_dialog(&context);
        self.browser_dialog(&context);
        self.search_dialog_window(&context);
        self.signature_window(&context);
        self.type_manager_window(&context);
        self.listing_dialog(&context);
        if self.intent.is_none()
            && self.after_save.is_none()
            && self.file_job.is_none()
            && self.updater.show(&context)
        {
            self.request_intent(Intent::InstallUpdate, &context);
        }
        #[cfg(feature = "test-hooks")]
        self.debugger.show(&context);
        #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
        self.live_debugger.show(
            &context,
            !self.navigation_commands_blocked(),
            self.binary_protection
                .as_ref()
                .filter(|_| self.project_binary.is_none())
                .map(BinaryProtection::path),
        );
        #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
        self.trace_actions(&context);
        self.release_menu(&context);
        self.handle_shortcuts(&context);
        // After every click, window and shortcut of this frame: one that
        // navigates drops the follow instead of racing it.
        self.poll_cursor_follow(&context);
        crate::window_chrome::resize_borders(ui);
        self.advance_ready_search(&context, redraw_deadline);
    }
}

impl eframe::App for DesktopApp {
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.index_tasks.shutdown();
        self.finish_program_workers();
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let frame = crate::performance::span("gui_frame_cpu");
        let discovery = discovery_frame::Pass::begin(self, ui.ctx());
        self.draw(ui);
        if let Some(ticket) = self.launch_graph.take() {
            ticket.finish(self, ui.ctx());
        }
        if let Some(pass) = discovery {
            pass.finish(self, ui.ctx());
        }
        crate::performance::navigation_frame(
            self.selection_generation,
            self.view().is_some() && matches!(self.tab, Tab::Graph | Tab::Listing),
            !self.decompiled().is_empty(),
        );
        frame.finish(0);
        #[cfg(all(
            feature = "capture",
            feature = "performance",
            any(target_os = "linux", windows),
            target_arch = "x86_64"
        ))]
        if desktop_benchmark::tick(self, ui.ctx(), _frame) {
            return;
        }
        #[cfg(feature = "capture")]
        self.capture_tick(ui.ctx());
    }
}

#[cfg(all(
    feature = "capture",
    feature = "performance",
    any(target_os = "linux", windows),
    target_arch = "x86_64"
))]
mod desktop_benchmark;

#[cfg(feature = "capture")]
impl DesktopApp {
    fn capture_cache_check(
        &mut self,
        check: &mut crate::capture::CacheCheck,
        context: &egui::Context,
    ) -> bool {
        let a = check.a;
        let b = check.b;
        eprintln!("native cache check step {}", check.step);
        match check.step {
            0 => self.navigate(a, true, context),
            1 => {
                assert_eq!(self.view().unwrap().address, a);
                assert!(!self.decompiled().is_empty());
                check.epoch = self.worker_epoch;
                check.graph = self.graph.clone();
                check.code = self.code.clone();
                let (byte, pc) = self
                    .semantic
                    .mappings
                    .iter()
                    .find_map(|m| {
                        m.addresses
                            .iter()
                            .find(|&&pc| pc != a && self.listing().contains(pc))
                            .map(|&pc| (m.start, pc))
                    })
                    .expect("genuine mapped instruction");
                self.select_decompiled_byte(byte);
                assert!(self.semantic.addresses.contains(&pc));
                self.select_instruction(pc);
                assert!(!self.semantic.ranges.is_empty());
                check.pc = pc;
                self.navigate_location(pc, Some(a), true, context);
                self.navigate(b, true, context);
            }
            2 => {
                assert_eq!(self.view().unwrap().address, b);
                self.navigate_location(check.pc, Some(a), true, context);
                assert!(Arc::ptr_eq(
                    self.code.as_ref().unwrap(),
                    check.code.as_ref().unwrap()
                ));
                assert!(Arc::ptr_eq(
                    self.graph.as_ref().unwrap(),
                    check.graph.as_ref().unwrap()
                ));
                assert!(self.pending.is_none() && self.queue.is_empty());
                assert_eq!(self.selected, Some(check.pc));
                assert_eq!(self.worker_epoch, check.epoch);
            }
            3 => {
                self.history_step(false, context);
                assert_eq!(self.view().unwrap().address, b);
                assert!(self.pending.is_none() && self.queue.is_empty());
            }
            4 => {
                self.history_step(true, context);
                assert_eq!(self.view().unwrap().address, a);
                assert_eq!(self.selected, Some(check.pc));
                assert!(self.pending.is_none() && self.queue.is_empty());
                self.tab = Tab::Graph;
            }
            5 => self.refresh_function(context),
            6 => {
                assert_eq!(self.view().unwrap().address, a);
                assert!(!Arc::ptr_eq(
                    self.code.as_ref().unwrap(),
                    check.code.as_ref().unwrap()
                ));
                assert!(!Arc::ptr_eq(
                    self.graph.as_ref().unwrap(),
                    check.graph.as_ref().unwrap()
                ));
                self.select_instruction(check.pc);
                assert!(!self.semantic.ranges.is_empty());
                check.graph = None;
                check.code = None;
                if let Some(path) = &check.project {
                    self.project_path = Some(path.clone());
                    self.save_project(false, context);
                }
            }
            7 => {
                if let Some(path) = &check.project {
                    assert!(!self.dirty());
                    assert!(path.exists());
                    self.open_project(path.clone(), context);
                }
            }
            8 => {
                if check.project.is_some() {
                    assert!(self.cached_graph && self.saved_analysis);
                    assert_eq!(self.view().unwrap().address, a);
                    assert_eq!(self.selected, Some(check.pc));
                    assert!(!self.dirty());
                    self.navigate(b, true, context);
                    assert_eq!(self.view().unwrap().address, b);
                    assert!(self.cached_graph && self.saved_analysis);
                    assert!(self.pending.is_none() && self.queue.is_empty());
                    self.navigate_location(check.pc, Some(a), true, context);
                    assert_eq!(self.selected, Some(check.pc));
                }
                check.code = self.code.clone();
                let path = self.binary_path.clone().unwrap();
                self.start_open(path, true, Some(Request::Graph { address: b }), context);
                self.navigate_to(a, Some(check.pc), false, context);
                assert!(self.opening.as_ref().unwrap().follow.is_none());
                assert!(Arc::ptr_eq(
                    self.code.as_ref().unwrap(),
                    check.code.as_ref().unwrap()
                ));
            }
            9 => {
                assert_eq!(self.view().unwrap().address, a);
                assert_eq!(self.selected, Some(check.pc));
                assert!(Arc::ptr_eq(
                    self.code.as_ref().unwrap(),
                    check.code.as_ref().unwrap()
                ));
                if check.project.is_some() {
                    assert!(self.saved_analysis && self.cached_graph && self.cached_functions);
                    // The B/A navigation changed the saved displayed scope.
                    assert_eq!(self.revision, self.saved_revision);
                }
                check.code = None;
                self.tab = Tab::Listing;
                crate::performance::event("native_cache_check_complete", check.step as u64);
                eprintln!(
                    "native cache check passed: A/B/A, exact history, selection, Refresh, project save/reopen, worker restart with superseded navigation"
                );
                return true;
            }
            _ => unreachable!(),
        }
        check.step += 1;
        false
    }

    fn capture_binding(&self) -> crate::capture::ViewBinding {
        crate::capture::ViewBinding {
            generation: self.generation,
            selection: self.selection_generation,
            pc: self.selected,
            revision: self.revision,
            result_revision: self.result_revision,
        }
    }

    fn capture_tick(&mut self, context: &egui::Context) {
        let Ok(configuration) = crate::capture::configuration() else {
            return;
        };
        let mut guard = configuration
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let Some(capture) = guard.as_mut() else {
            return;
        };
        if let Some(size) = capture.size.take() {
            context.send_viewport_cmd(egui::ViewportCommand::InnerSize(size));
        }
        // Screenshots show the browser, not the first-open analysis prompt.
        if self.analyze_prompt.take().is_some() && capture.analyze {
            self.analysis_options = AnalysisOptions {
                functions: true,
                strings: true,
                crypto: true,
            };
            self.start_auto_analysis();
        }
        let busy = self.pending.is_some()
            || self.opening.is_some()
            || !self.queue.is_empty()
            // The first displayed pseudocode can still be awaiting cache admission.
            || self.preparing_baseline.is_some()
            || self.upgrade.is_some()
            || self.file_job.is_some()
            || self.analysis_plan.is_some()
            || self.discovery_running
            || self.graph_preparation.awaits(|_| true)
            || self.results.preparing()
            || self.deferred_restore.is_some()
            || self.signature_replay.is_some()
            || self.listing_edit.busy()
            || self.info.is_none();
        if let Some(check) = &mut capture.listing_check {
            if self.capture_listing_check(check, context, busy) {
                capture.checked(self.fixture_key(crate::capture::Fixture::Listing));
            }
            context.request_repaint_after(Duration::from_millis(50));
            return;
        }
        if !busy && let Some(frame) = capture.ready_frame() {
            *guard = None;
            self.queue_fixture_frame(frame, context);
            return;
        }
        if !busy && let Some(check) = &mut capture.decompiler_check {
            if self.capture_decompiler_check(check, context) {
                capture.checked(self.fixture_key(crate::capture::Fixture::Decompiler));
            }
            context.request_repaint_after(Duration::from_millis(50));
            return;
        }
        if !busy && let Some(check) = &mut capture.cache_check {
            if self.capture_cache_check(check, context) {
                capture.checked(self.fixture_key(crate::capture::Fixture::Cache));
            }
            context.request_repaint_after(Duration::from_millis(50));
            return;
        }
        if let Some(check) = &mut capture.pdb_check {
            if self.capture_pdb_check(check, context, busy) {
                capture.checked(self.fixture_key(crate::capture::Fixture::Pdb));
            }
            context.request_repaint_after(Duration::from_millis(50));
            return;
        }
        if !busy && let Some(address) = capture.goto.take() {
            self.tab = match capture.tab.as_deref() {
                Some("graph") => Tab::Graph,
                Some("strings") => Tab::Strings,
                Some("crypto") => Tab::Crypto,
                Some("decode") => Tab::Decode,
                Some("hex") => Tab::Hex,
                Some("references") => Tab::References,
                _ => Tab::Listing,
            };
            self.navigate(address, true, context);
            // Cached navigation may complete immediately without another
            // worker event to advance the capture scenario.
            context.request_repaint();
            return;
        }
        if !busy
            && self.view().is_some()
            && let Some(address) = capture.select.take()
        {
            self.select_instruction(address);
            if let Some(canvas) = &mut self.canvas {
                canvas.reveal_instruction(address);
            }
            context.request_repaint();
            return;
        }
        if !busy && std::mem::take(&mut capture.updates) {
            self.updater.open = true;
            context.request_repaint();
            return;
        }
        capture.tick(
            context,
            !busy,
            self.fixture_key(crate::capture::Fixture::Desktop),
        );
    }
}

// Freeze the exact historical messages: similarly worded real warnings stay visible.
/// Search orchestration: dialogs, memory pages between maintenance turns,
/// paced text capture, staleness, cancellation and exact activation.
impl DesktopApp {
    /// Search needs a verified binary and the same guards as keyboard actions.
    fn search_available(&self) -> bool {
        self.info.is_some()
            && self.opening.is_none()
            && self.file_job.is_none()
            && self.signature_change.is_none()
    }

    fn open_search_dialog(&mut self, kind: DialogKind) {
        if self.search_available() {
            self.search_dialog = Some(SearchDialog::new(kind, self.generation));
        }
    }

    fn search_dialog_window(&mut self, context: &egui::Context) {
        let Some(mut dialog) = self.search_dialog.take() else {
            return;
        };
        if dialog.generation != self.generation || self.info.is_none() {
            return;
        }
        match crate::search_ui::show_dialog(context, &mut dialog, &mut self.search_form) {
            DialogResult::Open => self.search_dialog = Some(dialog),
            DialogResult::Close => {}
            DialogResult::Submit(Submit::Memory(spec, mode)) => {
                self.start_memory_search(spec, mode, context);
            }
            DialogResult::Submit(Submit::Text(spec)) => self.start_text_search(spec),
        }
    }

    /// Results already displayed stay in the store; search never evicts them.
    fn search_protect(&self) -> Vec<u64> {
        self.view().map(|view| view.address).into_iter().collect()
    }

    fn start_memory_search(
        &mut self,
        spec: crate::search::MemorySearchSpec,
        mode: MemoryMode,
        context: &egui::Context,
    ) {
        let protect = self.search_protect();
        let Some(info) = &self.info else {
            return;
        };
        let id = self.searches.next_id();
        let pattern = spec.canonical().unwrap_or_default();
        let session = self
            .results
            .reserve_transient(crate::search::MEMORY_SEARCH_RESERVATION_BYTES, &protect)
            .and_then(|reservation| {
                crate::search::MemorySearchSession::new(
                    info,
                    self.generation,
                    id,
                    spec,
                    reservation,
                )
                .ok()
            });
        self.searches.replace(Some(SearchView {
            id,
            kind: SearchKind::Memory(MemorySearch {
                session,
                mode,
                pattern,
                interrupted: false,
            }),
        }));
        self.tab = Tab::Search;
        // A stopped worker is replaced for an explicit search; the new one
        // must verify the same source and image before any page is sent.
        if self.client.is_none()
            && self.opening.is_none()
            && self.searches.memory_searching()
            && let Some(path) = self.binary_path.clone()
        {
            let continue_discovery = self.discovery_running;
            self.start_open(path, true, None, context);
            self.resume_discovery_on_reopen(continue_discovery);
        }
    }

    fn text_binding(&self, search_id: u64) -> Option<crate::search_text::TextBinding> {
        let info = self.info.as_ref()?;
        Some(crate::search_text::TextBinding {
            binary_sha256: info.sha256.clone(),
            generation: self.generation,
            search_id,
            annotation_revision: self.revision,
            inventory_revision: self.source_epochs.inventory,
            symbol_revision: self.symbol_revision,
            linkage_revision: self.source_epochs.linkage,
            strings_revision: self.source_epochs.strings,
            symbol_digest: None,
            linkage_digest: None,
        })
    }

    /// Whether every source revision a text search captured is unchanged.
    /// Selection is deliberately absent.
    fn text_sources_current(&self, binding: &crate::search_text::TextBinding) -> bool {
        self.info
            .as_ref()
            .is_some_and(|info| info.sha256 == binding.binary_sha256)
            && binding.generation == self.generation
            && binding.annotation_revision == self.revision
            && binding.inventory_revision == self.source_epochs.inventory
            && binding.symbol_revision == self.symbol_revision
            && binding.linkage_revision == self.source_epochs.linkage
            && binding.strings_revision == self.source_epochs.strings
    }

    fn start_text_search(&mut self, spec: crate::search_text::TextSearchSpec) {
        let id = self.searches.next_id();
        let Some(binding) = self.text_binding(id) else {
            return;
        };
        self.searches.replace(Some(SearchView {
            id,
            kind: SearchKind::Text(TextSearch::new(spec, binding)),
        }));
        self.tab = Tab::Search;
    }

    fn text_search_mut(&mut self) -> Option<&mut TextSearch> {
        match &mut self.searches.current {
            Some(SearchView {
                kind: SearchKind::Text(text),
                ..
            }) => Some(text),
            _ => None,
        }
    }

    /// One frame of program-text work: reap a retired job, notice source
    /// changes, then capture a bounded slice or poll the background matcher.
    fn pump_text_search(&mut self, context: &egui::Context) {
        let idle = self.searches.reap();
        let Some(SearchView {
            kind: SearchKind::Text(text),
            ..
        }) = &self.searches.current
        else {
            return;
        };
        let current = self.text_sources_current(&text.binding);
        if !current {
            self.searches.stale_text();
            return;
        }
        if text.state != SearchState::Searching {
            return;
        }
        let (spec, mut binding) = (text.spec.clone(), text.binding.clone());
        let phase = self
            .text_search_mut()
            .map(|text| std::mem::replace(&mut text.phase, TextPhase::Done))
            .expect("checked text search");
        enum Step {
            Phase(TextPhase),
            Finished(crate::search_text::TextSearchResult),
            Failed(SearchState),
        }
        let protect = self.search_protect();
        let step = match phase {
            TextPhase::Queued if !idle => Step::Phase(TextPhase::Queued),
            TextPhase::Queued => match self
                .results
                .reserve_transient(crate::search_text::TEXT_CORPUS_BASE_BYTES, &protect)
                .map(|lease| Capture::new(lease, spec.sources))
            {
                Some(Ok(capture)) => {
                    context.request_repaint();
                    Step::Phase(TextPhase::Capturing(Box::new(capture)))
                }
                _ => Step::Failed(SearchState::Unavailable),
            },
            TextPhase::Capturing(mut capture) => {
                let names = if self.cached_functions {
                    crate::search_text::TextProvenance::Saved
                } else {
                    crate::search_text::TextProvenance::Live
                };
                let input = CaptureInput {
                    functions: self.info.as_ref().map_or(&[], |info| &info.functions),
                    names: &|_| names,
                    annotations: self.session.as_ref().map(|session| &session.annotations),
                    strings: &self.strings,
                    strings_provenance: if self.cached_strings {
                        crate::search_text::TextProvenance::Saved
                    } else {
                        crate::search_text::TextProvenance::Live
                    },
                };
                let results = &mut self.results;
                let mut admit = |reservation: &crate::result_store::TransientReservation, bytes| {
                    results.grow_transient(reservation, bytes, &protect)
                };
                if capture.step(&input, FILTER_FRAME_BUDGET, &mut admit) {
                    self.start_text_job(*capture, &spec, &mut binding, &protect)
                        .map_or_else(Step::Failed, |job| Step::Phase(TextPhase::Running(job)))
                } else {
                    context.request_repaint();
                    Step::Phase(TextPhase::Capturing(capture))
                }
            }
            TextPhase::Running(mut job) => match job.try_finish() {
                Ok(Some(result)) if result.binding == binding && result.spec == spec => {
                    Step::Finished(result)
                }
                Ok(Some(_)) => Step::Failed(SearchState::Stale),
                Ok(None) => {
                    context.request_repaint_after(Duration::from_millis(16));
                    Step::Phase(TextPhase::Running(job))
                }
                Err(_) => Step::Failed(SearchState::Unavailable),
            },
            TextPhase::Done => Step::Phase(TextPhase::Done),
        };
        let Some(text) = self.text_search_mut() else {
            return;
        };
        text.binding = binding;
        match step {
            Step::Phase(phase) => text.phase = phase,
            Step::Finished(result) => {
                text.state = result.state;
                text.result = Some(result);
            }
            Step::Failed(state) => text.state = state,
        }
    }

    /// Finishes a capture with the adopted immutable tables shared by Arc
    /// (never copied) and starts the background matcher.
    fn start_text_job(
        &mut self,
        capture: Capture,
        spec: &crate::search_text::TextSearchSpec,
        binding: &mut crate::search_text::TextBinding,
        protect: &[u64],
    ) -> Result<crate::search_text::TextJob, SearchState> {
        use crate::search_text::{SourceStatus, TextSources};
        let symbols = self
            .symbol_names
            .as_ref()
            .filter(|(generation, _)| *generation == self.generation)
            .map(|(_, names)| Arc::clone(names))
            .filter(|_| spec.sources.contains(TextSources::NAMES));
        let wants_linkage = spec.sources.contains(TextSources::IMPORTS)
            || spec.sources.contains(TextSources::EXPORTS);
        let linkage = self
            .linkage
            .prepared()
            .filter(|_| wants_linkage)
            .map(|prepared| prepared.shared_linkage())
            .filter(|linkage| self.results.share_linkage_charge(linkage));
        let names_missing = self.symbol_fetch.is_some()
            || self
                .symbol_failed
                .as_ref()
                .is_some_and(|(generation, _)| *generation == self.generation);
        let names = if names_missing
            || self
                .info
                .as_ref()
                .is_some_and(|info| info.functions_truncated)
        {
            SourceStatus::Partial
        } else {
            SourceStatus::Available
        };
        let declared = if linkage.is_some() {
            SourceStatus::Available
        } else {
            SourceStatus::Unavailable
        };
        let notes = if self.session.is_some() {
            SourceStatus::Available
        } else {
            SourceStatus::Unavailable
        };
        let strings = if !self.strings_scanned {
            SourceStatus::Unavailable
        } else if self.strings_truncated {
            SourceStatus::Partial
        } else {
            SourceStatus::Available
        };
        binding.symbol_digest = symbols.as_ref().map(|names| names.digest().to_owned());
        binding.linkage_digest = linkage.as_ref().map(|linkage| linkage.digest.clone());
        let corpus = capture.into_builder().finish(
            symbols,
            linkage,
            [names, declared, declared, notes, notes, strings],
        );
        let reservation = self
            .results
            .reserve_transient(crate::search_text::TEXT_JOB_RESERVATION_BYTES, protect)
            .ok_or(SearchState::Unavailable)?;
        crate::search_text::TextJob::start(corpus, spec.clone(), binding.clone(), reservation)
            .map_err(|_| SearchState::Unavailable)
    }

    /// The worker can take a memory page: no foreground work, replay,
    /// adoption or byte intent is waiting.
    fn worker_idle(&self) -> bool {
        self.client.is_some()
            && self.pending.is_none()
            && self.opening.is_none()
            && self.queue.is_empty()
            && self.signature_replay.is_none()
            && self.discovery_job.is_none()
            && self.deferred_discovery.is_none()
            && self.discovery_bytes.is_none()
            && !self.results.preparing()
    }

    /// Dispatches the next bounded memory page; attempts are charged here.
    fn pump_search(&mut self) -> bool {
        if !self.worker_idle() {
            return false;
        }
        let epoch = self.worker_epoch;
        let Some((_, memory)) = self.searches.memory_page() else {
            return false;
        };
        let Some(session) = &mut memory.session else {
            return false;
        };
        match session.next_request(epoch) {
            Ok(Some(request)) => {
                self.send_direct(request);
                self.pending.is_some()
            }
            Ok(None) => false,
            Err(error) => {
                session.unavailable();
                self.status = error;
                false
            }
        }
    }

    /// After foreground work, memory pages alternate with maintenance
    /// (symbol names, linkage, discovery) so neither starves the other. The
    /// first turn after a search starts is the search's; with no
    /// maintenance waiting, pages run back to back. Without a memory
    /// search the maintenance order is unchanged.
    fn pump_worker_turns(&mut self, context: &egui::Context) {
        if self.pending.is_some() || self.opening.is_some() {
            return;
        }
        let searching = self.searches.memory_page().is_some();
        if searching && self.searches.search_turn && self.pump_search() {
            self.searches.search_turn = false;
            return;
        }
        let start = if searching {
            self.searches.maintenance_turn
        } else {
            0
        };
        for offset in 0..3 {
            let which = (start + offset) % 3;
            match which {
                0 => self.pump_symbol_names(),
                1 => self.pump_linkage(),
                _ => self.pump_discovery(context),
            }
            if self.pending.is_some() || self.opening.is_some() {
                if searching {
                    self.searches.search_turn = true;
                    self.searches.maintenance_turn = (which + 1) % 3;
                }
                return;
            }
        }
        if searching && self.pump_search() {
            self.searches.search_turn = false;
        }
    }

    /// Adopts a page only for the displayed search, binary and worker epoch;
    /// a known stale page is dropped, a malformed current one stops the worker.
    fn receive_memory_page(
        &mut self,
        binding: crate::search::SearchBinding,
        page: crate::search::MemorySearchPage,
    ) {
        if binding.generation != self.generation || binding.worker_epoch != self.worker_epoch {
            return;
        }
        let Some(memory) = self.searches.memory(binding.search_id) else {
            return;
        };
        let Some(session) = &mut memory.session else {
            return;
        };
        if session.state() != SearchState::Searching {
            return;
        }
        if let Err(error) = session.accept(page) {
            session.unavailable();
            self.stop_worker();
            self.status =
                format!("Invalid worker response: memory search: {error}; worker stopped");
        }
    }

    /// The pending page timed out or its worker died: no automatic retry.
    fn fail_pending_search(&mut self) {
        if let Some(Pending {
            request: Request::SearchMemory { binding, .. },
            ..
        }) = &self.pending
        {
            let id = binding.search_id;
            if let Some(memory) = self.searches.memory(id)
                && let Some(session) = &mut memory.session
                && session.state() == SearchState::Searching
            {
                session.unavailable();
            }
        }
    }

    /// Ends an unfinished memory search, keeping its committed hits.
    fn end_memory_search(&mut self, state: SearchState) {
        if let Some(SearchView {
            kind: SearchKind::Memory(memory),
            ..
        }) = &mut self.searches.current
            && let Some(session) = &mut memory.session
            && session.state() == SearchState::Searching
        {
            match state {
                SearchState::Canceled => session.cancel(),
                _ => session.unavailable(),
            }
        }
    }

    /// Cancel invalidates the search at once. An active memory page is one
    /// bounded step, so it finishes and its late reply is dropped; replacing
    /// the worker would cost a full reopen. A queued page is never sent.
    fn cancel_search(&mut self) {
        let Some(view) = &self.searches.current else {
            return;
        };
        match view.kind {
            SearchKind::Memory(_) => self.end_memory_search(SearchState::Canceled),
            SearchKind::Text(_) => self.searches.cancel_text(),
        }
    }

    /// The function whose recovered CFG, genuine semantic mapping or recorded
    /// history observed exactly `pc` as an instruction.
    fn observed_owner(&self, pc: u64) -> Option<u64> {
        self.owner_with_mapping(pc, || {
            self.semantic
                .mappings
                .iter()
                .any(|mapping| mapping.addresses.contains(&pc))
        })
    }

    fn owner_with_mapping(&self, pc: u64, mapped: impl FnOnce() -> bool) -> Option<u64> {
        if let Some(owner) = self.definitions.instruction_owner(pc) {
            return Some(owner);
        }
        self.view()
            .filter(|view| pc == view.address || self.listing().contains(pc) || mapped())
            .map(|view| view.address)
            .or_else(|| self.comment_owners.get(&pc).copied())
            .or_else(|| {
                self.program_scope()
                    .then(|| self.program.cache.owner_of(pc))
                    .flatten()
            })
    }

    /// The adopted linkage table when it is still the one `text` searched.
    fn search_linkage(&self, text: &TextSearch) -> Option<&crate::linkage::Linkage> {
        let linkage = self.linkage.prepared()?.linkage();
        (text.binding.linkage_digest.as_deref() == Some(linkage.digest.as_str())).then_some(linkage)
    }

    /// Where activating row `index` of `view` goes, decided from current
    /// evidence and the captured record's own facts, never snippet text.
    /// Without `observe`, owner evidence is skipped: a mapped address opens
    /// either way, so rows can ask per frame without scanning mappings.
    fn search_target(
        &self,
        view: &SearchView,
        index: usize,
        observe: bool,
    ) -> Option<SearchTarget> {
        let info = self.info.as_ref()?;
        let observed = |pc| observe.then(|| self.observed_owner(pc)).flatten();
        match &view.kind {
            SearchKind::Memory(memory) => {
                let hit = memory.hits().get(index)?;
                crate::search_jobs::resolve(info, hit.address, u64::from(hit.length), observed)
                    .map(SearchTarget::Address)
            }
            SearchKind::Text(text) => {
                use crate::search_text::TextSourceKey;
                let hit = text.hits().get(index)?;
                let item = match hit.key {
                    TextSourceKey::Import(id) => crate::linkage_ui::LinkageItem::Import(id),
                    TextSourceKey::Export(id) => crate::linkage_ui::LinkageItem::Export(id),
                    TextSourceKey::String(_) => {
                        // A preview start is data, opened exactly in Hex.
                        let address = hit.address?;
                        return crate::search_jobs::resolve(info, address, 1, |_| None).map(|_| {
                            SearchTarget::Address(Destination::Data { address, length: 1 })
                        });
                    }
                    TextSourceKey::Name(_)
                    | TextSourceKey::Label(_)
                    | TextSourceKey::Comment(_) => {
                        return crate::search_jobs::resolve(info, hit.address?, 1, observed)
                            .map(SearchTarget::Address);
                    }
                };
                let linkage = self.search_linkage(text)?;
                crate::linkage_ui::destination(linkage, item, self.pointer_width())
                    .map(|place| SearchTarget::Linkage(item, place))
            }
        }
    }

    fn open_search_result(&mut self, index: usize, context: &egui::Context) {
        let Some(view) = &self.searches.current else {
            return;
        };
        match self.search_target(view, index, true) {
            Some(SearchTarget::Address(Destination::Code { address, owner })) => {
                self.navigate_location(address, Some(owner), true, context);
            }
            Some(SearchTarget::Address(Destination::Data { address, length })) => {
                self.open_search_data(address, length, context);
            }
            Some(SearchTarget::Linkage(item, place)) => {
                self.open_linkage_place(item, place, context);
            }
            None => {}
        }
    }

    /// Exact bytes recorded for Back/Forward: their Program row in Program
    /// scope, else (or without an exact row) Hex. Unlike linkage places, a
    /// validated mapping at address zero is a real destination here.
    fn open_search_data(&mut self, address: u64, length: u64, context: &egui::Context) {
        self.string_focus = None;
        self.linkage_focus = false;
        if self.land_destination(address, length, true, context) {
            return;
        }
        self.record_destination(crate::linkage_ui::Place::Data { address, length }, address);
        self.open_data(address, length, context);
    }

    fn search_panel(&mut self, ui: &mut egui::Ui) {
        let context = ui.ctx().clone();
        let Some(view) = &self.searches.current else {
            theme::empty_state(ui, "No search");
            return;
        };
        let mut table = self.searches.table;
        let linkage = match &view.kind {
            SearchKind::Text(text) => self.search_linkage(text),
            SearchKind::Memory(_) => None,
        };
        let openable = |index| self.search_target(view, index, false).is_some();
        let action = crate::search_ui::show_results(
            ui,
            view,
            &mut table,
            &crate::search_ui::ResultContext {
                sections: self
                    .info
                    .as_ref()
                    .map_or(&[], |info| info.sections.as_slice()),
                linkage,
                pointer: self.pointer_width(),
                openable: &openable,
            },
        );
        self.searches.table = table;
        match action {
            Some(ResultAction::Open(index)) => self.open_search_result(index, &context),
            Some(ResultAction::OpenPlace(index, item, place)) => {
                let still = self.searches.current.as_ref().is_some_and(|view| {
                    matches!(&view.kind, SearchKind::Text(text)
                        if self.search_linkage(text).is_some()
                            && text.hits().get(index).is_some())
                });
                if still {
                    self.open_linkage_place(item, place, &context);
                }
            }
            Some(ResultAction::Cancel) => self.cancel_search(),
            Some(ResultAction::Edit(kind)) => self.open_search_dialog(kind),
            None => {}
        }
    }
}

/// A search row's resolved activation.
enum SearchTarget {
    Address(Destination),
    Linkage(crate::linkage_ui::LinkageItem, crate::linkage_ui::Place),
}

fn is_legacy_load_note(note: &str) -> bool {
    matches!(
        note,
        "Prototype analysis: symbols and supported PE function metadata load immediately; deeper function discovery is explicit. Optimized C++/Rust types and source reconstruction are incomplete."
            | "Function lists are capped at 262144 entries, 8 MiB of names, and 256 bytes per name in this prototype."
    )
}

fn discovery_summary(
    label: &str,
    examined: usize,
    remaining: usize,
    batches: usize,
    failed: usize,
    partial: bool,
    activity: &str,
) -> String {
    format!(
        "{label}: {examined} examined · {remaining} remaining · {batches} batches · {failed} failed · {}{activity}",
        if partial {
            "partial coverage"
        } else {
            "complete seed coverage"
        },
    )
}

/// Width ranges for the navigation dock, given the window width, and for the
/// decompiler dock, given the width left beside the navigation dock. Both
/// docks keep a usable minimum but never take the central views' minimum.
fn dock_ranges(width: f32) -> (egui::Rangef, impl Fn(f32) -> egui::Rangef) {
    let width = width.max(0.0);
    // Reserve frame margins and both resize gutters before sharing width.
    let usable = (width - 32.0).max(0.0);
    let scale = (usable / (180.0 + 240.0 + 260.0)).min(1.0);
    let central = 260.0 * scale;
    let right_min = 240.0 * scale;
    let left_max = (width * 0.35).min((usable - central - right_min).max(0.0));
    let left = egui::Rangef::new((180.0 * scale).min(left_max), left_max);
    let right = move |remaining: f32| {
        let max = (remaining - central - 32.0).max(0.0);
        egui::Rangef::new(right_min.min(max), max)
    };
    (left, right)
}

fn is_project_path(path: &std::path::Path) -> bool {
    path.extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("grproj"))
}

fn edit_size(edit: &Edit) -> usize {
    std::mem::size_of::<Edit>()
        + edit.listing.as_ref().map_or(0, |edit| edit.bytes())
        + edit.local.as_ref().map_or(0, |(id, before)| {
            id.engine.len()
                + id.verification.len()
                + 64
                + before.as_ref().map_or(0, |r| {
                    r.name.len() + r.identity.engine.len() + r.identity.verification.len() + 64
                })
        })
        + edit.signature.as_ref().map_or(0, |(_, before)| {
            16 + before.as_ref().map_or(0, |s| {
                s.engine.len()
                    + s.abi.len()
                    + s.type_context.len()
                    + 64
                    + s.parameters
                        .iter()
                        .map(|p| p.name.len() + 32)
                        .sum::<usize>()
            })
        })
        + edit.function_name.as_ref().map_or(0, String::len)
        + edit.before.as_ref().map_or(0, |annotation| {
            annotation.label.len()
                + annotation.comment.len()
                + annotation
                    .decoded
                    .iter()
                    .map(|decoded| {
                        decoded.text.len() + decoded.parameters.len() + decoded.operation.len()
                    })
                    .sum::<usize>()
        })
}

/// Context entries for exact reference targets; each is its own explicit
/// choice, so a multi-target selection never silently picks one.
fn xref_menu_items(
    ui: &mut egui::Ui,
    targets: &TargetSet,
    function: Option<u64>,
    chosen: &mut Option<XrefTarget>,
) {
    for target in &targets.targets {
        if ui
            .button(format!(
                "Xrefs to {} {:x}",
                target.kind.label(),
                target.address
            ))
            .clicked()
        {
            *chosen = Some(*target);
            ui.close();
        }
    }
    if targets.omitted() > 0 {
        ui.weak(format!("{} more targets omitted", targets.omitted()));
    }
    if let Some(function) = function
        && targets.targets.iter().all(|t| t.address != function)
        && ui.button("Xrefs to this function").clicked()
    {
        *chosen = Some(XrefTarget {
            address: function,
            kind: TargetKind::Function,
        });
        ui.close();
    }
}

/// Hexadecimal digits in one Go arithmetic operand: a full 64-bit value.
const MAX_OFFSET_DIGITS: usize = 16;

/// Optional `0x`/`0X`, then 1–16 ASCII hexadecimal digits; no sign.
fn strict_hex(text: &str) -> Option<u64> {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    (!digits.is_empty()
        && digits.len() <= MAX_OFFSET_DIGITS
        && digits.bytes().all(|byte| byte.is_ascii_hexdigit()))
    .then(|| u64::from_str_radix(digits, 16).ok())
    .flatten()
}

/// Trailing `+`/`-` terms after one Go base.
const MAX_OFFSET_TERMS: usize = 16;

const GO_UNKNOWN: &str =
    "Enter a hex address or exact name, optionally +/- hex offsets, or file(offset)";

/// Decimal digits of a `file(…)` offset: a full 64-bit value.
const MAX_DECIMAL_DIGITS: usize = 20;

/// `file(<offset>)`, keyword in any ASCII case, spaces around the operand
/// and before `(`. As in Ghidra the offset is decimal unless it starts with
/// `0x`/`0X`. `None` when the text is not of this form; an error when it is
/// but the operand is not a number.
fn file_query(text: &str) -> Option<Result<u64, &'static str>> {
    let text = text.trim();
    let keyword = text.get(..4)?;
    let inner = text[4..]
        .trim_start()
        .strip_prefix('(')?
        .strip_suffix(')')?;
    if !keyword.eq_ignore_ascii_case("file") || inner.contains(['(', ')']) {
        return None;
    }
    let operand = inner.trim();
    const BASE: &str = "File offsets are decimal unless prefixed with 0x";
    Some(if operand.starts_with("0x") || operand.starts_with("0X") {
        strict_hex(operand).ok_or(BASE)
    } else if !operand.is_empty()
        && operand.len() <= MAX_DECIMAL_DIGITS
        && operand.bytes().all(|byte| byte.is_ascii_digit())
    {
        // Only a value beyond u64 fails here; no file is that long.
        operand
            .parse()
            .map_err(|_| crate::file_offsets::Unmapped::PastEnd.reason())
    } else {
        Err(BASE)
    })
}

/// Splits `query` at its last `+` or `-` into a trimmed, non-empty base and
/// one strict hexadecimal offset, with whether it is subtracted.
fn split_offset(query: &str) -> Option<(&str, bool, u64)> {
    let index = query.rfind(['+', '-'])?;
    let base = query[..index].trim();
    let offset = strict_hex(query[index + 1..].trim())?;
    (!base.is_empty()).then_some((base, query.as_bytes()[index] == b'-', offset))
}

fn parse_address(text: &str) -> Result<u64, String> {
    let text = text.trim();
    u64::from_str_radix(
        text.strip_prefix("0x")
            .or_else(|| text.strip_prefix("0X"))
            .unwrap_or(text),
        16,
    )
    .map_err(|_| "Enter a hexadecimal address".into())
}

/// Characters of a raw or displayed name shown in one tooltip.
const MAX_HOVER_NAME: usize = 512;

/// The shown name, and the raw symbol beneath it when that differs.
fn name_hover(shown: &str, raw: Option<&str>) -> String {
    match raw {
        Some(raw) => format!(
            "{}\n{}",
            crop(shown, MAX_HOVER_NAME),
            crop(raw, MAX_HOVER_NAME)
        ),
        None => crop(shown, MAX_HOVER_NAME),
    }
}

/// A function header that truncates long names rather than widening its dock.
fn function_title(
    ui: &mut egui::Ui,
    name: &str,
    raw: Option<&str>,
    address: u64,
) -> egui::Response {
    let title = format!("{}  {address:x}", crop(name, 120));
    let response = ui.add(
        egui::Label::new(RichText::new(&title).monospace().color(theme::BLUE))
            .truncate()
            .show_tooltip_when_elided(raw.is_none()),
    );
    match raw {
        Some(raw) => response.on_hover_text(name_hover(name, Some(raw))),
        None => response,
    }
}
/// A data-reference row's value in a References column: kind (reads, then
/// writes, then taken addresses, each direct before propagated), size,
/// target and source instruction.
fn data_sort_key(report: &CallAnalysis, row: DataRow, column: usize) -> SortKey {
    let rank =
        |kind: u64, provenance| kind * 2 + u64::from(provenance == DataProvenance::Propagated);
    let fields = match row {
        DataRow::Access(i) => report
            .data
            .as_ref()
            .and_then(|data| data.references.get(i))
            .map(|reference| {
                let kind = match reference.access {
                    DataAccess::Read => 0,
                    DataAccess::Write => 1,
                };
                (
                    rank(kind, reference.provenance),
                    Some(u64::from(reference.size)),
                    reference.target,
                    reference.address,
                )
            }),
        DataRow::Address(i) => report
            .addresses
            .as_ref()
            .and_then(|addresses| addresses.references.get(i))
            .map(|reference| {
                (
                    rank(2, reference.provenance),
                    None,
                    reference.target,
                    reference.address,
                )
            }),
    };
    let Some((kind, size, target, source)) = fields else {
        return SortKey::Missing;
    };
    match column {
        0 => SortKey::Number(kind),
        1 => SortKey::number(size),
        2 => SortKey::Number(target),
        _ => SortKey::Number(source),
    }
}

fn crop(text: &str, maximum: usize) -> String {
    let mut chars = text.chars();
    let mut result: String = chars.by_ref().take(maximum).collect();
    if chars.next().is_some() {
        result.push('…');
    }
    result
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    mod native_filter;
    #[cfg(feature = "performance")]
    mod performance;
    mod prototypes;
    use super::*;

    fn test_signature() -> FunctionSignature {
        FunctionSignature {
            convention: Default::default(),
            arguments: Default::default(),
            type_context: String::new(),
            function: 0x1000,
            engine: signatures::SIGNATURE_FINGERPRINT.into(),
            abi: "x86:LE:64:default:gcc".into(),
            return_type: signatures::SignatureType {
                base: signatures::SignatureBase::I64,
                pointer_depth: 0,
            },
            parameters: vec![signatures::SignatureParameter {
                name: "values".into(),
                ty: signatures::SignatureType {
                    base: signatures::SignatureBase::I32,
                    pointer_depth: 1,
                },
            }],
        }
    }

    #[test]
    fn unordered_signature_membership_tracks_only_the_open_committed_set() {
        let mut results = crate::function_results::FunctionResults::default();
        let first = test_signature();
        let mut second = first.clone();
        second.function += 0x100;
        let mut signatures = vec![second.clone(), first.clone()];
        results.open("fixture", &signatures);
        assert!(results.has_signature(first.function));
        assert!(results.has_signature(second.function));
        signatures.reverse();
        results.signatures_committed(&signatures);
        assert!(results.has_signature(first.function));
        signatures.pop();
        results.signatures_committed(&signatures);
        assert!(!results.has_signature(second.function));
        assert!(results.has_signature(first.function));
        results.close();
        assert!(!results.has_signature(first.function));
    }

    fn signature_ack(
        app: &mut DesktopApp,
        signatures: Vec<FunctionSignature>,
        undone: Option<Edit>,
    ) -> (Pending, Response) {
        let function = 0x1000;
        let context = signatures::state_digest(&signatures);
        let binary_sha256 = app.info.as_ref().unwrap().sha256.clone();
        app.signature_change = Some(SignatureChange {
            function,
            before: app
                .session
                .as_ref()
                .unwrap()
                .signatures
                .iter()
                .find(|s| s.function == function)
                .cloned(),
            signatures: signatures.clone(),
            generation: app.generation,
            revision: app.revision,
            selection: app.selection_generation,
            epoch: app.worker_epoch,
            undone,
        });
        app.signature_replay = Some(SignatureReplay {
            types: None,
            signatures: signatures.clone(),
            context: context.clone(),
            generation: app.generation,
            revision: app.revision,
            epoch: app.worker_epoch,
            sent: true,
        });
        (
            Pending {
                id: 1,
                request: Request::SyncSignatures {
                    binary_sha256: binary_sha256.clone(),
                    context: context.clone(),
                    signatures,
                },
                started: Instant::now(),
                selection: app.selection_generation,
                revision: app.revision,
                byte_origin: (app.selected, app.tab),
                bytes: None,
                result: None,
            },
            Response::SignaturesSynced {
                binary_sha256,
                context,
                unapplied: Vec::new(),
            },
        )
    }

    #[test]
    fn signature_edits_commit_only_after_ack_and_apply_remove_undo_are_single_edits() {
        let mut app = keyboard_app();
        let context = egui::Context::default();
        let signature = test_signature();
        let (pending, reply) = signature_ack(&mut app, vec![signature.clone()], None);
        assert!(
            app.session.as_ref().unwrap().signatures.is_empty(),
            "staged state is not saved"
        );
        assert!(app.undo.is_empty());
        app.receive(pending, reply, &context);
        assert_eq!(
            app.session.as_ref().unwrap().signatures.as_slice(),
            std::slice::from_ref(&signature)
        );
        assert_eq!(app.session.as_ref().unwrap().version, 3);
        assert_eq!((app.revision, app.undo.len()), (1, 1));
        let (pending, reply) = signature_ack(&mut app, vec![], None);
        app.receive(pending, reply, &context);
        assert!(app.session.as_ref().unwrap().signatures.is_empty());
        assert_eq!((app.revision, app.undo.len()), (2, 2));
        let edit = app.undo.pop_back().unwrap();
        assert_eq!(
            edit.signature.as_ref().unwrap().1.as_ref(),
            Some(&signature)
        );
        let (pending, reply) = signature_ack(&mut app, vec![signature.clone()], Some(edit));
        app.receive(pending, reply, &context);
        assert_eq!(app.session.as_ref().unwrap().signatures, [signature]);
        assert_eq!((app.revision, app.undo.len()), (3, 1));
        assert!(app.signature_recovery.is_none());
        let mut redo = app.redo.pop_back().unwrap();
        redo.from_redo = true;
        assert!(redo.signature.as_ref().unwrap().1.is_none());
        let _ = signature_ack(&mut app, vec![], Some(redo));
        app.stop_worker();
        assert_eq!((app.revision, app.undo.len(), app.redo.len()), (3, 1, 1));
        assert_eq!(app.session.as_ref().unwrap().signatures.len(), 1);
        let redo = app.redo.pop_back().unwrap();
        let (pending, reply) = signature_ack(&mut app, vec![], Some(redo));
        app.receive(pending, reply, &context);
        assert_eq!((app.revision, app.undo.len(), app.redo.len()), (4, 2, 0));
        assert!(app.session.as_ref().unwrap().signatures.is_empty());
    }

    #[test]
    fn intervening_project_edit_cannot_resurrect_a_staged_signature_redo() {
        let mut app = keyboard_app();
        let ctx = egui::Context::default();
        let sig = test_signature();
        let redo = Edit {
            from_redo: true,
            signature: Some((sig.function, Some(sig.clone()))),
            ..Default::default()
        };
        let (pending, reply) = signature_ack(&mut app, vec![sig], Some(redo));
        app.edit_annotation(
            0x1000,
            Annotation {
                comment: "new branch".into(),
                ..Default::default()
            },
        );
        app.receive(pending, reply, &ctx);
        assert!(app.session.as_ref().unwrap().signatures.is_empty());
        assert!(app.redo.is_empty());
        assert_eq!(app.undo.len(), 1);
        app.undo(&ctx);
        assert!(app.session.as_ref().unwrap().annotations.is_empty());
    }

    #[test]
    fn undo_restores_incompatible_saved_signatures_and_keeps_earlier_history_accessible() {
        for incompatible_abi in [false, true] {
            for replace in [false, true] {
                let mut app = keyboard_app();
                let context = egui::Context::default();
                let mut saved = test_signature();
                if incompatible_abi {
                    saved.abi = "x86:LE:64:default:windows".into();
                } else {
                    saved.engine = "older-signature-engine".into();
                }
                app.session.as_mut().unwrap().signatures = vec![saved.clone()];
                app.session.as_mut().unwrap().upgrade_version();
                app.edit_annotation(
                    0x1001,
                    Annotation {
                        comment: "earlier note".into(),
                        ..Annotation::default()
                    },
                );
                let replacement = if replace {
                    vec![test_signature()]
                } else {
                    vec![]
                };
                let (pending, reply) = signature_ack(&mut app, replacement, None);
                app.receive(pending, reply, &context);
                assert_eq!((app.revision, app.undo.len()), (2, 2));
                let edit = app.undo.pop_back().unwrap();
                let (pending, mut reply) = signature_ack(&mut app, vec![saved.clone()], Some(edit));
                let status = SignatureStatus {
                    function: saved.function,
                    reason: "Saved signature has an incompatible engine or ABI".into(),
                };
                if let Response::SignaturesSynced { unapplied, .. } = &mut reply {
                    unapplied.push(status);
                }
                app.receive(pending, reply, &context);
                assert_eq!(app.session.as_ref().unwrap().signatures, [saved.clone()]);
                assert_eq!((app.revision, app.undo.len()), (3, 1));
                assert_eq!(app.signature_unapplied.len(), 1);
                assert_eq!(app.signature_unapplied[0].function, saved.function);
                assert!(app.signature_change.is_none() && app.signature_replay.is_none());
                assert!(app.signature_recovery.is_none());
                app.undo(&context);
                assert_eq!((app.revision, app.undo.len()), (4, 0));
                assert!(app.session.as_ref().unwrap().annotations.is_empty());
                assert_eq!(app.session.as_ref().unwrap().signatures, [saved]);
            }
        }
    }

    #[test]
    fn comment_and_undo_during_type_sync_preserve_only_a_current_transfer() {
        use crate::type_store::{Abi, BuiltinId, Ty};
        let context = egui::Context::default();
        for stale in [false, true] {
            let mut app = keyboard_app();
            let info = app.info.as_mut().unwrap();
            info.sections.push(SectionInfo {
                arm_mode: None,
                name: ".bss".into(),
                address: 0x2000,
                size: 8,
                file_offset: 256,
                file_size: 0,
                executable: false,
            });
            app.types
                .commit(Abi::X64Gcc, |edit| {
                    edit.set_memory_type(0x2000, Some(Ty::builtin(BuiltinId::UInt32)))
                })
                .unwrap();
            let types = crate::type_replay::Replay::new(&app.types, &info.sha256, &[]).unwrap();
            let request = types.request();
            let Request::SyncTypes {
                binary_sha256,
                context: digest,
                total,
                ..
            } = &request
            else {
                unreachable!()
            };
            let reply = Response::TypesSynced {
                binary_sha256: binary_sha256.clone(),
                context: digest.clone(),
                received: *total,
                warnings: vec!["Verified fixture warning".into()],
            };
            let pending = Pending {
                id: 1,
                request,
                started: Instant::now(),
                selection: app.selection_generation,
                revision: app.revision,
                byte_origin: (app.selected, app.tab),
                bytes: None,
                result: None,
            };
            app.signature_replay = Some(SignatureReplay {
                types: Some(types),
                signatures: vec![],
                context: signatures::state_digest(&[]),
                generation: app.generation,
                revision: app.revision,
                epoch: app.worker_epoch,
                sent: false,
            });
            if stale {
                app.revision += 1;
            }
            app.edit_annotation(
                0x1000,
                Annotation {
                    comment: "Check the data field".into(),
                    ..Default::default()
                },
            );
            app.undo(&context);
            assert!(
                !app.session
                    .as_ref()
                    .unwrap()
                    .annotations
                    .contains_key(&0x1000)
            );
            assert_ne!(app.revision, pending.revision);
            // Importing a comment-only sidecar should keep that same
            // in-flight transfer, without reviving one that was stale.
            let mut imported = app.session.as_ref().unwrap().clone();
            imported.annotations.insert(
                0x1004,
                Annotation {
                    comment: "Check the typed field".into(),
                    ..Default::default()
                },
            );
            app.apply_file_event(
                FileEvent::Loaded {
                    generation: app.generation,
                    revision: app.revision,
                    hash: imported.binary_sha256.clone(),
                    result: Ok(Some((imported, "notes.json".into()))),
                },
                &context,
            );
            assert_eq!(app.status, "Annotations loaded");
            app.receive(pending, reply, &context);
            assert!(app.signature_replay.is_none());
            if stale {
                assert!(app.status.contains("Stale project type"), "{}", app.status);
                assert!(app.type_warnings.is_empty());
            } else {
                assert_eq!(app.type_warnings, ["Verified fixture warning"]);
            }
        }
    }

    #[test]
    fn failed_canceled_and_stale_signature_replays_retain_committed_state_and_recover_once() {
        for failure in 0..4 {
            let mut app = keyboard_app();
            let context = egui::Context::default();
            let committed = test_signature();
            app.session.as_mut().unwrap().signatures = vec![committed.clone()];
            app.session.as_mut().unwrap().upgrade_version();
            let mut replacement = committed.clone();
            replacement.parameters[0].ty.pointer_depth = 2;
            let undo = Edit {
                address: 0x1000,
                signature: Some((0x1000, Some(committed.clone()))),
                ..Default::default()
            };
            let (pending, mut reply) = signature_ack(&mut app, vec![replacement], Some(undo));
            match failure {
                0 => app.stop_worker(),
                1 => app.receive(
                    pending,
                    Response::Error {
                        message: "storage rejected".into(),
                    },
                    &context,
                ),
                2 => {
                    app.selection_generation += 1;
                    app.receive(pending, reply, &context);
                }
                _ => {
                    if let Response::SignaturesSynced { unapplied, .. } = &mut reply {
                        unapplied.push(SignatureStatus {
                            function: 0x1000,
                            reason: "entry missing".into(),
                        });
                    }
                    app.receive(pending, reply, &context);
                }
            }
            assert_eq!(app.session.as_ref().unwrap().signatures, [committed]);
            assert_eq!((app.revision, app.undo.len()), (0, 1));
            assert!(app.signature_change.is_none() && app.signature_replay.is_none());
            assert_eq!(app.signature_recovery, Some(0x1000), "failure {failure}");
            // With no retained source, recovery consumes its one opportunity.
            // A failed baseline reopen has no staged edit to schedule more work.
            app.poll_worker(&context);
            assert!(app.signature_recovery.is_none());
            app.poll_worker(&context);
            assert!(app.client.is_none());
        }
    }

    #[test]
    fn signature_invalidation_clears_engine_results_and_preserves_byte_scans_and_navigation() {
        let mut app = semantic_app();
        app.strings_scanned = true;
        app.strings.push(StringEntry {
            length: None,
            address: 0x1010,
            text: "bytes".into(),
            encoding: "ASCII".into(),
        });
        app.crypto.push(CryptoMatch {
            address: 0x1010,
            algorithm: "constant".into(),
            signature: "bytes".into(),
            length: 4,
        });
        app.history = vec![0x1000, 0x1040]
            .into_iter()
            .map(crate::linkage_ui::Place::Code)
            .collect();
        app.history_index = 1;
        let selected = app.selected;
        app.comment_owners.insert(0x1001, 0x1000);
        let deferred_state = crate::discovery::Discovery::new(Some(0x1000), [0x1000], false);
        app.deferred_discovery = Some(DiscoveryUpdate {
            budget_exhausted: false,
            partial_index: None,
            generation: app.generation,
            saved: Arc::new(deferred_state.save()),
            state: deferred_state,
            publication: Ok(None),
        });
        app.invalidate_signature_analysis();
        assert!(app.deferred_discovery.is_none());
        assert!(app.graph.is_none() && app.canvas.is_none() && app.listing().is_empty());
        assert!(
            app.code.is_none()
                && app.semantic.mappings.is_empty()
                && app.semantics().tokens.is_empty()
        );
        assert!(
            app.comment_owners.is_empty()
                && app.call_index.is_none()
                && app.discovery_saved.is_none()
        );
        assert!(app.strings_scanned && app.strings.len() == 1 && app.crypto.len() == 1);
        assert_eq!(
            app.history
                .iter()
                .map(|place| place.address())
                .collect::<Vec<_>>(),
            [0x1000, 0x1040]
        );
        assert_eq!((app.history_index, app.selected), (1, selected));
    }

    #[test]
    fn signature_parameter_renames_route_to_editor_and_other_locals_keep_version_three() {
        let mut app = semantic_app();
        let context = egui::Context::default();
        app.session.as_mut().unwrap().signatures = vec![test_signature()];
        app.session.as_mut().unwrap().upgrade_version();
        let identity = LocalIdentity {
            function: 0x1000,
            engine: crate::semantic::SIGNATURE_LOCAL_FINGERPRINT.into(),
            storage: crate::semantic::LocalStorage::Register,
            offset: 0,
            size: 8,
            verification: "a".repeat(64),
        };
        edit_semantics(&mut app, |semantics| {
            semantics.locals.push(crate::semantic::LocalVariable {
                identity: identity.clone(),
                name: "values".into(),
                signature_parameter: Some(0),
            })
        });
        app.selected_local = Some(0);
        app.begin_rename();
        assert!(app.signature_editor.is_some() && app.browser_dialog.is_none());
        assert!(
            app.rename_local(&identity, "ignored", &context)
                .unwrap_err()
                .contains("function signature")
        );
        let mut other = identity.clone();
        other.offset = 8;
        other.verification = "b".repeat(64);
        edit_semantics(&mut app, |semantics| {
            semantics.locals.push(crate::semantic::LocalVariable {
                identity: other.clone(),
                name: "local_1".into(),
                signature_parameter: None,
            })
        });
        app.signature_editor = None;
        app.rename_local(&other, "renamed_local", &context).unwrap();
        assert_eq!(app.session.as_ref().unwrap().version, 3);
        assert_eq!(
            app.session.as_ref().unwrap().local_renames[0].name,
            "renamed_local"
        );
        assert_eq!(app.session.as_ref().unwrap().signatures, [test_signature()]);
    }

    #[test]
    fn refreshed_signature_selection_requires_an_instruction_in_the_fresh_graph() {
        for (old, expected) in [(0x1004, 0x1004), (0x1010, 0x1000)] {
            let mut app = semantic_app();
            app.auto_decompile = false;
            let view = app.view().unwrap().clone();
            app.selected = Some(old);
            app.signature_restore_pc = Some((0x1000, old));
            let pending = Pending {
                id: 1,
                request: Request::Graph { address: 0x1000 },
                started: Instant::now(),
                selection: app.selection_generation,
                revision: app.revision,
                byte_origin: (app.selected, app.tab),
                bytes: None,
                result: None,
            };
            app.receive(pending, Response::Graph { view }, &egui::Context::default());
            app.settle_graph();
            assert_eq!(app.selected, Some(expected));
            assert!(app.signature_restore_pc.is_none());
        }
    }

    #[test]
    fn signature_editor_uses_structured_inference_and_discards_stale_drafts() {
        let mut app = semantic_app();
        edit_semantics(&mut app, |semantics| {
            semantics.prototype = Some(signatures::InferredSignature {
                arguments: Default::default(),
                convention: Default::default(),
                return_type: None,
                abi: "x86:LE:64:default:gcc".into(),
                parameters: vec![signatures::InferredParameter {
                    name: "value".into(),
                    ty: None,
                }],
                unsupported: vec!["Floating point type is unsupported".into()],
            })
        });
        app.begin_signature_editor();
        let editor = app.signature_editor.as_ref().unwrap();
        assert!(editor.return_type.is_none() && editor.parameters[0].ty.is_none());
        assert!(editor.notes[0].contains("unsupported"));
        app.revision += 1;
        app.signature_window(&egui::Context::default());
        assert!(
            app.signature_editor.is_none() && app.session.as_ref().unwrap().signatures.is_empty()
        );
    }

    #[test]
    fn packed_image_skips_automatic_and_manual_expensive_analysis() {
        let mut app = keyboard_app();
        assert!(app.should_auto_decompile());
        app.info
            .as_mut()
            .unwrap()
            .warnings
            .push(crate::packing::UPX_PACKED_WARNING.into());
        assert!(!app.should_auto_decompile());
        for request in [Request::Decompile { address: 0x1000 }, Request::Discover] {
            app.request(request, &egui::Context::default());
            assert_eq!(app.status, crate::packing::UPX_ANALYSIS_ERROR);
            assert!(app.opening.is_none());
            assert!(app.pending.is_none());
        }
    }

    #[test]
    fn string_options_are_applied_before_scanning_and_result_provenance_is_retained() {
        let mut app = keyboard_app();
        app.string_minimum = 8;
        let request = app.string_request();
        assert!(matches!(
            request,
            Request::StringsWithOptions { minimum_length: 8 }
        ));
        let pending = Pending {
            id: 1,
            request,
            started: Instant::now(),
            selection: app.selection_generation,
            revision: app.revision,
            byte_origin: (app.selected, app.tab),
            bytes: None,
            result: None,
        };
        app.string_minimum = 12;
        app.receive(
            pending,
            Response::Strings {
                strings: vec![],
                truncated: true,
            },
            &egui::Context::default(),
        );
        assert_eq!(app.strings_minimum_used, Some(8));
        assert!(app.strings_truncated);
        assert!(app.status.contains("raise the minimum"));
        app.clear_views();
        assert_eq!(app.strings_minimum_used, None);
    }

    #[test]
    fn scan_results_distinguish_partial_functions_and_unscanned_strings() {
        let mut app = keyboard_app();
        assert!(!app.strings_scanned);
        let pending = |request| Pending {
            id: 1,
            request,
            started: Instant::now(),
            selection: app.selection_generation,
            revision: app.revision,
            byte_origin: (app.selected, app.tab),
            bytes: None,
            result: None,
        };
        let functions = app.info.as_ref().unwrap().functions.clone();
        let function_request = pending(Request::Discover);
        let string_request = pending(Request::Strings);
        app.receive(
            function_request,
            Response::Functions {
                functions,
                truncated: true,
                analysis: CallAnalysis::default(),
            },
            &egui::Context::default(),
        );
        assert!(app.info.as_ref().unwrap().functions_truncated);
        assert!(app.status.contains("data not analyzed"));
        assert!(app.status.contains("partial"));
        app.receive(
            string_request,
            Response::Strings {
                strings: vec![],
                truncated: false,
            },
            &egui::Context::default(),
        );
        assert!(app.strings_scanned);
        assert!(app.strings.is_empty());
        app.clear_views();
        assert!(!app.strings_scanned);
    }

    #[test]
    fn unbounded_graphs_and_mismatched_renames_stop_the_worker() {
        fn pending(app: &DesktopApp, request: Request) -> Pending {
            Pending {
                id: 1,
                request,
                started: Instant::now(),
                selection: app.selection_generation,
                revision: app.revision,
                byte_origin: (app.selected, app.tab),
                bytes: None,
                result: None,
            }
        }
        let mut app = keyboard_app();
        let block = |address| BasicBlock {
            address,
            instructions: Vec::new(),
        };
        app.receive(
            pending(&app, Request::Graph { address: 0x1000 }),
            Response::Graph {
                view: FunctionView {
                    address: 0x1000,
                    blocks: (0..=MAX_GRAPH_BLOCKS as u64)
                        .map(|i| block(0x1000 + i))
                        .collect(),
                    edges: Vec::new(),
                    calls: Vec::new(),
                    warnings: Vec::new(),
                },
            },
            &egui::Context::default(),
        );
        app.settle_graph();
        assert!(app.status.contains("Basic block count"), "{}", app.status);
        assert!(app.graph.is_none() && app.listing().is_empty());

        let mut app = keyboard_app();
        app.receive(
            pending(
                &app,
                Request::Rename {
                    address: 0x1000,
                    name: "requested".into(),
                },
            ),
            Response::Renamed {
                address: 0x1000,
                name: "other".into(),
            },
            &egui::Context::default(),
        );
        assert!(app.status.contains("Unexpected worker response"));
        assert_eq!(app.info.as_ref().unwrap().functions[0].name, "entry");
    }

    #[test]
    fn late_worker_inventory_and_rename_replies_cannot_reverse_undo() {
        let ctx = egui::Context::default();
        let address = 0x1000;
        let name = String::from("temporary");
        for discovery in [false, true] {
            let mut app = keyboard_app();
            app.rename_at(address, &name, &ctx).unwrap();
            let pending = run_pending(
                &app,
                Request::Rename {
                    address,
                    name: name.clone(),
                },
                Instant::now(),
            );
            if discovery {
                let info = app.info.as_ref().unwrap();
                let functions = info.functions.clone();
                let (inventory, _) = crate::discovery::WorkerInventory::adopt(
                    info,
                    None,
                    None,
                    app.worker_epoch,
                    InventoryChange::Replace {
                        revision: 1,
                        functions: functions.clone(),
                    },
                    false,
                )
                .unwrap();
                let state = crate::discovery::Discovery::new(
                    None,
                    functions.iter().map(|f| f.address),
                    false,
                );
                let saved = Arc::new(state.save());
                app.deferred_discovery = Some(DiscoveryUpdate {
                    budget_exhausted: false,
                    partial_index: None,
                    generation: app.generation,
                    state,
                    saved: saved.clone(),
                    publication: Ok(Some(DiscoveryPublication {
                        functions: Some(functions),
                        inventory,
                        truncated: false,
                        index: Arc::new(crate::call_analysis::CallIndex::from_snapshot(saved)),
                    })),
                });
            }
            app.undo(&ctx);
            if discovery {
                app.stop_worker();
                app.poll_discovery(&ctx);
                assert_eq!(app.status, "Discovery batch committed");
            } else {
                app.receive(
                    pending,
                    Response::Renamed {
                        address,
                        name: name.clone(),
                    },
                    &ctx,
                );
            }
            assert_eq!(app.function_names(address).unwrap().0, "entry");
            assert_eq!(app.inventory_base(), None);
        }
    }

    #[test]
    fn discovery_requests_name_a_worker_inventory_only_while_it_is_displayed() {
        let mut app = keyboard_app();
        app.worker_epoch = 2;
        let info = app.info.clone().unwrap();
        let adopt = || {
            crate::discovery::WorkerInventory::adopt(
                &info,
                None,
                None,
                2,
                InventoryChange::Replace {
                    revision: 5,
                    functions: info.functions.clone(),
                },
                false,
            )
            .unwrap()
            .0
        };
        app.worker_inventory = Some(adopt());
        app.inventory_synced = true;
        assert_eq!(app.inventory_base(), Some(5));
        app.worker_epoch = 3;
        assert_eq!(app.inventory_base(), None, "another worker's revision");
        app.worker_epoch = 2;
        // The worker may re-admit entries after a rename, so resend in full.
        app.receive(
            Pending {
                id: 1,
                request: Request::Rename {
                    address: 0x1000,
                    name: "renamed".into(),
                },
                started: Instant::now(),
                selection: app.selection_generation,
                revision: app.revision,
                byte_origin: (app.selected, app.tab),
                bytes: None,
                result: None,
            },
            Response::Renamed {
                address: 0x1000,
                name: "renamed".into(),
            },
            &egui::Context::default(),
        );
        assert_eq!(app.info.as_ref().unwrap().functions[0].name, "renamed");
        assert_eq!(app.inventory_base(), None);
        app.worker_inventory = Some(adopt());
        app.inventory_synced = true;
        app.stop_worker();
        assert!(app.worker_inventory.is_none());
        assert_eq!(app.inventory_base(), None);
    }

    #[test]
    fn large_function_filters_progress_across_frames_and_follow_label_edits() {
        let mut app = keyboard_app();
        let info = app.info.as_mut().unwrap();
        info.sections[0].size = 0x10_0000;
        info.functions = (0..20_000u64)
            .map(|i| FunctionInfo {
                address: 0x1000 + i,
                name: format!("Fn_{i}"),
            })
            .collect();
        app.rebuild_filter();
        assert_eq!(app.filtered_functions.len(), 20_000);
        app.function_filter = "FN_19".into();
        app.filter_query = app.function_filter.to_lowercase();
        app.filtered_functions.clear();
        app.filter_cursor = Some(0);
        let mut steps = 0;
        while !app.step_filter(Duration::ZERO) {
            steps += 1;
        }
        assert!(steps >= 19, "{steps}");
        let expected: Vec<_> = (0..20_000)
            .filter(|i| format!("fn_{i}").contains("fn_19"))
            .collect();
        assert_eq!(app.filtered_functions, expected);
        // A label edit bumps the revision; stale keys are rebuilt.
        app.session.as_mut().unwrap().annotations.insert(
            0x1000 + 5,
            Annotation {
                label: "fn_19_label".into(),
                ..Default::default()
            },
        );
        app.revision += 1;
        while !app.step_filter(Duration::from_secs(1)) {}
        assert_eq!(app.filtered_functions[0], 5);
        // Hexadecimal queries also match addresses.
        app.function_filter = "1fff".into();
        app.restart_filter();
        while !app.step_filter(Duration::from_secs(1)) {}
        assert!(app.filtered_functions.contains(&(0x1fff - 0x1000)));
        // Narrow a completed query, then change its label source while
        // refining it. The previous subset cannot hide a new label match.
        app.function_filter = "1ffff".into();
        app.restart_filter();
        while !app.step_filter(Duration::from_secs(1)) {}
        assert!(app.filtered_functions.is_empty());
        app.session
            .as_mut()
            .unwrap()
            .annotations
            .get_mut(&(0x1000 + 5))
            .unwrap()
            .label = "1ffffa".into();
        app.revision += 1;
        app.function_filter = "1ffffa".into();
        app.restart_filter();
        while !app.step_filter(Duration::from_secs(1)) {}
        assert_eq!(app.filtered_functions, [5]);
    }

    /// Function scope: the suites built on this fixture exercise the
    /// per-function listing; Program-scope helpers switch scope themselves.
    pub(super) fn keyboard_app() -> DesktopApp {
        let mut app = DesktopApp::empty(None);
        app.program.scope = program_listing::ListingScope::Function;
        app.info = Some(BinaryInfo {
            loader: Default::default(),
            path: "fixture".into(),
            architecture: "x86-64".into(),
            format: "ELF".into(),
            entry: 0x1000,
            file_len: 256,
            sha256: "a".repeat(64),
            source_identity: None,
            sections: vec![SectionInfo {
                arm_mode: None,
                name: ".text".into(),
                address: 0x1000,
                size: 256,
                file_offset: 0,
                file_size: 256,
                executable: true,
            }],
            functions: vec![
                FunctionInfo {
                    address: 0x1000,
                    name: "entry".into(),
                },
                FunctionInfo {
                    address: 0x1040,
                    name: "next".into(),
                },
            ],
            warnings: Vec::new(),
            functions_truncated: false,
        });
        app.session = Some(Session::new("a".repeat(64)));
        app.selected = Some(0x1000);
        app.address = "1000".into();
        app.rebuild_filter();
        app
    }

    #[test]
    fn code_replies_reject_data_and_zero_fill_but_accept_executable_stubs() {
        for name in [".plt", ".plt.sec", "__stubs", "__auth_stubs", ".text"] {
            for architecture in ["x86-64", "AArch64"] {
                let mut app = keyboard_app();
                let info = app.info.as_mut().unwrap();
                info.architecture = architecture.into();
                info.sections[0].name = name.into();
                info.sections[0].size = 512;
                info.sections.push(SectionInfo {
                    arm_mode: None,
                    name: ".data".into(),
                    address: 0x2000,
                    size: 256,
                    file_offset: 0,
                    file_size: 256,
                    executable: false,
                });
                let info = info.clone();
                app.validate_reply(&Response::Opened {
                    debug: None,
                    macho_legacy: None,
                    info: info.clone(),
                    symbols: None,
                })
                .unwrap();
                let view = |entry, block, instruction, length| FunctionView {
                    address: entry,
                    blocks: vec![BasicBlock {
                        address: block,
                        instructions: vec![Instruction {
                            address: instruction,
                            bytes: vec![0; length],
                            mnemonic: "nop".into(),
                            operands: String::new(),
                        }],
                    }],
                    edges: vec![],
                    calls: vec![],
                    warnings: vec![],
                };
                app.validate_reply(&Response::Graph {
                    view: view(0x1000, 0x1000, 0x1000, 4),
                })
                .unwrap();
                for bad in [0x1100, 0x2000] {
                    let mut forged = info.clone();
                    forged.functions[0].address = bad;
                    forged.functions.truncate(1);
                    assert!(
                        app.validate_reply(&Response::Opened {
                            debug: None,
                            macho_legacy: None,
                            info: forged,
                            symbols: None
                        })
                        .is_err()
                    );
                    let mut bad_instruction = view(0x1000, 0x1000, 0x1000, 4);
                    bad_instruction.blocks[0].instructions.push(Instruction {
                        address: bad,
                        bytes: vec![0; 4],
                        mnemonic: "nop".into(),
                        operands: String::new(),
                    });
                    assert!(
                        app.validate_reply(&Response::Graph {
                            view: bad_instruction
                        })
                        .unwrap_err()
                        .contains("Code entry")
                    );
                    for graph in [
                        view(bad, 0x1000, 0x1000, 4),
                        view(0x1000, bad, bad, 4),
                        view(0x1000, 0x1000, bad, 4),
                        view(0x1000, 0x10fc, 0x10fc, 8),
                    ] {
                        assert!(
                            app.validate_reply(&Response::Graph {
                                view: graph.clone()
                            })
                            .is_err()
                        );
                        assert!(
                            app.validate_reply(&Response::Listing {
                                binding: crate::model::ListingBinding {
                                    generation: 0,
                                    token: 0
                                },
                                outcomes: vec![crate::model::ListingOutcome {
                                    entry: 0x1000,
                                    view: Some(graph)
                                }],
                            })
                            .is_err()
                        );
                    }
                    assert!(
                        crate::call_analysis::validate_inventory(
                            &info,
                            &[FunctionInfo {
                                address: bad,
                                name: "forged".into()
                            }],
                            false
                        )
                        .is_err()
                    );
                }
            }
        }
    }

    fn symbol_reply(
        app: &DesktopApp,
        cursor: usize,
        page: crate::model::SymbolNamePage,
    ) -> (Pending, Response) {
        (
            Pending {
                id: 1,
                request: Request::SymbolNames { cursor },
                started: Instant::now(),
                selection: app.selection_generation,
                revision: app.revision,
                byte_origin: (app.selected, app.tab),
                bytes: None,
                result: None,
            },
            Response::SymbolNames { page },
        )
    }

    fn demangled_app() -> (DesktopApp, crate::symbol_names::SymbolTable) {
        let mut app = keyboard_app();
        // A PE export keeps its raw engine name; only the table demangles it.
        app.info.as_mut().unwrap().functions[0].name = "_ZN4demo3fooEv".into();
        let table = crate::symbol_names::SymbolTable::build(
            [crate::symbol_names::SymbolSource {
                address: 0x1000,
                raw: "_ZN4demo3fooEv",
                engine: "_ZN4demo3fooEv",
            }],
            crate::symbol_names::SymbolFormat::Other,
        );
        app.begin_symbol_names(Some(table.summary().clone()));
        (app, table)
    }

    #[test]
    fn demangled_names_display_filter_and_go_to_by_either_form_while_labels_win() {
        let context = egui::Context::default();
        let (mut app, table) = demangled_app();
        assert_eq!(app.function_names(0x1000), Some(("_ZN4demo3fooEv", None)));
        let (pending, reply) = symbol_reply(&app, 0, table.page(0).unwrap());
        app.receive(pending, reply, &context);
        assert!(app.symbol_fetch.is_none());
        assert_eq!(
            app.function_names(0x1000),
            Some(("demo::foo", Some("_ZN4demo3fooEv")))
        );
        assert_eq!(app.function_names(0x1040), Some(("next", None)));
        // Names alone never become annotations, history or unsaved changes.
        assert!(app.session.as_ref().unwrap().annotations.is_empty());
        assert_eq!((app.revision, app.undo.len()), (0, 0));
        assert_eq!(
            app.info.as_ref().unwrap().functions[0].name,
            "_ZN4demo3fooEv"
        );
        assert_eq!(app.resolve_location("_ZN4demo3fooEv"), Ok(0x1000));
        assert_eq!(app.resolve_location("demo::foo"), Ok(0x1000));
        assert!(app.resolve_location("demo::fo").is_err());
        for query in ["DEMO::F", "3fooev"] {
            app.function_filter = query.into();
            app.restart_filter();
            assert_eq!(app.filtered_functions, [0], "{query}");
        }
        app.edit_annotation(
            0x1000,
            Annotation {
                label: "analyst_name".into(),
                ..Annotation::default()
            },
        );
        assert_eq!(
            app.function_names(0x1000),
            Some(("analyst_name", Some("_ZN4demo3fooEv")))
        );
        assert_eq!(app.reference_name(0x1000), Some("analyst_name"));
        app.function_filter = "analyst".into();
        app.restart_filter();
        assert_eq!(app.filtered_functions, [0]);
        // The label stays bound to the address, never to either name.
        let session = app.session.as_ref().unwrap();
        assert_eq!(session.annotations.len(), 1);
        assert_eq!(session.annotations[&0x1000].label, "analyst_name");
        assert_eq!(app.resolve_location("analyst_name"), Ok(0x1000));
        assert_eq!(app.resolve_location("_ZN4demo3fooEv"), Ok(0x1000));
    }

    #[test]
    fn stale_and_invalid_symbol_pages_never_adopt_names_or_retry() {
        let context = egui::Context::default();
        let (mut app, table) = demangled_app();
        let page = table.page(0).unwrap();
        // Another worker epoch or binary generation cannot complete this table.
        app.worker_epoch += 1;
        let (pending, reply) = symbol_reply(&app, 0, page.clone());
        app.receive(pending, reply, &context);
        assert!(app.symbols().is_none() && app.symbol_fetch.is_some());
        app.worker_epoch -= 1;
        app.generation += 1;
        let (pending, reply) = symbol_reply(&app, 0, page.clone());
        app.receive(pending, reply, &context);
        assert!(app.symbols().is_none());
        app.generation -= 1;
        let mut tampered = page.clone();
        tampered.entries[0].display = Some("demo::bar".into());
        let (pending, reply) = symbol_reply(&app, 0, tampered);
        app.receive(pending, reply, &context);
        assert!(app.status.contains("symbol names"), "{}", app.status);
        assert!(app.symbols().is_none() && app.symbol_fetch.is_none());
        assert_eq!(app.function_names(0x1000), Some(("_ZN4demo3fooEv", None)));
        // A replacement worker announcing the same table does not refetch it.
        app.begin_symbol_names(Some(table.summary().clone()));
        assert!(app.symbol_fetch.is_none());
        // An adopted table also survives a replacement worker for the same image.
        app.symbol_failed = None;
        app.begin_symbol_names(Some(table.summary().clone()));
        let (pending, reply) = symbol_reply(&app, 0, page);
        app.receive(pending, reply, &context);
        assert!(app.symbols().is_some());
        app.worker_epoch += 1;
        app.begin_symbol_names(Some(table.summary().clone()));
        assert!(app.symbol_fetch.is_none() && app.symbols().is_some());
    }

    #[test]
    fn data_targets_request_bytes_without_function_navigation_or_stale_selection() {
        let context = egui::Context::default();
        let mut app = semantic_app();
        app.tab = Tab::References;
        app.semantic.select_instruction(0x1004);
        let function = app.view().unwrap().address;
        let history = app.history.clone();
        let generation = app.selection_generation;
        let selected = app.selected;
        let semantic_addresses = app.semantic.addresses.clone();
        app.read_data_reference(0x1080, 4, &context);
        assert_eq!(app.selected, selected);
        assert_eq!(app.xref_target.map(|t| t.address), Some(0x1080));
        assert_eq!(app.view().unwrap().address, function);
        assert_eq!(app.history, history);
        assert_eq!(app.selection_generation, generation);
        assert_eq!(app.semantic.addresses, semantic_addresses);
        assert!(app.tab == Tab::References);

        // The same reply can complete a read without stealing a newer tab.
        for changed in 0..5 {
            app.tab = Tab::References;
            app.status = "waiting".into();
            let pending = Pending {
                result: None,
                id: 1,
                request: Request::Bytes {
                    address: 0x1080,
                    length: 4,
                },
                started: Instant::now(),
                selection: app.selection_generation,
                revision: app.revision,
                byte_origin: (app.selected, app.tab),
                bytes: Some(ByteBinding {
                    generation: app.generation,
                    intent: app.byte_intent,
                    destination: ByteDestination::Decode,
                }),
            };
            match changed {
                1 => app.tab = Tab::Strings,
                2 => app.selection_generation = app.selection_generation.wrapping_add(1),
                3 => app.revision += 1,
                4 => app.selected = Some(0x1008),
                _ => {}
            }
            app.receive(
                pending,
                Response::Bytes {
                    address: 0x1080,
                    bytes: vec![1, 2, 3, 4],
                },
                &context,
            );
            match changed {
                0 => assert!(app.tab == Tab::Decode),
                1 => {
                    assert!(app.tab == Tab::Strings);
                    assert_eq!(app.status, "Bytes loaded into decoder");
                }
                _ => assert_eq!(app.status, "waiting"),
            }
        }
    }

    #[test]
    fn propagated_access_hover_preserves_row_navigation() {
        let context = egui::Context::default();
        theme::install(&context);
        context.style_mut_of(egui::Theme::Dark, |style| {
            style.interaction.tooltip_delay = 0.0
        });
        let mut app = semantic_app();
        app.info.as_mut().unwrap().architecture = "AArch64".into();
        app.reference_data = true;
        let report = CallAnalysis {
            data: Some(DataAnalysis {
                references: vec![DataReference {
                    function: 0x1000,
                    address: 0x1004,
                    target: 0x1080,
                    size: 4,
                    access: DataAccess::Read,
                    provenance: DataProvenance::Propagated,
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        let index = crate::call_analysis::CallIndex::new(report);
        app.set_call_index(Some(Arc::new(index)));
        let frame = |app: &mut DesktopApp, events| {
            let mut output = context.run_ui(
                egui::RawInput {
                    time: Some(context.input(|input| input.time) + 0.25),
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(800.0, 400.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ui| {
                    app.data_references_panel(ui, Some((0x1000, false)));
                },
            );
            output.textures_delta.clear();
            output
        };
        frame(&mut app, vec![]);
        let output = frame(&mut app, vec![]);
        let pos = text_position(&output, "Read*", 0) + egui::vec2(6.0, 5.0);
        frame(&mut app, vec![egui::Event::PointerMoved(pos)]);
        let output = frame(&mut app, vec![]);
        assert!(rendered_text(&output).iter().any(|text| {
            text.contains("* Address from register constants carried from earlier instructions.")
        }));
        frame(&mut app, pointer_events(pos));
        assert_eq!(app.selected, Some(0x1004));
        assert!(app.tab == Tab::Listing);
    }

    #[test]
    fn missing_inferred_signature_is_discoverable_in_warning_menu() {
        let context = egui::Context::default();
        theme::install(&context);
        let mut app = semantic_app();
        edit_semantics(&mut app, |semantics| semantics.prototype = None);
        app.begin_signature_editor();
        let frame = |app: &mut DesktopApp, events| {
            let mut output = context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(900.0, 600.0),
                    )),
                    events,
                    ..Default::default()
                },
                |_| app.signature_window(&context),
            );
            output.textures_delta.clear();
            output
        };
        frame(&mut app, vec![]);
        let output = frame(&mut app, vec![]);
        let pos = text_position(&output, "    1", 0) + egui::vec2(8.0, 5.0);
        frame(&mut app, pointer_events(pos));
        let output = frame(&mut app, vec![]);
        assert!(rendered_text(&output).iter().any(|text| {
            text.contains("No inferred prototype. Choose types or refresh decompilation.")
        }));
        assert!(app.signature_editor.as_ref().unwrap().return_type.is_none());
    }

    #[test]
    fn data_reference_adoption_is_validated_and_cleared_on_reopen() {
        let context = egui::Context::default();
        let mut app = keyboard_app();
        app.info.as_mut().unwrap().architecture = "x86-64".into();
        let report = CallAnalysis {
            decode_attempts: 1,
            functions_examined: 1,
            data: Some(DataAnalysis {
                references: vec![DataReference {
                    function: 0x1000,
                    address: 0x1004,
                    target: 0x1080,
                    size: 4,
                    access: DataAccess::Read,
                    provenance: DataProvenance::InstructionLocal,
                }],
                operations_charged: 1,
                accesses_examined: 1,
                ..Default::default()
            }),
            ..Default::default()
        };
        for valid in [true, false] {
            let pending = Pending {
                id: 1,
                request: Request::Discover,
                started: Instant::now(),
                selection: app.selection_generation,
                revision: app.revision,
                byte_origin: (app.selected, app.tab),
                bytes: None,
                result: None,
            };
            let mut analysis = report.clone();
            if !valid {
                analysis.data.as_mut().unwrap().references[0].target = 0x2000;
            }
            app.receive(
                pending,
                Response::Functions {
                    functions: app.info.as_ref().unwrap().functions.clone(),
                    truncated: false,
                    analysis,
                },
                &context,
            );
            // A malformed worker reply must not replace previously validated evidence.
            assert_eq!(
                app.call_index
                    .as_ref()
                    .unwrap()
                    .report
                    .data
                    .as_ref()
                    .unwrap()
                    .references[0]
                    .target,
                0x1080
            );
            if !valid {
                assert!(app.status.contains("Invalid worker reference analysis"));
            }
        }
        app.reference_data = true;
        app.xref_target = Some(XrefTarget {
            address: 0x1080,
            kind: TargetKind::DataAccess,
        });
        app.reference_query = "1080".into();
        app.clear_views();
        assert!(app.call_index.is_none());
        assert!(!app.reference_data);
        assert!(app.xref_target.is_none());
        assert!(app.reference_query.is_empty());
    }

    pub(super) fn key_event(key: egui::Key, modifiers: egui::Modifiers) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: Some(key),
            pressed: true,
            repeat: false,
            modifiers,
        }
    }

    /// Headless checks inspect the shapes without uploading textures to a GPU.
    pub(super) fn test_ui(
        context: &egui::Context,
        input: egui::RawInput,
        draw: impl FnMut(&mut egui::Ui),
    ) -> egui::FullOutput {
        let mut output = context.run_ui(input, draw);
        output.textures_delta.clear();
        output
    }

    fn keyboard_frame(context: &egui::Context, app: &mut DesktopApp, events: Vec<egui::Event>) {
        test_ui(
            context,
            egui::RawInput {
                events,
                ..Default::default()
            },
            |ui| app.draw(ui),
        );
    }

    #[test]
    fn symbol_tree_scrollbars_and_rows_follow_dock_width_in_both_directions() {
        fn frame(
            context: &egui::Context,
            app: &mut DesktopApp,
            width: f32,
            events: Vec<egui::Event>,
        ) -> egui::FullOutput {
            let mut output = context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1000.0, 720.0),
                    )),
                    events,
                    ..Default::default()
                },
                |root| {
                    egui::Panel::left("tree-resize-test")
                        .exact_size(width)
                        .frame(egui::Frame::NONE)
                        .show(root, |ui| app.symbol_tree(ui));
                },
            );
            output.textures_delta.clear();
            output
        }

        let context = egui::Context::default();
        theme::install(&context);
        context.all_styles_mut(|style| {
            style.animation_time = 0.0;
            // Solid tracks make actual scrollbar geometry observable, including
            // when the pointer is elsewhere in this headless rendering test.
            style.spacing.scroll = egui::style::ScrollStyle::solid();
        });
        let mut app = keyboard_app();
        app.info.as_mut().unwrap().functions = (0..512)
            .map(|index| FunctionInfo {
                address: 0x1000 + index * 16,
                name: format!("resize_function_{index:04}_{}", "long_name_".repeat(15)),
            })
            .collect();
        app.strings_scanned = true;
        app.strings = (0..512)
            .map(|index| StringEntry {
                length: None,
                address: 0x9000 + index * 256,
                text: format!("resize_string_{index:04}_{}", "long_text_".repeat(15)),
                encoding: "ASCII".into(),
            })
            .collect();
        frame(&context, &mut app, 260.0, vec![]);
        let output = frame(&context, &mut app, 260.0, vec![]);
        let functions = text_position(&output, "Functions (512)", 0);
        frame(&context, &mut app, 260.0, pointer_events(functions));
        let output = frame(&context, &mut app, 260.0, vec![]);
        let strings = text_position(&output, "Strings (512)", 0);
        frame(&context, &mut app, 260.0, pointer_events(strings));

        let mut widths = Vec::new();
        let mut scrollbar_rights = Vec::new();
        for width in [260.0, 430.0, 260.0] {
            frame(&context, &mut app, width, vec![]);
            let output = frame(&context, &mut app, width, vec![]);
            let bars: Vec<_> = output
                .shapes
                .iter()
                .filter_map(|shape| {
                    if let egui::epaint::Shape::Rect(rect) = &shape.shape {
                        (rect.rect.height() > 100.0 && rect.rect.width() < 20.0)
                            .then_some(rect.rect)
                    } else {
                        None
                    }
                })
                .collect();
            assert_eq!(
                bars.len(),
                2,
                "each expanded list has its own bounded scrollbar"
            );
            assert!((bars[0].right() - bars[1].right()).abs() < 2.0);
            assert!(
                bars[0].right() > width - 35.0,
                "scrollbars follow the dock edge"
            );
            scrollbar_rights.push(bars[0].right());

            let mut row_widths = Vec::new();
            for prefix in ["resize_function_", "resize_string_"] {
                let rows: Vec<_> = output
                    .shapes
                    .iter()
                    .filter_map(|shape| {
                        if let egui::epaint::Shape::Text(text) = &shape.shape {
                            text.galley
                                .text()
                                .starts_with(prefix)
                                .then_some((shape.clip_rect, &text.galley))
                        } else {
                            None
                        }
                    })
                    .collect();
                assert!(!rows.is_empty(), "expanded rows are rendered");
                assert!(rows.len() < 20, "lists remain virtualized");
                assert!(rows.iter().all(|(_, galley)| galley.rows.len() == 1));
                assert!(
                    rows[0].0.right() > width - 40.0,
                    "row clipping follows the resized viewport"
                );
                row_widths.push(rows[0].0.width());
            }
            widths.push(row_widths);
        }
        assert!(scrollbar_rights[1] - scrollbar_rights[0] > 150.0);
        assert!((scrollbar_rights[2] - scrollbar_rights[0]).abs() < 2.0);
        for ((narrow, wide), restored) in widths[0].iter().zip(&widths[1]).zip(&widths[2]) {
            assert!(wide - narrow > 150.0);
            assert!((restored - narrow).abs() < 2.0);
        }
    }

    #[test]
    fn help_shortcut_respects_focus_dialogs_repeats_and_file_jobs() {
        let f1 = || {
            let press = key_event(egui::Key::F1, egui::Modifiers::NONE);
            let mut release = press.clone();
            if let egui::Event::Key { pressed, .. } = &mut release {
                *pressed = false;
            }
            vec![press, release]
        };
        // Exercise the first frame of a non-editing modal independently of
        // any previous dialog's keyboard focus or modal layer.
        {
            let context = egui::Context::default();
            let mut app = keyboard_app();
            app.analyze_prompt = Some(AnalyzePrompt {
                generation: app.generation,
                first_open: true,
            });
            keyboard_frame(&context, &mut app, f1());
            assert!(app.help_dialog.is_none());
        }
        let context = egui::Context::default();
        let mut app = keyboard_app();
        keyboard_frame(&context, &mut app, vec![]);
        let filter = egui::Id::unique("function-filter");
        context.memory_mut(|memory| memory.request_focus(filter));
        keyboard_frame(&context, &mut app, vec![]);
        keyboard_frame(&context, &mut app, f1());
        assert!(app.help_dialog.is_none());
        context.memory_mut(|memory| memory.surrender_focus(filter));

        let (_sender, receiver) = mpsc::sync_channel(1);
        app.file_job = Some(receiver);
        keyboard_frame(&context, &mut app, f1());
        assert!(app.help_dialog.is_none());
        app.file_job = None;

        app.begin_go_to();
        keyboard_frame(&context, &mut app, f1());
        assert!(app.help_dialog.is_none());
        app.browser_dialog = None;

        // A modal without a text editor must block Help too.
        app.analyze_prompt = Some(AnalyzePrompt {
            generation: app.generation,
            first_open: true,
        });
        keyboard_frame(&context, &mut app, f1());
        assert!(app.help_dialog.is_none());
        app.analyze_prompt = None;
        keyboard_frame(&context, &mut app, vec![]);
        keyboard_frame(&context, &mut app, vec![]);

        // Hold F1 across the end of a file job. egui derives repeat from
        // whether the key was already down, rather than trusting the flag.
        let (_sender, receiver) = mpsc::sync_channel(1);
        app.file_job = Some(receiver);
        keyboard_frame(
            &context,
            &mut app,
            vec![key_event(egui::Key::F1, egui::Modifiers::NONE)],
        );
        app.file_job = None;
        let mut repeat = key_event(egui::Key::F1, egui::Modifiers::NONE);
        if let egui::Event::Key { repeat, .. } = &mut repeat {
            *repeat = true;
        }
        keyboard_frame(&context, &mut app, vec![repeat]);
        assert!(app.help_dialog.is_none());
        let mut release = key_event(egui::Key::F1, egui::Modifiers::NONE);
        if let egui::Event::Key { pressed, .. } = &mut release {
            *pressed = false;
        }
        keyboard_frame(&context, &mut app, vec![release.clone()]);
        keyboard_frame(
            &context,
            &mut app,
            vec![key_event(egui::Key::F1, egui::Modifiers::SHIFT)],
        );
        assert!(app.help_dialog.is_none());
        keyboard_frame(&context, &mut app, vec![release]);
        keyboard_frame(&context, &mut app, f1());
        assert_eq!(app.help_dialog, Some(crate::help::HelpDialog::Shortcuts));
    }

    #[test]
    fn help_menu_dialogs_close_and_f1_works_without_a_binary() {
        let context = egui::Context::default();
        theme::install(&context);
        let mut app = DesktopApp::empty(None);
        let frame = |app: &mut DesktopApp, events| {
            let mut output = context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1200.0, 800.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ui| app.draw(ui),
            );
            output.textures_delta.clear();
            output
        };
        let click = |output: &egui::FullOutput, label: &str| {
            let position = output
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::epaint::Shape::Text(text) if text.galley.text() == label => {
                        Some(text.pos + text.galley.rect.center().to_vec2())
                    }
                    _ => None,
                })
                .expect("visible Help control");
            pointer_events(position)
        };
        frame(
            &mut app,
            vec![key_event(egui::Key::F1, egui::Modifiers::NONE)],
        );
        assert_eq!(app.help_dialog, Some(crate::help::HelpDialog::Shortcuts));
        frame(&mut app, vec![]);
        frame(&mut app, vec![]);
        frame(
            &mut app,
            vec![key_event(egui::Key::Escape, egui::Modifiers::NONE)],
        );
        assert!(app.help_dialog.is_none());
        app = keyboard_app();
        for (label, expected) in [
            ("Keyboard shortcuts", crate::help::HelpDialog::Shortcuts),
            ("About Ghidra Rust", crate::help::HelpDialog::About),
        ] {
            let output = frame(&mut app, vec![]);
            frame(&mut app, click(&output, "Help"));
            frame(&mut app, vec![]);
            let output = frame(&mut app, vec![]);
            frame(&mut app, click(&output, label));
            assert_eq!(app.help_dialog, Some(expected));
            assert!(!egui::Popup::is_any_open(&context));
            frame(&mut app, vec![]);
            let output = frame(&mut app, vec![]);
            // Help owns keyboard focus; background navigation cannot run.
            frame(
                &mut app,
                vec![key_event(egui::Key::Space, egui::Modifiers::NONE)],
            );
            assert!(app.tab == Tab::Listing);
            frame(&mut app, click(&output, "×"));
            assert!(app.help_dialog.is_none());
        }
        let output = frame(&mut app, vec![]);
        frame(&mut app, click(&output, "Help"));
        frame(&mut app, vec![]);
        let output = frame(&mut app, vec![]);
        frame(&mut app, click(&output, "Check for updates…"));
        assert!(app.updater.open);
        frame(&mut app, vec![]);
        frame(
            &mut app,
            vec![key_event(egui::Key::Space, egui::Modifiers::NONE)],
        );
        assert!(app.tab == Tab::Listing);
        frame(
            &mut app,
            vec![key_event(egui::Key::F1, egui::Modifiers::NONE)],
        );
        assert!(app.help_dialog.is_none());
        frame(&mut app, vec![]);
        frame(
            &mut app,
            vec![key_event(egui::Key::Escape, egui::Modifiers::NONE)],
        );
        assert!(!app.updater.open);
    }

    #[test]
    fn update_restart_intent_uses_save_prompt_and_cancel_keeps_the_session() {
        let context = egui::Context::default();
        theme::install(&context);
        let mut app = keyboard_app();
        app.revision = app.saved_revision + 1;
        let selection = app.selected;
        app.request_intent(Intent::InstallUpdate, &context);
        assert!(matches!(app.intent, Some(Intent::InstallUpdate)));
        assert!(app.dirty());
        assert!(!app.quit_confirmed);
        assert!(app.restart.take().is_none());
        // Cancelling the save prompt neither installs nor discards anything.
        let draw = |app: &mut DesktopApp, events| {
            let mut output = context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1200.0, 800.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ui| app.draw(ui),
            );
            output.textures_delta.clear();
            output
        };
        draw(&mut app, vec![]);
        let output = draw(&mut app, vec![]);
        let position = output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::epaint::Shape::Text(text) if text.galley.text() == "Cancel" => {
                    Some(text.pos + text.galley.rect.center().to_vec2())
                }
                _ => None,
            })
            .expect("save prompt Cancel control");
        draw(&mut app, pointer_events(position));
        assert!(app.intent.is_none());
        assert_eq!(app.selected, selection);
        assert!(app.dirty());
        // A save that still has newer edits must present the prompt again.
        app.after_save = Some(Intent::InstallUpdate);
        app.finish_save(&context);
        assert!(matches!(app.intent, Some(Intent::InstallUpdate)));
        assert!(!app.quit_confirmed);
    }

    #[test]
    fn closing_during_install_cannot_reopen_a_discard_prompt_or_exit_early() {
        let context = egui::Context::default();
        theme::install(&context);
        let mut app = keyboard_app();
        // Discarding unsaved work before installation leaves the revision dirty.
        app.revision = app.saved_revision + 1;
        let (job, _completion) = crate::updater::Job::pending_for_test();
        app.updater.install(job);
        let mut input = egui::RawInput::default();
        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .events
            .push(egui::ViewportEvent::Close);
        let mut output = context.run_ui(input, |ui| app.draw(ui));
        output.textures_delta.clear();
        assert!(app.updater.installing());
        assert!(app.intent.is_none());
        assert!(!app.quit_confirmed);
        assert!(app.restart.take().is_none());
    }

    #[test]
    fn rename_shortcut_selects_the_old_name_and_enter_commits_the_replacement() {
        let context = egui::Context::default();
        let mut app = keyboard_app();
        keyboard_frame(
            &context,
            &mut app,
            vec![key_event(egui::Key::L, egui::Modifiers::NONE)],
        );
        assert!(matches!(
            app.browser_dialog.as_ref().unwrap().kind,
            BrowserDialogKind::Rename {
                address: 0x1000,
                function: true
            }
        ));
        keyboard_frame(&context, &mut app, vec![]);
        keyboard_frame(
            &context,
            &mut app,
            vec![egui::Event::Text("new_entry".into())],
        );
        assert_eq!(app.browser_dialog.as_ref().unwrap().text, "new_entry");
        keyboard_frame(
            &context,
            &mut app,
            vec![key_event(egui::Key::Enter, egui::Modifiers::NONE)],
        );
        assert!(app.browser_dialog.is_none());
        assert_eq!(
            app.session.as_ref().unwrap().annotations[&0x1000].label,
            "new_entry"
        );
        assert!(app.dirty());
    }

    #[test]
    fn typing_shortcut_characters_in_a_filter_does_not_execute_commands() {
        for tab in [Tab::Listing, Tab::Hex] {
            let context = egui::Context::default();
            let mut app = keyboard_app();
            app.tab = tab;
            keyboard_frame(&context, &mut app, vec![]);
            context.memory_mut(|memory| memory.request_focus(egui::Id::unique("function-filter")));
            keyboard_frame(&context, &mut app, vec![]);
            keyboard_frame(
                &context,
                &mut app,
                vec![
                    key_event(egui::Key::L, egui::Modifiers::NONE),
                    key_event(egui::Key::G, egui::Modifiers::NONE),
                    key_event(egui::Key::Semicolon, egui::Modifiers::NONE),
                    key_event(egui::Key::Space, egui::Modifiers::NONE),
                    egui::Event::Text("lg; ".into()),
                ],
            );
            assert_eq!(app.function_filter, "lg; ");
            assert!(app.browser_dialog.is_none());
            assert!(!app.annotations_open);
            assert!(app.tab == tab);
            assert!(!app.dirty());
        }
    }

    #[test]
    fn chooser_does_not_leak_application_shortcuts() {
        let tap = |key, modifiers| {
            let press = key_event(key, modifiers);
            let mut release = press.clone();
            if let egui::Event::Key { pressed, .. } = &mut release {
                *pressed = false;
            }
            [press, release]
        };
        let shortcuts = || {
            [
                (egui::Key::F1, egui::Modifiers::NONE),
                (egui::Key::L, egui::Modifiers::NONE),
                (egui::Key::G, egui::Modifiers::NONE),
                (egui::Key::Semicolon, egui::Modifiers::NONE),
                (egui::Key::X, egui::Modifiers::NONE),
                (egui::Key::Space, egui::Modifiers::NONE),
                (egui::Key::S, egui::Modifiers::COMMAND),
                (egui::Key::Z, egui::Modifiers::COMMAND),
                (egui::Key::ArrowLeft, egui::Modifiers::ALT),
                (egui::Key::ArrowRight, egui::Modifiers::ALT),
            ]
            .into_iter()
            .flat_map(|(key, modifiers)| tap(key, modifiers))
            .collect::<Vec<_>>()
        };
        let context = egui::Context::default();
        let mut app = keyboard_app();
        app.selected = Some(0x1004);
        keyboard_frame(&context, &mut app, vec![]);
        let before = (app.tab, app.selected, app.history_index);
        let unchanged = |app: &DesktopApp| {
            assert!(app.help_dialog.is_none() && app.browser_dialog.is_none());
            assert!(!app.annotations_open);
            assert_eq!((app.tab, app.selected, app.history_index), before);
        };
        // The file job exists before its chooser request arrives.
        let (_events, receiver) = mpsc::sync_channel(1);
        app.file_job = Some(receiver);
        let directory = tempfile::tempdir().unwrap();
        let initial = directory.path().to_path_buf();
        let sender = app.file_dialogs.sender();
        let task = std::thread::spawn(move || {
            request_file(&sender, FileDialogKind::OpenBinary, Some(initial))
        });
        for _ in 0..10_000 {
            keyboard_frame(&context, &mut app, shortcuts());
            unchanged(&app);
            if app.file_dialogs.is_open() {
                break;
            }
            std::thread::yield_now();
        }
        assert!(app.file_dialogs.is_open());
        for _ in 0..3 {
            keyboard_frame(&context, &mut app, shortcuts());
            unchanged(&app);
        }
        keyboard_frame(
            &context,
            &mut app,
            tap(egui::Key::Escape, egui::Modifiers::NONE).into(),
        );
        assert!(!app.file_dialogs.is_open());
        assert_eq!(task.join().unwrap(), None);
        // The completion frame, before the job reply is adopted.
        keyboard_frame(&context, &mut app, shortcuts());
        unchanged(&app);
    }

    #[test]
    fn rename_escape_cancels_and_file_jobs_block_shortcuts() {
        let context = egui::Context::default();
        let mut app = keyboard_app();
        app.begin_rename();
        keyboard_frame(&context, &mut app, vec![]);
        keyboard_frame(
            &context,
            &mut app,
            vec![egui::Event::Text("cancelled".into())],
        );
        keyboard_frame(
            &context,
            &mut app,
            vec![key_event(egui::Key::Escape, egui::Modifiers::NONE)],
        );
        assert!(app.browser_dialog.is_none());
        assert!(!app.dirty());
        let (_sender, receiver) = mpsc::sync_channel(1);
        app.file_job = Some(receiver);
        keyboard_frame(
            &context,
            &mut app,
            vec![key_event(egui::Key::L, egui::Modifiers::NONE)],
        );
        assert!(app.browser_dialog.is_none());
    }

    #[test]
    fn labels_target_the_selected_address_and_names_remain_saveable() {
        let mut app = keyboard_app();
        let context = egui::Context::default();
        app.selected = Some(0x1004);
        app.begin_rename();
        assert!(matches!(
            app.browser_dialog.as_ref().unwrap().kind,
            BrowserDialogKind::Rename {
                address: 0x1004,
                function: false
            }
        ));
        for name in ["".to_owned(), "line\nbreak".into(), "🦀".repeat(65)] {
            assert!(app.rename_at(0x1004, &name, &context).is_err());
            assert!(!app.dirty());
        }
        // Submit the dialog before invoking history. While it is open the
        // input field owns Undo, even when validation rejects a name.
        keyboard_frame(&context, &mut app, vec![]);
        keyboard_frame(
            &context,
            &mut app,
            vec![egui::Event::Text("loop_body".into())],
        );
        keyboard_frame(
            &context,
            &mut app,
            vec![key_event(egui::Key::Enter, egui::Modifiers::NONE)],
        );
        assert!(app.browser_dialog.is_none());
        assert_eq!(
            app.session.as_ref().unwrap().annotations[&0x1004].label,
            "loop_body"
        );
        assert!(
            !app.session
                .as_ref()
                .unwrap()
                .annotations
                .contains_key(&0x1000)
        );
        assert_eq!(app.info.as_ref().unwrap().functions[0].name, "entry");
        assert_eq!(app.resolve_location("loop_body").unwrap(), 0x1004);
        assert_eq!(app.resolve_location("next").unwrap(), 0x1040);
        assert_eq!(app.resolve_location("0x1040").unwrap(), 0x1040);
        assert!(app.resolve_location("0x2000").is_err());
        assert!(app.resolve_location("missing").is_err());
        keyboard_frame(&context, &mut app, vec![]);
        keyboard_frame(
            &context,
            &mut app,
            vec![key_event(egui::Key::Z, egui::Modifiers::CTRL)],
        );
        assert!(
            !app.session
                .as_ref()
                .unwrap()
                .annotations
                .contains_key(&0x1004)
        );
    }

    #[test]
    fn modified_and_repeating_letter_keys_do_not_open_rename() {
        for modifiers in [
            egui::Modifiers::CTRL,
            egui::Modifiers::SHIFT,
            egui::Modifiers::ALT,
        ] {
            assert!(
                commands::Bindings::default()
                    .lookup(&key_event(egui::Key::L, modifiers))
                    .is_none()
            );
        }
        let mut repeat = key_event(egui::Key::L, egui::Modifiers::NONE);
        if let egui::Event::Key { repeat, .. } = &mut repeat {
            *repeat = true;
        }
        assert!(commands::Bindings::default().lookup(&repeat).is_none());
        let context = egui::Context::default();
        let mut app = keyboard_app();
        app.begin_rename();
        app.generation += 1;
        keyboard_frame(&context, &mut app, vec![]);
        assert!(app.browser_dialog.is_none());
        assert!(!app.dirty());
    }

    #[test]
    fn goto_shortcut_resolves_a_function_and_comment_shortcut_focuses_the_editor() {
        let context = egui::Context::default();
        let mut app = keyboard_app();
        keyboard_frame(
            &context,
            &mut app,
            vec![key_event(egui::Key::G, egui::Modifiers::NONE)],
        );
        assert!(matches!(
            app.browser_dialog.as_ref().unwrap().kind,
            BrowserDialogKind::GoTo
        ));
        keyboard_frame(&context, &mut app, vec![]);
        keyboard_frame(&context, &mut app, vec![egui::Event::Text("next".into())]);
        keyboard_frame(
            &context,
            &mut app,
            vec![key_event(egui::Key::Enter, egui::Modifiers::NONE)],
        );
        assert_eq!(app.selected, Some(0x1040));
        assert!(app.browser_dialog.is_none());
        keyboard_frame(&context, &mut app, vec![]);
        keyboard_frame(
            &context,
            &mut app,
            vec![key_event(egui::Key::Semicolon, egui::Modifiers::NONE)],
        );
        assert!(app.annotations_open);
        keyboard_frame(&context, &mut app, vec![]);
        keyboard_frame(
            &context,
            &mut app,
            vec![egui::Event::Text("label lg; comment".into())],
        );
        assert_eq!(app.comment_edit, "label lg; comment");
        assert!(app.browser_dialog.is_none());
    }

    /// `keyboard_app` with operator-like names and labels for Go queries.
    fn go_app() -> DesktopApp {
        let mut app = keyboard_app();
        let functions = &mut app.info.as_mut().unwrap().functions;
        for (address, name) in [
            (0x1080, "operator+"),
            (0x1090, "operator->"),
            (0x10a0, "a-b"),
            (0x10b0, "operator++"),
        ] {
            functions.push(FunctionInfo {
                address,
                name: name.into(),
            });
        }
        let annotations = &mut app.session.as_mut().unwrap().annotations;
        for (address, label) in [
            (0x10c0, "-[Foo bar]"),
            (0x10d0, "1040"),
            // A whole-query match is final, even when it is unmapped.
            (0x9000, "next-1"),
        ] {
            annotations.insert(
                address,
                Annotation {
                    label: label.into(),
                    ..Default::default()
                },
            );
        }
        app
    }

    #[test]
    fn go_queries_try_whole_names_first_then_checked_hex_offsets() {
        let app = go_app();
        let unknown = Err(
            "Enter a hex address or exact name, optionally +/- hex offsets, or file(offset)"
                .to_string(),
        );
        let outside = Err("Address is outside mapped program memory".to_string());
        let overflow = Err("Offset leaves the address space".to_string());
        for (query, expected) in [
            // Existing whole-query behavior, including a leading `+`.
            ("1040", Ok(0x1040)),
            ("0X1040", Ok(0x1040)),
            ("+1040", Ok(0x1040)),
            ("next", Ok(0x1040)),
            ("operator+", Ok(0x1080)),
            ("operator->", Ok(0x1090)),
            ("a-b", Ok(0x10a0)),
            ("operator++", Ok(0x10b0)),
            ("-[Foo bar]", Ok(0x10c0)),
            ("next-1", outside.clone()),
            ("0x10", outside.clone()),
            // One offset after the last operator, from a strict hex or exact name.
            ("next+0x20", Ok(0x1060)),
            (" next + 20 ", Ok(0x1060)),
            ("next\t-\t0X10", Ok(0x1030)),
            ("0x1010-0x10", Ok(0x1000)),
            ("1000+FF", Ok(0x10ff)),
            ("operator++0x10", Ok(0x1090)),
            ("operator->+4", Ok(0x1094)),
            ("a-b-0xa0", Ok(0x1000)),
            ("-[Foo bar]+0x4", Ok(0x10c4)),
            ("1040+0", Ok(0x1040)),
            ("next+000000000000000f", Ok(0x104f)),
            // The base may lie outside mapped memory when the result does not.
            ("0x2000-0xfc0", Ok(0x1040)),
            ("next+0xc0", outside.clone()),
            ("ffffffffffffffff+1", overflow.clone()),
            ("0-1", overflow.clone()),
            ("next-0x1041", overflow.clone()),
            // Chained terms: the fewest trailing terms whose rest is a base,
            // applied left to right, each step checked.
            ("next+0x10+0x10", Ok(0x1060)),
            ("next+10-4", Ok(0x104c)),
            ("1000+20+8", Ok(0x1028)),
            (" 0x1000 + 20 - 0x8 + 1 ", Ok(0x1019)),
            ("operator+++4+4", Ok(0x10b8)),
            // `a-b` is a name, so its `-b` is never read as a term from `a`.
            ("a-b-a0+10", Ok(0x1010)),
            ("next-2-1", Ok(0x103d)),
            // The label `next-1` is the longer base, so this is 0x9000 - 1.
            ("next-1-1", outside.clone()),
            ("0x2000-0x1000-0xfc0+0x1000", Ok(0x1040)),
            ("0-1+2", overflow.clone()),
            ("ffffffffffffffff+1-2", overflow.clone()),
            ("next+0x10-0x1051", overflow),
            ("", unknown.clone()),
            ("next+", unknown.clone()),
            ("next+0x", unknown.clone()),
            ("next+0xg", unknown.clone()),
            ("next+1 2", unknown.clone()),
            ("next+-10", unknown.clone()),
            ("next-+10", unknown.clone()),
            ("+0x10", unknown.clone()),
            ("+1040+0x10", unknown.clone()),
            ("0x+1040+0", unknown.clone()),
            ("next+0x10+zz", unknown.clone()),
            ("next+0x10+", unknown.clone()),
            ("next++0x10+1", unknown.clone()),
            ("next*2", unknown.clone()),
            ("next*2+1", unknown.clone()),
            ("next/2+1", unknown.clone()),
            ("(next)+1", unknown.clone()),
            ("(next+1)+1", unknown.clone()),
            ("missing+10+10", unknown.clone()),
            ("next+0x00000000000000001", unknown.clone()),
            ("missing+10", unknown.clone()),
        ] {
            assert_eq!(app.resolve_location(query), expected, "{query:?}");
        }
        // A hex-like label never shadows the address it spells.
        assert_eq!(app.resolve_location("1040+0x10"), Ok(0x1050));
        assert_eq!(app.resolve_location("1040+0x10-0x10"), Ok(0x1040));
        // Up to 16 terms; a 17th is named rather than misread.
        let terms = |count| format!("1000{}", "+1".repeat(count));
        assert_eq!(app.resolve_location(&terms(16)), Ok(0x1010));
        assert_eq!(
            app.resolve_location(&terms(17)),
            Err("Use at most 16 +/- offsets".into())
        );
        assert_eq!(app.resolve_location(&terms(40)), unknown);

        // Raw symbols and display names are bases too.
        let context = egui::Context::default();
        let (mut app, table) = demangled_app();
        let (pending, reply) = symbol_reply(&app, 0, table.page(0).unwrap());
        app.receive(pending, reply, &context);
        assert_eq!(app.resolve_location("_ZN4demo3fooEv+4"), Ok(0x1004));
        assert_eq!(app.resolve_location("demo::foo + 0x10"), Ok(0x1010));
        assert!(app.resolve_location("demo::fo+4").is_err());
    }

    #[test]
    fn go_to_opens_exact_code_owners_or_hex_and_rejects_without_side_effects() {
        let context = egui::Context::default();
        let mut app = hex_app();
        app.history = vec![crate::linkage_ui::Place::Code(0x1000)];
        app.tab = Tab::Strings;
        let functions = app.info.as_ref().unwrap().functions.clone();
        let state = |app: &DesktopApp| {
            (
                app.selected,
                app.history.clone(),
                app.history_index,
                app.tab,
                app.data_location,
                app.address.clone(),
                app.view().map(|view| view.address),
            )
        };
        let before = state(&app);
        for query in [
            "missing",
            "entry+zz",
            "0xfff",
            "entry-1",
            "entry+0x10000",
            "ffffffffffffffff+1",
        ] {
            assert!(app.go_to(query, &context).is_err(), "{query}");
            assert_eq!(state(&app), before, "{query}");
        }

        // An observed instruction of the displayed CFG opens in its owner.
        app.go_to("entry+4", &context).unwrap();
        assert_eq!((app.tab, app.selected), (Tab::Listing, Some(0x1004)));
        assert_eq!(app.view().map(|view| view.address), Some(0x1000));
        assert_eq!(
            app.history.last(),
            Some(&crate::linkage_ui::Place::Code(0x1004))
        );
        // Graph stays Graph for code.
        app.tab = Tab::Graph;
        app.go_to("entry+8", &context).unwrap();
        assert_eq!((app.tab, app.selected), (Tab::Graph, Some(0x1008)));

        // Executable bytes with no known entry or observed owner open in Hex,
        // never in a guessed function.
        app.go_to("entry+0x11", &context).unwrap();
        assert_eq!(app.tab, Tab::Hex);
        assert_eq!(app.data_location, Some((0x1011, 1)));
        assert_eq!(app.view().map(|view| view.address), Some(0x1000));
        assert_eq!(app.info.as_ref().unwrap().functions, functions);
        // Initialized data and its zero-fill tail open in Hex too.
        app.go_to("8004", &context).unwrap();
        assert_eq!((app.tab, app.data_location), (Tab::Hex, Some((0x8004, 1))));
        app.go_to("0x8000+0x40", &context).unwrap();
        assert_eq!(app.data_location, Some((0x8040, 1)));

        // A known entry opens its function; Hex switches to Listing.
        app.go_to("next", &context).unwrap();
        assert_eq!((app.tab, app.selected), (Tab::Listing, Some(0x1040)));
        assert_eq!((app.data_location, app.result_scope), (None, Some(0x1040)));
        assert!(app.view().is_none());

        let place = |address| crate::linkage_ui::Place::Data { address, length: 1 };
        assert_eq!(
            app.history,
            [
                crate::linkage_ui::Place::Code(0x1000),
                crate::linkage_ui::Place::Code(0x1004),
                crate::linkage_ui::Place::Code(0x1008),
                place(0x1011),
                place(0x8004),
                place(0x8040),
                crate::linkage_ui::Place::Code(0x1040),
            ]
        );
        app.history_step(false, &context);
        assert_eq!((app.tab, app.data_location), (Tab::Hex, Some((0x8040, 1))));
        app.history_step(false, &context);
        assert_eq!(app.data_location, Some((0x8004, 1)));
        app.history_step(true, &context);
        app.history_step(true, &context);
        assert_eq!((app.selected, app.data_location), (Some(0x1040), None));
    }

    #[test]
    fn go_to_mapped_zero_opens_hex_and_returns_exactly() {
        let context = egui::Context::default();
        let mut app = keyboard_app();
        app.history = vec![crate::linkage_ui::Place::Code(0x1000)];
        app.info.as_mut().unwrap().sections.insert(
            0,
            SectionInfo {
                arm_mode: None,
                name: ".bss".into(),
                address: 0,
                size: 0x10,
                file_offset: 0,
                file_size: 0,
                executable: false,
            },
        );
        app.go_to("8-8", &context).unwrap();
        assert_eq!((app.tab, app.data_location), (Tab::Hex, Some((0, 1))));
        assert_eq!(app.selected, Some(0));
        app.go_to("entry", &context).unwrap();
        assert_eq!((app.tab, app.selected), (Tab::Listing, Some(0x1000)));
        app.history_step(false, &context);
        assert_eq!((app.tab, app.data_location), (Tab::Hex, Some((0, 1))));
        assert_eq!(app.selected, Some(0));
        app.history_step(true, &context);
        assert_eq!((app.selected, app.data_location), (Some(0x1000), None));
    }

    /// `hex_app` with headers before `.text` (file 0x400, 0xc00 below its
    /// address), a gap before `.data` (file 0x2700, 32 bytes, then
    /// zero-fill), a zero-filled `.bss` and trailing bytes to 0x2800.
    fn file_app() -> DesktopApp {
        let mut app = hex_app();
        let info = app.info.as_mut().unwrap();
        info.sections[0].file_offset = 0x400;
        info.sections[1].file_offset = 0x2700;
        info.sections.push(SectionInfo {
            arm_mode: None,
            name: ".bss".into(),
            address: 0x9000,
            size: 0x100,
            file_offset: 0,
            file_size: 0,
            executable: false,
        });
        info.file_len = 0x2800;
        app
    }

    #[test]
    fn file_queries_are_decimal_unless_0x_and_name_why_an_offset_has_no_address() {
        let mut app = file_app();
        let annotations = &mut app.session.as_mut().unwrap().annotations;
        for (address, label) in [(0x10e0, "file(100)"), (0x10f0, "file(1)")] {
            annotations.insert(
                address,
                Annotation {
                    label: label.into(),
                    ..Default::default()
                },
            );
        }
        let err = |text: &str| Err(text.to_string());
        let base = err("File offsets are decimal unless prefixed with 0x");
        let terms = err("Offsets apply to addresses, not file(…)");
        let unknown =
            err("Enter a hex address or exact name, optionally +/- hex offsets, or file(offset)");
        let header = err("File offset is before every loaded section and has no address");
        let gap = err("File offset is between sections and has no address");
        let trailing = err("File offset is after every loaded section");
        let past = err("File offset is past the end of the file");
        for (query, expected) in [
            ("file(0x400)", Ok(0x1000)),
            ("file(1024)", Ok(0x1000)),
            ("FILE( 0X400 )", Ok(0x1000)),
            ("File (1028)", Ok(0x1004)),
            ("  file(\t0x404\t)  ", Ok(0x1004)),
            ("file(0x0000000000000400)", Ok(0x1000)),
            ("file(00001024)", Ok(0x1000)),
            // Decimal, not hex: 1100 is 0x44c, not 0x1100.
            ("file(1100)", Ok(0x104c)),
            ("file(0x25ff)", Ok(0x31ff)),
            ("file(0x2704)", Ok(0x8004)),
            ("file(9988)", Ok(0x8004)),
            ("file(0x271f)", Ok(0x801f)),
            // An exact name wins, also as the base of offsets.
            ("file(100)", Ok(0x10e0)),
            ("file(1)+4", Ok(0x10f4)),
            ("file(120c)", base.clone()),
            ("file(0x400h)", base.clone()),
            ("file()", base.clone()),
            ("file( )", base.clone()),
            ("file(1 2)", base.clone()),
            ("file(-1)", base.clone()),
            ("file(+1)", base.clone()),
            ("file(main)", base.clone()),
            ("file(entry)", base.clone()),
            ("file(0x)", base.clone()),
            ("file(0x00000000000000400)", base.clone()),
            ("file(000000000000000001024)", base.clone()),
            ("file(1.5)", base.clone()),
            ("file(1e3)", base.clone()),
            ("file(0x400+4)", base),
            ("file(0x400)+4", terms.clone()),
            ("file(1024) - 0x4", terms.clone()),
            ("file(0x400)+4+4", terms),
            ("file 1024", unknown.clone()),
            ("file(1024", unknown.clone()),
            ("file1024)", unknown.clone()),
            ("file((1024))", unknown.clone()),
            ("files(1024)", unknown.clone()),
            ("4+file(0x400)", unknown.clone()),
            ("fi(1024)", unknown),
            ("file(0)", header.clone()),
            ("file(0x3ff)", header),
            ("file(0x2600)", gap.clone()),
            ("file(9983)", gap),
            ("file(0x2720)", trailing.clone()),
            ("file(10239)", trailing),
            ("file(0x2800)", past.clone()),
            ("file(10240)", past.clone()),
            ("file(0xffffffffffffffff)", past.clone()),
            ("file(18446744073709551615)", past.clone()),
            ("file(99999999999999999999)", past),
        ] {
            assert_eq!(app.resolve_location(query), expected, "{query:?}");
        }
        // Bytes two sections share name both addresses; never a guess.
        let info = app.info.as_mut().unwrap();
        let mut alias = info.sections[1].clone();
        alias.address = 0xa000;
        info.sections.push(alias.clone());
        assert_eq!(
            app.resolve_location("file(0x2704)"),
            err("File offset maps to 8004 and a004")
        );
        alias.address = 0xb000;
        app.info.as_mut().unwrap().sections.push(alias);
        assert_eq!(
            app.resolve_location("file(0x2704)"),
            err("File offset maps to 8004, a004 and more")
        );
    }

    #[test]
    fn file_offsets_go_exactly_where_their_addresses_go() {
        let context = egui::Context::default();
        let state = |app: &DesktopApp| {
            (
                app.tab,
                app.selected,
                app.data_location,
                app.history.clone(),
                app.history_index,
                app.address.clone(),
                app.result_scope,
                app.view().map(|view| view.address),
            )
        };
        for (file, address, start, tab, selected, data) in [
            // A known entry, an observed instruction (Graph stays Graph),
            // unowned executable bytes and initialized data.
            (
                "file(1088)",
                "1040",
                Tab::Strings,
                Tab::Listing,
                0x1040,
                None,
            ),
            (
                "file(0x404)",
                "1004",
                Tab::Strings,
                Tab::Listing,
                0x1004,
                None,
            ),
            ("file(1032)", "1008", Tab::Graph, Tab::Graph, 0x1008, None),
            (
                "file(0x411)",
                "1011",
                Tab::Listing,
                Tab::Hex,
                0x1011,
                Some((0x1011, 1)),
            ),
            (
                "file(9988)",
                "8004",
                Tab::Listing,
                Tab::Hex,
                0x8004,
                Some((0x8004, 1)),
            ),
        ] {
            let go = |query| {
                let mut app = file_app();
                app.history = vec![crate::linkage_ui::Place::Code(0x1000)];
                app.tab = start;
                app.go_to(query, &context).unwrap();
                state(&app)
            };
            let by_offset = go(file);
            assert_eq!(by_offset, go(address), "{file}");
            assert_eq!(
                (by_offset.0, by_offset.1, by_offset.2),
                (tab, Some(selected), data),
                "{file}"
            );
            assert_eq!(by_offset.3.len(), 2, "history records the address");
            assert_eq!(by_offset.5, address, "the field shows the address");
        }
    }

    #[test]
    fn rejected_file_and_chained_queries_change_nothing() {
        let context = egui::Context::default();
        let mut app = file_app();
        app.history = vec![crate::linkage_ui::Place::Code(0x1000)];
        app.tab = Tab::Strings;
        let state = |app: &DesktopApp| {
            (
                app.selected,
                app.history.clone(),
                app.history_index,
                app.tab,
                app.data_location,
                app.address.clone(),
                app.view().map(|view| view.address),
            )
        };
        let before = state(&app);
        for query in [
            "file(0)",
            "file(120c)",
            "file(0x2600)",
            "file(0x2720)",
            "file(0x2800)",
            "file(0x400)+4",
            "file()",
            "file(99999999999999999999)",
            "entry+4+zz",
            "entry+0x10000-0x10",
            "0-1+0x1004",
            &format!("1000{}", "+1".repeat(17)),
        ] {
            assert!(app.go_to(query, &context).is_err(), "{query}");
            assert_eq!(state(&app), before, "{query}");
        }
        // Chained terms land like the address they spell.
        app.go_to("entry+10-8", &context).unwrap();
        assert_eq!((app.tab, app.selected), (Tab::Listing, Some(0x1008)));
    }

    #[test]
    fn a_toolbar_go_rejection_is_retired_by_the_next_navigation_only() {
        let context = egui::Context::default();
        let mut app = file_app();
        let reject = |app: &mut DesktopApp, query: &str| {
            // What the toolbar does with a rejected query.
            let error = app.go_to(query, &context).unwrap_err();
            app.status = error.clone();
            app.go_error = Some(error);
        };
        reject(&mut app, "file(0)");
        app.go_to("entry", &context).unwrap();
        assert_eq!(app.status, "Ready");
        // A message set after the rejection is not the rejection's to clear.
        reject(&mut app, "file(120c)");
        app.status = "Project saved".into();
        app.go_to("entry+8", &context).unwrap();
        assert_eq!(app.status, "Project saved");
        // Back and Forward retire it too.
        reject(&mut app, "file(0)");
        app.history_step(false, &context);
        assert_eq!(app.status, "Ready");
        assert_eq!(app.go_error, None);
    }

    #[test]
    fn go_to_supersedes_pending_function_replies() {
        let context = egui::Context::default();
        for query in ["next", "8004", "entry+0x11"] {
            let mut app = hex_app();
            app.auto_decompile = false;
            let pending = |app: &DesktopApp, request| Pending {
                id: 1,
                request,
                started: Instant::now(),
                selection: app.selection_generation,
                revision: app.revision,
                byte_origin: (app.selected, app.tab),
                bytes: None,
                result: None,
            };
            let graph = pending(&app, Request::Graph { address: 0x1000 });
            let code = pending(&app, Request::Decompile { address: 0x1000 });
            app.go_to(query, &context).unwrap();
            let destination = (
                app.tab,
                app.selected,
                app.data_location,
                app.history.clone(),
            );
            app.receive(
                graph,
                Response::Graph {
                    view: FunctionView {
                        address: 0x1000,
                        blocks: Vec::new(),
                        edges: Vec::new(),
                        calls: Vec::new(),
                        warnings: Vec::new(),
                    },
                },
                &context,
            );
            app.settle_graph();
            app.receive(
                code,
                Response::Decompiled {
                    address: 0x1000,
                    mappings: Vec::new(),
                    semantics: Default::default(),
                    text: "stale output".into(),
                },
                &context,
            );
            assert_eq!(
                (
                    app.tab,
                    app.selected,
                    app.data_location,
                    app.history.clone()
                ),
                destination,
                "late replies changed destination for {query}"
            );
            assert!(!app.decompiled().contains("stale output"));
            if query == "next" {
                assert!(app.view().is_none());
                assert_eq!(app.result_scope, Some(0x1040));
            } else {
                assert_eq!(app.tab, Tab::Hex);
                assert_eq!(app.view().map(|view| view.address), Some(0x1000));
            }
        }
    }

    #[test]
    fn function_steps_follow_entry_order_from_the_selection_without_wrapping() {
        let context = egui::Context::default();
        let mut app = go_app();
        let code = crate::linkage_ui::Place::Code;
        app.history = vec![code(0x1004)];
        app.selected = Some(0x1004);
        app.tab = Tab::Strings;
        // The Functions table's filter and sort are irrelevant.
        app.function_filter = "operator".into();
        app.rebuild_filter();
        app.table_sorts.functions.click(1);
        app.table_sorts.functions.click(1);
        // A typed toolbar draft is never the origin.
        app.address = "10b0".into();

        // Previous from inside a function opens its entry; Listing replaces
        // other tabs.
        assert_eq!(app.adjacent_function(true), Some(0x1040));
        app.step_function(false, &context);
        assert_eq!((app.tab, app.selected), (Tab::Listing, Some(0x1000)));
        assert_eq!(app.result_scope, Some(0x1000));
        let state = |app: &DesktopApp| {
            (
                app.tab,
                app.selected,
                app.history.clone(),
                app.history_index,
            )
        };
        let first = state(&app);
        assert_eq!(app.adjacent_function(false), None);
        app.step_function(false, &context);
        assert_eq!(state(&app), first, "no wrap at the first entry");

        // Graph stays Graph while stepping through every later entry.
        app.tab = Tab::Graph;
        for entry in [0x1040, 0x1080, 0x1090, 0x10a0, 0x10b0] {
            app.step_function(true, &context);
            assert_eq!((app.tab, app.selected), (Tab::Graph, Some(entry)));
            assert_eq!(app.result_scope, Some(entry));
        }
        let last = state(&app);
        app.step_function(true, &context);
        assert_eq!(state(&app), last, "no wrap at the last entry");
        assert_eq!(
            app.history,
            [0x1004, 0x1000, 0x1040, 0x1080, 0x1090, 0x10a0, 0x10b0].map(code)
        );

        // An entry adopted between commands is used by the next one.
        let functions = &mut app.info.as_mut().unwrap().functions;
        let at = functions.partition_point(|function| function.address < 0x10a8);
        functions.insert(
            at,
            FunctionInfo {
                address: 0x10a8,
                name: "adopted".into(),
            },
        );
        app.step_function(false, &context);
        assert_eq!(app.selected, Some(0x10a8));

        // No location and an empty inventory disable both directions.
        app.selected = None;
        app.tab = Tab::Listing;
        assert_eq!(
            (app.adjacent_function(false), app.adjacent_function(true)),
            (None, None)
        );
        app.selected = Some(0x1080);
        app.info.as_mut().unwrap().functions.clear();
        let before = state(&app);
        app.step_function(true, &context);
        app.step_function(false, &context);
        assert_eq!(state(&app), before);
    }

    #[test]
    fn function_steps_from_hex_start_at_its_selection_and_return_to_it() {
        let context = egui::Context::default();
        let mut app = hex_app();
        app.go_to("entry+0x11", &context).unwrap();
        assert_eq!(app.data_location, Some((0x1011, 1)));
        // A Hex click changes only the panel's selection.
        let sections = app.info.as_ref().unwrap().sections.clone();
        app.hex.go_to_span(0x1050, 4, &sections);
        assert_eq!(app.selected, Some(0x1011));
        assert_eq!(app.adjacent_function(false), Some(0x1040));
        app.step_function(true, &context);
        assert_eq!(app.tab, Tab::Hex, "no entry after 0x1050");
        app.step_function(false, &context);
        assert_eq!((app.tab, app.selected), (Tab::Listing, Some(0x1040)));
        assert_eq!(
            app.history[app.history_index - 1],
            crate::linkage_ui::Place::Data {
                address: 0x1050,
                length: 4,
            }
        );
        app.history_step(false, &context);
        assert_eq!((app.tab, app.data_location), (Tab::Hex, Some((0x1050, 4))));
        assert_eq!(app.hex.focused_span(), Some((0x1050, 4)));

        // A page without a selected byte steps from the page start.
        app.hex.open_section(1, &sections);
        assert_eq!(app.hex.location(), Some((0x8000, 1)));
        app.step_function(false, &context);
        assert_eq!(app.selected, Some(0x1040));
        app.history_step(false, &context);
        assert_eq!((app.tab, app.data_location), (Tab::Hex, Some((0x8000, 1))));
    }

    #[test]
    fn function_steps_supersede_pending_function_replies() {
        let context = egui::Context::default();
        let mut app = hex_app();
        app.auto_decompile = false;
        let pending = |app: &DesktopApp, request| Pending {
            id: 1,
            request,
            started: Instant::now(),
            selection: app.selection_generation,
            revision: app.revision,
            byte_origin: (app.selected, app.tab),
            bytes: None,
            result: None,
        };
        let graph = pending(&app, Request::Graph { address: 0x1000 });
        let code = pending(&app, Request::Decompile { address: 0x1000 });
        app.tab = Tab::Graph;
        app.step_function(true, &context);
        let destination = (app.tab, app.selected, app.history.clone());
        assert_eq!(destination.0, Tab::Graph);
        assert_eq!(destination.1, Some(0x1040));
        app.receive(
            graph,
            Response::Graph {
                view: FunctionView {
                    address: 0x1000,
                    blocks: Vec::new(),
                    edges: Vec::new(),
                    calls: Vec::new(),
                    warnings: Vec::new(),
                },
            },
            &context,
        );
        app.settle_graph();
        app.receive(
            code,
            Response::Decompiled {
                address: 0x1000,
                mappings: Vec::new(),
                semantics: Default::default(),
                text: "stale output".into(),
            },
            &context,
        );
        assert_eq!((app.tab, app.selected, app.history.clone()), destination);
        assert!(app.view().is_none());
        assert_eq!(app.result_scope, Some(0x1040));
        assert!(!app.decompiled().contains("stale output"));
        // The pending destination is the next origin.
        assert_eq!(app.adjacent_function(false), Some(0x1000));
    }

    #[test]
    fn function_step_keys_need_plain_ctrl_fresh_presses_and_free_input() {
        let context = egui::Context::default();
        let mut app = go_app();
        let ctrl = egui::Modifiers {
            ctrl: true,
            command: !cfg!(target_os = "macos"),
            ..Default::default()
        };
        let down = |modifiers| key_event(egui::Key::ArrowDown, modifiers);
        keyboard_frame(&context, &mut app, vec![down(ctrl)]);
        assert_eq!(app.selected, Some(0x1040));
        keyboard_frame(&context, &mut app, vec![]);
        let mut repeat = down(ctrl);
        if let egui::Event::Key { repeat: r, .. } = &mut repeat {
            *r = true;
        }
        for event in [
            repeat,
            down(ctrl | egui::Modifiers::SHIFT),
            down(ctrl | egui::Modifiers::ALT),
            down(egui::Modifiers::NONE),
            key_event(egui::Key::ArrowRight, ctrl),
        ] {
            keyboard_frame(&context, &mut app, vec![event]);
            assert_eq!(app.selected, Some(0x1040));
        }
        let (_sender, receiver) = mpsc::sync_channel(1);
        app.file_job = Some(receiver);
        keyboard_frame(&context, &mut app, vec![down(ctrl)]);
        assert_eq!(app.selected, Some(0x1040));
        app.file_job = None;
        // An open dialog owns its keys.
        app.begin_go_to();
        keyboard_frame(&context, &mut app, vec![down(ctrl)]);
        keyboard_frame(&context, &mut app, vec![down(ctrl)]);
        assert_eq!(app.selected, Some(0x1040));
        app.browser_dialog = None;
        keyboard_frame(&context, &mut app, vec![]);
        keyboard_frame(
            &context,
            &mut app,
            vec![key_event(egui::Key::ArrowUp, ctrl)],
        );
        assert_eq!(app.selected, Some(0x1000));
        // Alt+Left still steps history.
        keyboard_frame(
            &context,
            &mut app,
            vec![key_event(egui::Key::ArrowLeft, egui::Modifiers::ALT)],
        );
        assert_eq!(app.selected, Some(0x1040));
    }

    #[test]
    fn history_jumps_revisit_exact_entries_without_rewriting_history() {
        let context = egui::Context::default();
        let mut app = hex_app();
        app.go_to("entry+4", &context).unwrap();
        app.go_to("8004", &context).unwrap();
        app.open_search_data(0x8000, 16, &context);
        app.go_to("next", &context).unwrap();
        let code = crate::linkage_ui::Place::Code;
        let data = |address, length| crate::linkage_ui::Place::Data { address, length };
        let recorded = vec![
            code(0x1000),
            code(0x1004),
            data(0x8004, 1),
            data(0x8000, 16),
            code(0x1040),
        ];
        assert_eq!(app.history, recorded);
        assert!(app.view().is_none());

        // Code inside a function returns within its recorded owner.
        app.history_jump(1, &context);
        assert_eq!((app.history_index, app.selected), (1, Some(0x1004)));
        assert_eq!((app.tab, app.result_scope), (Tab::Listing, Some(0x1000)));
        app.history_jump(3, &context);
        assert_eq!((app.tab, app.data_location), (Tab::Hex, Some((0x8000, 16))));
        assert_eq!(app.hex.focused_span(), Some((0x8000, 16)));
        for index in [3, 5, usize::MAX] {
            app.history_jump(index, &context);
            assert_eq!(app.history_index, 3);
        }
        assert_eq!(app.history, recorded);

        // New navigation still discards the forward branch.
        app.go_to("entry", &context).unwrap();
        assert_eq!(app.history, [&recorded[..4], &[code(0x1000)]].concat());

        // The cap still evicts the oldest entries, and a jump never grows it.
        for step in 0..300 {
            let address = if step % 2 == 0 { 0x1040 } else { 0x1000 };
            app.navigate(address, true, &context);
        }
        assert_eq!(app.history.len(), 256);
        app.history_jump(0, &context);
        assert_eq!((app.history.len(), app.history_index), (256, 0));
        app.navigate(0x1080, true, &context);
        assert_eq!((app.history.len(), app.history_index), (2, 1));
    }

    #[test]
    fn history_opens_code_only_where_go_to_would() {
        let context = egui::Context::default();
        let mut app = hex_app();
        // A function opened explicitly outside the inventory (a call
        // target) stays code for history.
        app.navigate(0x3000, true, &context);
        app.navigate(0x1000, true, &context);
        let code = crate::linkage_ui::Place::Code;
        app.history = vec![code(0x2000), code(0x8004), code(0x3000), code(0x1000)];
        app.history_index = 3;
        // Function scope has no row at a non-entry executable byte or a data
        // byte: both open Hex, as Go To does, never a guessed function or a
        // Decode read.
        app.history_jump(0, &context);
        assert_eq!(
            (app.tab, app.data_location, app.result_scope),
            (Tab::Hex, Some((0x2000, 1)), Some(0x1000))
        );
        app.history_jump(1, &context);
        assert_eq!((app.tab, app.data_location), (Tab::Hex, Some((0x8004, 1))));
        assert_eq!(app.result_scope, Some(0x1000));
        app.history_jump(2, &context);
        assert_eq!(
            (app.tab, app.selected, app.result_scope),
            (Tab::Listing, Some(0x3000), Some(0x3000))
        );
        assert!(app.data_location.is_none());
    }

    #[test]
    fn history_list_rows_open_their_own_entries_nearest_first() {
        fn frame(
            context: &egui::Context,
            app: &mut DesktopApp,
            forward: bool,
            events: Vec<egui::Event>,
            button: &mut egui::Rect,
        ) -> egui::FullOutput {
            let time = context.input(|input| input.time) + 0.1;
            let mut output = context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(800.0, 600.0),
                    )),
                    time: Some(time),
                    events,
                    ..Default::default()
                },
                |ui| {
                    let ctx = ui.ctx().clone();
                    let line = ui.horizontal(|ui| app.history_menu(ui, forward, &ctx));
                    *button = line.response.rect;
                },
            );
            output.textures_delta.clear();
            output
        }
        fn click(pos: egui::Pos2) -> Vec<egui::Event> {
            let press = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            vec![egui::Event::PointerMoved(pos), press(true), press(false)]
        }
        // The address cell of the row for `address`, whatever its padding.
        fn row(output: &egui::FullOutput, address: u64) -> egui::Pos2 {
            output
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Text(text)
                        if u64::from_str_radix(text.galley.text(), 16).ok() == Some(address) =>
                    {
                        Some(text.galley.rect.translate(text.pos.to_vec2()).center())
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("no row for {address:#x}"))
        }
        // Opens the list, then picks the row showing `address`.
        fn pick(app: &mut DesktopApp, forward: bool, address: u64) {
            let context = egui::Context::default();
            crate::theme::install(&context);
            context.all_styles_mut(|style| style.animation_time = 0.0);
            let mut button = egui::Rect::NOTHING;
            frame(&context, app, forward, vec![], &mut button);
            let at = button.center();
            frame(&context, app, forward, click(at), &mut button);
            let output = frame(&context, app, forward, vec![], &mut button);
            let at = row(&output, address);
            frame(&context, app, forward, click(at), &mut button);
        }

        let context = egui::Context::default();
        let mut app = hex_app();
        app.go_to("entry+4", &context).unwrap();
        app.go_to("8004", &context).unwrap();
        app.open_search_data(0x8000, 16, &context);
        app.go_to("next", &context).unwrap();
        let recorded = app.history.clone();
        assert_eq!(recorded.len(), 5);

        // From the middle, each list's farthest row reaches its own end of
        // history, and its nearest row the adjacent entry.
        app.history_jump(2, &context);
        pick(&mut app, false, 0x1000);
        assert_eq!((app.history_index, app.selected), (0, Some(0x1000)));
        app.history_jump(2, &context);
        pick(&mut app, false, 0x1004);
        assert_eq!((app.history_index, app.selected), (1, Some(0x1004)));
        app.history_jump(2, &context);
        pick(&mut app, true, 0x8000);
        assert_eq!(app.history_index, 3);
        assert_eq!(app.data_location, Some((0x8000, 16)));
        app.history_jump(2, &context);
        pick(&mut app, true, 0x1040);
        assert_eq!((app.history_index, app.selected), (4, Some(0x1040)));
        assert_eq!(app.history, recorded);
    }

    #[test]
    fn history_rows_name_exact_addresses_and_their_list_closes_on_changes() {
        let context = egui::Context::default();
        let mut app = hex_app();
        app.go_to("entry+4", &context).unwrap();
        app.go_to("8004", &context).unwrap();
        app.go_to("next", &context).unwrap();
        let code = crate::linkage_ui::Place::Code;
        assert_eq!(app.history_name(code(0x1040)).as_deref(), Some("next"));
        // Observed owner evidence names code inside a function.
        assert_eq!(app.history_name(code(0x1004)).as_deref(), Some("entry+0x4"));
        // Without exact evidence, neighbors never lend a name.
        assert_eq!(app.history_name(code(0x1044)), None);
        let data = crate::linkage_ui::Place::Data {
            address: 0x8004,
            length: 1,
        };
        assert_eq!(app.history_name(data), None);

        let key = app.history_key();
        assert_eq!(app.history_key(), key, "stable while nothing changes");
        app.rename_at(0x1004, "spot", &context).unwrap();
        assert_eq!(app.history_name(code(0x1004)).as_deref(), Some("spot"));
        let renamed = app.history_key();
        assert_ne!(renamed, key);
        app.history_step(false, &context);
        let stepped = app.history_key();
        assert_ne!(stepped, renamed);
        app.generation += 1;
        assert_ne!(app.history_key(), stepped);
    }

    #[test]
    fn go_dialog_takes_offsets_keeps_errors_inline_and_drops_stale_drafts() {
        let context = egui::Context::default();
        let mut app = go_app();
        let enter = || vec![key_event(egui::Key::Enter, egui::Modifiers::NONE)];
        // G held across the end of a file job repeats; modified G is not Go.
        let g = || key_event(egui::Key::G, egui::Modifiers::NONE);
        let (_sender, receiver) = mpsc::sync_channel(1);
        app.file_job = Some(receiver);
        keyboard_frame(&context, &mut app, vec![g()]);
        app.file_job = None;
        keyboard_frame(&context, &mut app, vec![g()]);
        assert!(app.browser_dialog.is_none());
        let mut release = g();
        if let egui::Event::Key { pressed, .. } = &mut release {
            *pressed = false;
        }
        keyboard_frame(&context, &mut app, vec![release.clone()]);
        keyboard_frame(
            &context,
            &mut app,
            vec![
                key_event(egui::Key::G, egui::Modifiers::CTRL),
                release.clone(),
            ],
        );
        assert!(app.browser_dialog.is_none());

        keyboard_frame(&context, &mut app, vec![g(), release]);
        keyboard_frame(&context, &mut app, vec![]);
        // Shortcut characters are text while the field has focus.
        let mut typed = Vec::new();
        for (key, text) in [
            (egui::Key::G, "g"),
            (egui::Key::L, "l"),
            (egui::Key::X, "x"),
            (egui::Key::Semicolon, ";"),
        ] {
            typed.push(key_event(key, egui::Modifiers::NONE));
            typed.push(egui::Event::Text(text.into()));
        }
        keyboard_frame(&context, &mut app, typed);
        let dialog = app.browser_dialog.as_ref().unwrap();
        assert_eq!(dialog.text, "glx;");
        assert!(app.xref_target.is_none() && !app.annotations_open);
        let before = (app.selected, app.history.clone(), app.tab);
        keyboard_frame(&context, &mut app, enter());
        let dialog = app.browser_dialog.as_ref().unwrap();
        assert!(dialog.error.is_some());
        assert_eq!((app.selected, app.history.clone(), app.tab), before);

        // File offset errors stay inline too.
        app.browser_dialog.as_mut().unwrap().text = "file(120c)".into();
        keyboard_frame(&context, &mut app, enter());
        assert_eq!(
            app.browser_dialog.as_ref().unwrap().error.as_deref(),
            Some("File offsets are decimal unless prefixed with 0x")
        );
        assert_eq!((app.selected, app.history.clone(), app.tab), before);

        app.browser_dialog.as_mut().unwrap().text = "operator++0x10".into();
        keyboard_frame(&context, &mut app, enter());
        assert!(app.browser_dialog.is_none());
        assert_eq!(
            (app.selected, app.result_scope),
            (Some(0x1090), Some(0x1090))
        );

        // A draft opened for a replaced binary never applies.
        keyboard_frame(&context, &mut app, vec![]);
        app.begin_go_to();
        app.browser_dialog.as_mut().unwrap().text = "next".into();
        app.generation += 1;
        keyboard_frame(&context, &mut app, enter());
        assert!(app.browser_dialog.is_none());
        assert_eq!(app.selected, Some(0x1090));
    }

    #[test]
    fn recent_functions_follow_adopted_views_and_respect_filter_and_close() {
        let mut app = keyboard_app();
        for address in [0x1040, 0x1000, 0x1040] {
            let view = FunctionView {
                address,
                blocks: vec![],
                edges: vec![],
                calls: vec![],
                warnings: vec![],
            };
            let graph = app.results.admit_graph(
                None,
                PreparedGraph::new(view),
                ResultOrigin::Computed,
                None,
            );
            app.adopt_graph(graph, ResultOrigin::Computed);
        }
        while !app.step_filter(Duration::from_secs(1)) {}
        assert_eq!(app.recent_rows(), [1, 0]);
        app.function_filter = "entry".into();
        app.rebuild_filter();
        while !app.step_filter(Duration::from_secs(1)) {}
        assert_eq!(app.recent_rows(), [0]);
        app.recent_only = true;
        app.clear_binary();
        assert!(!app.recent_only);
        assert!(app.recent_functions.is_empty());
    }

    #[test]
    fn toolbar_go_shares_resolution_and_keeps_rejected_text() {
        let context = egui::Context::default();
        theme::install(&context);
        let mut app = go_app();
        let field = egui::Id::unique("toolbar-go-to");
        let frame = |app: &mut DesktopApp, events| {
            let time = context.input(|input| input.time) + 0.1;
            let mut output = context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1000.0, 700.0),
                    )),
                    time: Some(time),
                    events,
                    ..Default::default()
                },
                |ui| app.draw(ui),
            );
            output.textures_delta.clear();
            output
        };
        let enter = || vec![key_event(egui::Key::Enter, egui::Modifiers::NONE)];
        let focus = |app: &mut DesktopApp, text: &str| {
            app.address = text.into();
            context.memory_mut(|memory| memory.request_focus(field));
        };

        // Enter on blur resolves names with an offset. Typed shortcut
        // characters stay in the field.
        focus(&mut app, "next+");
        frame(&mut app, vec![]);
        frame(
            &mut app,
            vec![
                key_event(egui::Key::G, egui::Modifiers::NONE),
                egui::Event::Text("g".into()),
            ],
        );
        assert!(app.browser_dialog.is_none());
        assert!(app.address.contains('g'), "{}", app.address);
        app.address = "next+0x4".into();
        frame(&mut app, enter());
        assert_eq!((app.tab, app.data_location), (Tab::Hex, Some((0x1044, 1))));
        assert_eq!(app.address, "1044");

        // A rejected query stays typed and reports status only.
        let before = (
            app.selected,
            app.history.clone(),
            app.tab,
            app.data_location,
        );
        focus(&mut app, "next+0x10000");
        frame(&mut app, vec![]);
        frame(&mut app, enter());
        assert_eq!(app.address, "next+0x10000");
        assert_eq!(app.status, "Address is outside mapped program memory");
        assert_eq!(
            (
                app.selected,
                app.history.clone(),
                app.tab,
                app.data_location
            ),
            before
        );

        // The Go button uses the same resolver, including operator names.
        app.address = "a-b".into();
        frame(&mut app, vec![]);
        let go = context.read_response(field).unwrap().rect.right_center() + egui::vec2(14., 0.);
        frame(&mut app, pointer_events(go));
        assert_eq!((app.tab, app.selected), (Tab::Listing, Some(0x10a0)));
        assert_eq!(app.result_scope, Some(0x10a0));
        assert_eq!(
            app.history.last(),
            Some(&crate::linkage_ui::Place::Code(0x10a0))
        );

        // File offsets and chained terms use the same field.
        let history = app.history.clone();
        focus(&mut app, "file(64)+4");
        frame(&mut app, vec![]);
        frame(&mut app, enter());
        assert_eq!(app.address, "file(64)+4");
        assert_eq!(app.status, "Offsets apply to addresses, not file(…)");
        assert_eq!((app.selected, &app.history), (Some(0x10a0), &history));
        focus(&mut app, "file(64)");
        frame(&mut app, vec![]);
        frame(&mut app, enter());
        assert_eq!((app.tab, app.selected), (Tab::Listing, Some(0x1040)));
        assert_eq!(app.address, "1040");
        focus(&mut app, "next+8-4+0x10");
        frame(&mut app, vec![]);
        frame(&mut app, enter());
        assert_eq!((app.tab, app.data_location), (Tab::Hex, Some((0x1054, 1))));
        assert_eq!(app.address, "1054");
    }

    #[test]
    fn history_shortcuts_revisit_functions_without_adding_history_entries() {
        let context = egui::Context::default();
        let mut app = keyboard_app();
        app.history = vec![0x1000, 0x1040]
            .into_iter()
            .map(crate::linkage_ui::Place::Code)
            .collect();
        app.history_index = 1;
        app.selected = Some(0x1040);
        keyboard_frame(
            &context,
            &mut app,
            vec![key_event(egui::Key::ArrowLeft, egui::Modifiers::ALT)],
        );
        assert_eq!(app.selected, Some(0x1000));
        assert_eq!(app.history_index, 0);
        keyboard_frame(
            &context,
            &mut app,
            vec![key_event(egui::Key::ArrowRight, egui::Modifiers::ALT)],
        );
        assert_eq!(app.selected, Some(0x1040));
        assert_eq!(app.history_index, 1);
        assert_eq!(
            app.history
                .iter()
                .map(|place| place.address())
                .collect::<Vec<_>>(),
            [0x1000, 0x1040]
        );
        app.navigate(0x1080, true, &context);
        app.history_step(false, &context);
        app.navigate(0x10c0, true, &context);
        assert_eq!(
            app.history
                .iter()
                .map(|place| place.address())
                .collect::<Vec<_>>(),
            [0x1000, 0x1040, 0x10c0]
        );
    }

    fn edit_view(app: &mut DesktopApp, edit: impl FnOnce(&mut FunctionView)) {
        let mut view = app.view().unwrap().clone();
        edit(&mut view);
        show_view(app, view);
    }

    pub(super) fn set_listing(app: &mut DesktopApp, instructions: Vec<Instruction>) {
        let address = instructions.first().map_or(0, |i| i.address);
        edit_view(app, |view| {
            view.address = address;
            view.blocks = vec![BasicBlock {
                address,
                instructions,
            }];
        });
    }

    /// Displays `view` as an unstored live result.
    pub(super) fn show_view(app: &mut DesktopApp, view: FunctionView) {
        let graph =
            app.results
                .admit_graph(None, PreparedGraph::new(view), ResultOrigin::Computed, None);
        app.canvas = Some(GraphCanvas::with_geometry(graph.view(), graph.geometry()));
        app.graph = Some(graph);
    }

    /// Displays one unstored decompilation, keeping the current selection.
    pub(super) fn show_code(
        app: &mut DesktopApp,
        text: &str,
        mappings: Vec<CodeMapping>,
        semantics: SemanticInfo,
    ) {
        let address = app.view().map_or(0, |view| view.address);
        let code = app.results.admit_decompilation(
            None,
            PreparedDecompilation::prepare(address, text.into(), mappings, semantics),
            ResultOrigin::Computed,
            None,
        );
        app.semantic.mappings = code.mappings().clone();
        app.code = Some(code);
    }

    /// Replaces the displayed decompilation's semantics, as a new reply would.
    fn edit_semantics(app: &mut DesktopApp, edit: impl FnOnce(&mut SemanticInfo)) {
        let mut semantics = app.semantics().clone();
        edit(&mut semantics);
        let text = app.decompiled().to_owned();
        let mappings = app.semantic.mappings.to_vec();
        show_code(app, &text, mappings, semantics);
    }

    /// Appends an instruction to the first block of the displayed graph.
    fn push_instruction(app: &mut DesktopApp, instruction: Instruction) {
        let mut view = app.view().unwrap().clone();
        view.blocks[0].instructions.push(instruction);
        show_view(app, view);
    }

    fn call_navigation_app(text: &str) -> DesktopApp {
        let mut app = keyboard_app();
        show_view(
            &mut app,
            FunctionView {
                address: 0x1000,
                blocks: vec![],
                edges: vec![],
                calls: vec![CallSite {
                    inferred: None,
                    address: 0x1004,
                    target: Some(0x1040),
                    no_return: None,
                }],
                warnings: vec![],
            },
        );
        show_code(&mut app, text, vec![], SemanticInfo::default());
        app.history = vec![0x1000]
            .into_iter()
            .map(crate::linkage_ui::Place::Code)
            .collect();
        app
    }

    pub(super) fn semantic_app() -> DesktopApp {
        let source = "int entry() { return café + 1; }";
        let mut app = call_navigation_app(source);
        let instructions: Vec<_> = [0x1000, 0x1004, 0x1008]
            .into_iter()
            .map(|address| Instruction {
                address,
                bytes: vec![0x90],
                mnemonic: "mov".into(),
                operands: "eax, 1".into(),
            })
            .collect();
        let mut view = app.view().unwrap().clone();
        view.calls.clear();
        view.blocks = vec![BasicBlock {
            address: 0x1000,
            instructions,
        }];
        show_view(&mut app, view);
        show_code(
            &mut app,
            source,
            vec![CodeMapping {
                start: source.find("return").unwrap(),
                end: source.find(';').unwrap() + 1,
                addresses: vec![0x1004, 0x1008],
            }],
            SemanticInfo::default(),
        );
        app.semantic.select_instruction(0x1000);
        app
    }

    pub(super) fn pointer_events(point: egui::Pos2) -> Vec<egui::Event> {
        vec![
            egui::Event::PointerMoved(point),
            egui::Event::PointerButton {
                pos: point,
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: egui::Modifiers::NONE,
            },
            egui::Event::PointerButton {
                pos: point,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            },
        ]
    }

    pub(super) fn rendered_text(output: &egui::FullOutput) -> Vec<String> {
        output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::epaint::Shape::Text(text) => Some(text.galley.text().to_owned()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn narrow_decompiler_header_keeps_actions_reachable_and_copies_full_source() {
        for scale in [1.0, 1.25] {
            for width in [180.0, 240.0, 260.0, 700.0] {
                let context = egui::Context::default();
                theme::install(&context);
                context.set_pixels_per_point(scale);
                context.all_styles_mut(|style| style.animation_time = 0.0);
                let mut app = semantic_app();
                app.saved_analysis = true;
                let source = app.decompiled().to_owned();
                let mut draw = |events| {
                    let time = context.input(|input| input.time) + 0.1;
                    let mut output = context.run_ui(
                        egui::RawInput {
                            screen_rect: Some(egui::Rect::from_min_size(
                                egui::Pos2::ZERO,
                                egui::vec2(width, 500.0),
                            )),
                            time: Some(time),
                            events,
                            ..Default::default()
                        },
                        |ui| app.side_panel(ui),
                    );
                    output.textures_delta.clear();
                    output
                };
                draw(vec![]);
                if width == 240.0 {
                    let output = draw(vec![]);
                    for label in ["Decompiler", "Copy", "Refresh", "Saved"] {
                        assert!(
                            !exact_text(&output, label).is_empty(),
                            "inline {label} at {scale}"
                        );
                    }
                    for shape in &output.shapes {
                        if let egui::Shape::Text(text) = &shape.shape
                            && ["Decompiler", "Saved"].contains(&text.galley.text())
                        {
                            assert!(!text.galley.elided);
                            assert!(
                                shape
                                    .clip_rect
                                    .contains_rect(text.galley.rect.translate(text.pos.to_vec2()))
                            );
                        }
                    }
                }
                for label in ["Copy", "Auto"] {
                    let output = draw(vec![]);
                    if exact_text(&output, label).is_empty() {
                        let more = exact_text(&output, "⋯")[0];
                        draw(pointer_events(more));
                        draw(vec![]);
                    }
                    let output = draw(vec![]);
                    let target = exact_text(&output, label)[0];
                    let output = draw(pointer_events(target));
                    if label == "Copy" {
                        assert!(output.platform_output.commands.iter().any(|command| matches!(command, egui::OutputCommand::CopyText(text) if text == &source)), "full source copied at {width}/{scale}");
                    }
                }
                assert!(
                    !app.auto_decompile,
                    "Auto toggles through its actual control"
                );
            }
        }
    }

    fn rendered_listing_rows(output: &egui::FullOutput) -> Vec<String> {
        let anchors: Vec<_> = output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(text)
                    if text.galley.text().len() == 8
                        && text.galley.text().bytes().all(|c| c.is_ascii_hexdigit()) =>
                {
                    Some(text.pos.y)
                }
                _ => None,
            })
            .collect();
        anchors
            .into_iter()
            .map(|y| {
                let mut cells: Vec<_> = output
                    .shapes
                    .iter()
                    .filter_map(|shape| match &shape.shape {
                        egui::Shape::Text(text) if (text.pos.y - y).abs() < 1.0 => {
                            Some((text.pos.x, text.galley.text()))
                        }
                        _ => None,
                    })
                    .collect();
                cells.sort_by(|a, b| a.0.total_cmp(&b.0));
                cells
                    .into_iter()
                    .map(|(_, text)| text)
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect()
    }

    #[test]
    fn comments_render_at_exact_listing_and_code_locations_and_refresh_after_edit_delete_undo() {
        let context = egui::Context::default();
        theme::install(&context);
        let mut app = semantic_app();
        let instruction = Instruction {
            address: 0x100c,
            bytes: vec![0x90],
            mnemonic: "nop".into(),
            operands: String::new(),
        };
        push_instruction(&mut app, instruction);
        for (address, comment) in [
            (0x1000, "entry note"),
            (0x1004, "first */ literal"),
            (0x1008, "second note"),
            (0x100c, "unmapped note"),
        ] {
            app.edit_annotation(
                address,
                Annotation {
                    comment: comment.into(),
                    ..Default::default()
                },
            );
        }
        let original_source = app.decompiled().to_owned();
        let mut output = context.run_ui(egui::RawInput::default(), |ui| app.main_panel(ui));
        output.textures_delta.clear();
        let listing = rendered_listing_rows(&output);
        assert!(
            listing
                .iter()
                .any(|row| row.starts_with("00001004") && row.contains("; first */ literal"))
        );
        assert!(
            !listing
                .iter()
                .any(|row| row.starts_with("00001008") && row.contains("first */ literal"))
        );
        output.textures_delta.clear();
        let mut output = context.run_ui(egui::RawInput::default(), |ui| app.side_panel(ui));
        let code = rendered_text(&output);
        for comment in [
            "entry note",
            "first */ literal",
            "second note",
            "unmapped note",
        ] {
            assert_eq!(code.iter().filter(|row| row.contains(comment)).count(), 1);
        }
        let position = |needle: &str| code.iter().position(|row| row.contains(needle)).unwrap();
        assert!(position("first */ literal") < position("return café"));
        assert!(position("second note") < position("return café"));
        assert!(position("unmapped note") > position("Comments without visible code"));
        assert_eq!(app.decompiled(), original_source);
        let mapping = &app.semantic.mappings[0];
        assert_eq!(
            &app.decompiled()[mapping.start..mapping.end],
            "return café + 1;"
        );
        output.textures_delta.clear();

        app.edit_annotation(
            0x1004,
            Annotation {
                comment: "edited note".into(),
                ..Default::default()
            },
        );
        app.edit_annotation(0x1008, Annotation::default());
        let mut output = context.run_ui(egui::RawInput::default(), |ui| app.side_panel(ui));
        let code = rendered_text(&output);
        assert!(code.iter().any(|row| row.contains("edited note")));
        assert!(
            !code
                .iter()
                .any(|row| row.contains("first */ literal") || row.contains("second note"))
        );
        output.textures_delta.clear();
        app.undo(&context);
        app.update_comment_rows();
        assert!(app.comment_rows.rows.contains(&CodeRow::Comment(0x1008)));
        assert_eq!(app.decompiled(), original_source);
    }

    #[test]
    fn comment_browser_filters_jumps_and_edits_exact_addresses_with_history() {
        let context = egui::Context::default();
        theme::install(&context);
        let mut app = semantic_app();
        app.edit_annotation(
            0x1008,
            Annotation {
                label: "answer".into(),
                comment: "unique needle".into(),
                ..Default::default()
            },
        );
        app.edit_annotation(
            0x1004,
            Annotation {
                comment: "another comment".into(),
                ..Default::default()
            },
        );
        app.select_instruction(0x1004);
        app.annotation_browser.query = "NEEDLE".into();
        let mut output = context.run_ui(egui::RawInput::default(), |ui| app.annotation_browser(ui));
        assert_eq!(app.annotation_browser.filtered.len(), 1);
        let point = text_position(&output, "00001008", 4);
        output.textures_delta.clear();
        let mut output = context.run_ui(
            egui::RawInput {
                events: pointer_events(point),
                time: Some(1.0),
                ..Default::default()
            },
            |ui| app.annotation_browser(ui),
        );
        output.textures_delta.clear();
        assert_eq!(app.selected, Some(0x1008));
        assert_eq!(app.pending_listing_scroll, Some(2));
        assert_eq!(
            app.history
                .iter()
                .map(|place| place.address())
                .collect::<Vec<_>>(),
            [0x1004, 0x1008]
        );
        app.history_step(false, &context);
        assert_eq!(app.selected, Some(0x1004));
        assert_eq!(app.pending_listing_scroll, Some(1));
        app.history_step(true, &context);
        assert_eq!(app.selected, Some(0x1008));
        assert!(
            app.client.is_none(),
            "same-function navigation retains displayed analysis"
        );
        let mut output = context.run_ui(egui::RawInput::default(), |ui| app.annotation_browser(ui));
        let point = text_position(&output, "Edit", 1);
        output.textures_delta.clear();
        let mut output = context.run_ui(
            egui::RawInput {
                events: pointer_events(point),
                time: Some(2.0),
                ..Default::default()
            },
            |ui| app.annotation_browser(ui),
        );
        output.textures_delta.clear();
        assert!(app.annotations_open && app.focus_comment);
        assert_eq!(app.selected, Some(0x1008));
    }

    #[test]
    fn counterpart_scroll_includes_comments_and_reaches_unmapped_notes_once() {
        let context = egui::Context::default();
        theme::install(&context);
        let mut app = semantic_app();
        let text: String = (0..200).map(|n| format!("statement_{n}();\n")).collect();
        show_code(&mut app, &text, vec![], SemanticInfo::default());
        app.semantic.mappings = vec![CodeMapping {
            start: code_lines(&app.code)[150].0,
            end: code_lines(&app.code)[150].1 - 1,
            addresses: vec![0x1004],
        }]
        .into();
        for (address, comment) in [
            (0x1004, "mapped scroll target"),
            (0x1008, "unmapped scroll target"),
        ] {
            app.edit_annotation(
                address,
                Annotation {
                    comment: comment.into(),
                    ..Default::default()
                },
            );
        }
        for (address, comment) in [
            (0x1004, "mapped scroll target"),
            (0x1008, "unmapped scroll target"),
        ] {
            app.select_instruction(address);
            let mut output = context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(600.0, 300.0),
                    )),
                    ..Default::default()
                },
                |ui| app.side_panel(ui),
            );
            let text = rendered_text(&output);
            assert!(
                text.iter().any(|row| row.contains(comment)),
                "{comment} visible after one-shot scroll"
            );
            assert!(
                text.len() < 40,
                "source and comment rows remain virtualized"
            );
            assert!(app.pending_code_scroll.is_none() && app.pending_comment_scroll.is_none());
            output.textures_delta.clear();
        }
        assert!(
            app.semantic.ranges.is_empty(),
            "unmapped comment never acquires a code selection"
        );
    }

    #[test]
    fn annotation_history_retains_graph_and_data_comments_open_bytes() {
        let context = egui::Context::default();
        let mut app = semantic_app();
        app.tab = Tab::Graph;
        app.history = vec![0x1000, 0x1004]
            .into_iter()
            .map(crate::linkage_ui::Place::Code)
            .collect();
        app.history_index = 1;
        app.history_step(false, &context);
        assert_eq!(app.selected, Some(0x1000));
        assert!(app.tab == Tab::Graph);
        app.history_step(true, &context);
        assert_eq!(app.selected, Some(0x1004));
        assert!(app.tab == Tab::Graph);

        let info = app.info.as_mut().unwrap();
        info.file_len = 512;
        info.sections.push(SectionInfo {
            arm_mode: None,
            name: ".data".into(),
            address: 0x2000,
            size: 256,
            file_offset: 256,
            file_size: 256,
            executable: false,
        });
        app.discovery_job = Some(mpsc::sync_channel(1).1);
        app.navigate_annotation(0x2000, true, &context);
        assert_eq!(app.selected, Some(0x2000));
        assert!(app.tab == Tab::Decode);
        assert!(app.reference_focus.is_none());
        assert!(matches!(
            app.discovery_bytes,
            Some((
                Request::Bytes {
                    address: 0x2000,
                    ..
                },
                _
            ))
        ));
        assert!(app.queue.is_empty());
        assert_eq!(app.view().unwrap().address, 0x1000);
    }

    #[test]
    fn annotation_navigation_reuses_observed_owner_without_guessing_symbol_extents() {
        let context = egui::Context::default();
        let mut app = semantic_app();
        let original_view = app.view().unwrap().clone();
        app.edit_annotation(
            0x1008,
            Annotation {
                comment: "inside entry".into(),
                ..Default::default()
            },
        );
        app.update_comment_rows();
        app.navigate(0x1040, true, &context);
        app.navigate_annotation(0x1008, true, &context);
        assert_eq!(app.selected, Some(0x1008));
        assert_eq!(app.reference_focus, Some((0x1000, 0x1008)));
        assert_eq!(app.status, "Loading function 0x1000…");
        app.receive(
            Pending {
                id: 1,
                request: Request::Graph { address: 0x1000 },
                started: Instant::now(),
                selection: app.selection_generation,
                revision: app.revision,
                byte_origin: (app.selected, app.tab),
                bytes: None,
                result: None,
            },
            Response::Graph {
                view: original_view,
            },
            &context,
        );
        app.settle_graph();
        assert_eq!(app.view().unwrap().address, 0x1000);
        assert_eq!(app.selected, Some(0x1008));
        assert_eq!(app.pending_listing_scroll, Some(2));
        app.update_comment_rows();
        assert!(app.comment_rows.rows.contains(&CodeRow::Comment(0x1008)));
        // An address numerically between symbols has no known owner: it
        // opens in Hex, never as a guessed function.
        let selection = app.selection_generation;
        app.navigate_annotation(0x1020, true, &context);
        assert_eq!(app.reference_focus, None);
        assert_eq!(app.selected, Some(0x1020));
        assert_eq!(app.tab, Tab::Hex);
        assert_eq!(app.data_location, Some((0x1020, 1)));
        assert_eq!(app.view().unwrap().address, 0x1000);
        assert_eq!(app.result_scope, Some(0x1000));
        assert!(
            !app.queue
                .iter()
                .any(|r| matches!(r.request, Request::Graph { .. }))
        );
        assert!(
            app.pending
                .as_ref()
                .is_none_or(|p| !matches!(p.request, Request::Graph { .. }))
        );
        assert_ne!(app.selection_generation, selection);
    }

    pub(super) fn text_position(
        output: &egui::FullOutput,
        needle: &str,
        byte: usize,
    ) -> egui::Pos2 {
        output
            .shapes
            .iter()
            .find_map(|shape| {
                if let egui::epaint::Shape::Text(text) = &shape.shape {
                    if text.galley.text().contains(needle) {
                        let index = text.galley.text()[..byte].chars().count();
                        Some(
                            text.pos
                                + text
                                    .galley
                                    .pos_from_cursor(egui::text::CCursor::new(index))
                                    .center()
                                    .to_vec2(),
                        )
                    } else {
                        None
                    }
                } else {
                    None
                }
            })
            .expect("rendered target text")
    }

    #[test]
    fn decompiler_glyph_clicks_target_only_visible_global_names() {
        use crate::semantic::GlobalToken;

        let context = egui::Context::default();
        theme::install(&context);
        let mut app = semantic_app();
        let first = "/* café */ g.member;";
        let start = first.find("g.").unwrap();
        let global = GlobalToken {
            start,
            end: start + 1,
            address: 0x2028,
        };
        // The first hidden byte on the second line is also a global.
        let long = format!("/*{}*/", ".".repeat(1996));
        let text = format!("{first}\n{long}h;");
        let hidden = text.find("h;").unwrap();
        show_code(
            &mut app,
            &text,
            vec![CodeMapping {
                start,
                end: first.len(),
                addresses: vec![0x1004],
            }],
            SemanticInfo {
                globals: vec![
                    global,
                    GlobalToken {
                        start: hidden,
                        end: hidden + 1,
                        address: 0x2030,
                    },
                ],
                ..Default::default()
            },
        );
        let mut time = 0.0;
        let mut frame = |app: &mut DesktopApp, events| {
            time += 1.0;
            let mut output = context.run_ui(
                egui::RawInput {
                    events,
                    time: Some(time),
                    // Include the 2,000-character truncation marker in the viewport.
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(24000.0, 500.0),
                    )),
                    ..Default::default()
                },
                |ui| app.side_panel(ui),
            );
            output.textures_delta.clear();
            output
        };
        let output = frame(&mut app, vec![]);
        let pos = |byte| text_position(&output, "g.member", byte);
        let name = pos(start).lerp(pos(start + 1), 0.75);
        let space = pos(start - 1).lerp(pos(start), 0.75);
        let blank = pos(first.len()) + egui::vec2(24.0, 0.0);
        let ellipsis = text_position(&output, "*/…", long.len()) + egui::vec2(2.0, 0.0);
        for miss in [space, blank, ellipsis] {
            frame(&mut app, pointer_events(name));
            assert_eq!(app.selected_global, Some(global));
            assert_eq!(app.selected, Some(0x1004));
            frame(&mut app, pointer_events(miss));
            assert_eq!(
                app.selected_global, None,
                "stale or hidden target at {miss}"
            );
            assert!(app.decompiler_rename_context);
            assert!(app.semantic.addresses.is_empty());
        }
    }

    #[test]
    fn clicking_c_statement_selects_its_machine_instructions_without_navigation_or_focus_change() {
        let context = egui::Context::default();
        theme::install(&context);
        let mut app = semantic_app();
        let generation = app.selection_generation;
        let mut output = context.run_ui(egui::RawInput::default(), |ui| app.side_panel(ui));
        let point = text_position(
            &output,
            "return café",
            app.decompiled().find("café").unwrap() + 3,
        );
        output.textures_delta.clear();
        let mut output = context.run_ui(
            egui::RawInput {
                events: pointer_events(point),
                time: Some(1.0),
                ..Default::default()
            },
            |ui| app.side_panel(ui),
        );
        output.textures_delta.clear();
        assert_eq!(app.selected, Some(0x1004));
        assert_eq!(
            app.semantic.addresses,
            std::collections::BTreeSet::from([0x1004, 0x1008])
        );
        assert_eq!(app.pending_listing_scroll, Some(1));
        assert_eq!(app.selection_generation, generation);
        assert_eq!(
            app.history
                .iter()
                .map(|place| place.address())
                .collect::<Vec<_>>(),
            [0x1000]
        );
        assert!(app.client.is_none());
        assert!(context.memory(|memory| memory.focused()).is_none());
        // Unmapped punctuation does not fabricate a nearby machine address.
        app.select_decompiled_byte(0);
        assert_eq!(app.selected, Some(0x1004));
        assert!(app.semantic.addresses.is_empty());
        assert!(app.semantic.ranges.is_empty());
        assert!(app.pending_listing_scroll.is_none());
        assert!(app.status.contains("no machine instruction mapping"));
    }

    #[test]
    fn each_function_listing_keeps_its_own_scroll_position() {
        let context = egui::Context::default();
        theme::install(&context);
        let mut app = semantic_app();
        let function = |entry: u64| -> Vec<Instruction> {
            (0..2000u64)
                .map(|row| Instruction {
                    address: entry + row * 4,
                    bytes: vec![0x90],
                    mnemonic: "nop".into(),
                    operands: String::new(),
                })
                .collect()
        };
        let frame = |app: &mut DesktopApp| {
            let mut output = context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(700.0, 500.0),
                    )),
                    ..Default::default()
                },
                |ui| app.main_panel(ui),
            );
            output.textures_delta.clear();
            rendered_text(&output).join("\n")
        };
        set_listing(&mut app, function(0x1000));
        app.comment_rows_key = None;
        app.pending_listing_scroll = Some(1500);
        frame(&mut app);
        let text = frame(&mut app);
        assert!(text.contains(&format!("{:08x}", 0x1000 + 1500 * 4)));
        assert!(!text.contains("00001000"));
        // Another function starts at its first instruction, not at row 1500.
        edit_view(&mut app, |view| view.address = 0x9000);
        set_listing(&mut app, function(0x9000));
        app.comment_rows_key = None;
        let text = frame(&mut app);
        assert!(text.contains("00009000"), "{text}");
        // Returning restores the earlier function's position.
        edit_view(&mut app, |view| view.address = 0x1000);
        set_listing(&mut app, function(0x1000));
        app.comment_rows_key = None;
        assert!(frame(&mut app).contains(&format!("{:08x}", 0x1000 + 1500 * 4)));
    }

    #[test]
    fn side_docks_leave_the_central_views_room_as_the_window_shrinks() {
        for width in [
            0.0_f32, 20.0, 200.0, 400.0, 680.0, 700.0, 760.0, 1024.0, 1440.0, 2560.0,
        ] {
            let (left, right_range) = dock_ranges(width);
            for left_width in [left.min, left.max] {
                let right = right_range(width - left_width);
                for range in [left, right] {
                    assert!(range.min.is_finite() && range.max.is_finite());
                    assert!(
                        0.0 <= range.min && range.min <= range.max,
                        "{width}: {range:?}"
                    );
                }
                let usable = (width - 32.0).max(0.0);
                let central = 260.0 * (usable / 680.0).min(1.0);
                assert!(width - left_width - right.max + 0.001 >= central, "{width}");
            }
        }
    }

    #[test]
    fn narrow_listing_clips_long_instructions_without_horizontal_scrolling() {
        let context = egui::Context::default();
        theme::install(&context);
        let mut app = semantic_app();
        let operands = "rax, qword ptr [rip + a_long_symbol_name_that_exceeds_the_pane_width]";
        edit_view(&mut app, |view| {
            for instruction in view.blocks.iter_mut().flat_map(|b| &mut b.instructions) {
                instruction.operands = operands.into();
            }
        });
        let mut output = context.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(360.0, 500.0),
                )),
                ..Default::default()
            },
            |ui| app.main_panel(ui),
        );
        output.textures_delta.clear();
        let rows: Vec<_> = output
            .shapes
            .iter()
            .filter_map(|shape| {
                if let egui::epaint::Shape::Text(text) = &shape.shape {
                    text.galley
                        .text()
                        .contains(operands)
                        .then_some(&text.galley)
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(rows.len(), app.listing().len());
        for row in rows {
            assert_eq!(
                row.rows.len(),
                1,
                "long instructions must not consume adjacent rows"
            );
            assert!(row.rect.width() < 360.0, "fit the operand cell");
            assert!(row.elided, "long operands are visibly ellipsized");
        }
    }

    #[test]
    fn clicking_listing_or_graph_instruction_highlights_the_related_c_statement() {
        for tab in [Tab::Listing, Tab::Graph] {
            let context = egui::Context::default();
            theme::install(&context);
            let mut app = semantic_app();
            app.tab = tab;
            let generation = app.selection_generation;
            let mut output = context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1000.0, 700.0),
                    )),
                    ..Default::default()
                },
                |ui| app.main_panel(ui),
            );
            let point = text_position(&output, "00001008", 3);
            output.textures_delta.clear();
            let mut output = context.run_ui(
                egui::RawInput {
                    events: pointer_events(point),
                    time: Some(1.0),
                    ..Default::default()
                },
                |ui| app.main_panel(ui),
            );
            output.textures_delta.clear();
            assert_eq!(app.selected, Some(0x1008));
            assert_eq!(
                app.semantic.addresses,
                std::collections::BTreeSet::from([0x1008])
            );
            assert_eq!(
                app.semantic.ranges,
                vec![app.semantic.mappings[0].start..app.semantic.mappings[0].end]
            );
            assert_eq!(app.pending_code_scroll, Some(0));
            assert_eq!(app.selection_generation, generation);
            let mut output = context.run_ui(egui::RawInput::default(), |ui| app.side_panel(ui));
            assert!(output.shapes.iter().any(|shape|matches!(&shape.shape,egui::epaint::Shape::Text(text) if text.galley.job.sections.iter().any(|s|s.format.background==theme::CURRENT_LINE))));
            output.textures_delta.clear();
            assert!(app.pending_code_scroll.is_none());
        }
    }

    /// `semantic_app` with a call at 0x1004 and two accesses at 0x1008.
    fn xref_app() -> DesktopApp {
        let mut app = semantic_app();
        edit_view(&mut app, |view| {
            view.calls = vec![CallSite {
                inferred: None,
                address: 0x1004,
                target: Some(0x1040),
                no_return: None,
            }]
        });
        let data = |target, access| DataReference {
            function: 0x1000,
            address: 0x1008,
            target,
            size: 4,
            access,
            provenance: DataProvenance::InstructionLocal,
        };
        app.set_call_index(Some(Arc::new(crate::call_analysis::CallIndex::new(
            CallAnalysis {
                references: vec![
                    CallReference {
                        caller: 0x1000,
                        address: 0x1004,
                        target: 0x1040,
                    },
                    CallReference {
                        caller: 0x1040,
                        address: 0x1044,
                        target: 0x1040,
                    },
                ],
                data: Some(DataAnalysis {
                    references: vec![
                        data(0x2000, DataAccess::Read),
                        data(0x2010, DataAccess::Write),
                    ],
                    ..Default::default()
                }),
                functions_examined: 2,
                decode_attempts: 8,
                ..Default::default()
            },
        ))));
        app
    }

    pub(super) fn secondary_events(point: egui::Pos2) -> Vec<egui::Event> {
        let button = |pressed| egui::Event::PointerButton {
            pos: point,
            button: egui::PointerButton::Secondary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        vec![
            egui::Event::PointerMoved(point),
            button(true),
            button(false),
        ]
    }

    #[test]
    fn selection_xrefs_use_exact_evidence_and_require_explicit_choices() {
        let mut app = xref_app();
        // A call instruction resolves to its decoded target only.
        app.select_instruction(0x1004);
        app.show_selection_xrefs();
        assert_eq!(
            app.xref_target,
            Some(XrefTarget {
                address: 0x1040,
                kind: TargetKind::CallTarget
            })
        );
        assert!(app.tab == Tab::References && !app.reference_data);
        // Two accesses from one instruction offer both and pick neither.
        app.xref_target = None;
        app.select_instruction(0x1008);
        app.show_selection_xrefs();
        assert!(app.xref_target.is_none());
        let choices = app.xref_choices.as_ref().unwrap();
        assert_eq!(
            choices
                .set
                .targets
                .iter()
                .map(|t| t.address)
                .collect::<Vec<_>>(),
            [0x2000, 0x2010]
        );
        // A decompiler expression mapped to several PCs merges their targets.
        app.select_decompiled_byte(app.decompiled().find("return").unwrap());
        app.show_selection_xrefs();
        let choices = app.xref_choices.as_ref().unwrap();
        assert_eq!(
            choices
                .set
                .targets
                .iter()
                .map(|t| t.address)
                .collect::<Vec<_>>(),
            [0x1040, 0x2000, 0x2010]
        );
        app.open_xrefs(choices.set.targets[2]);
        assert!(app.xref_choices.is_none() && app.reference_data);
        assert_eq!(app.xref_target.unwrap().address, 0x2010);
        // Without operand evidence the exact selected address is inspected.
        app.select_instruction(0x1000);
        app.show_selection_xrefs();
        assert_eq!(app.xref_target.unwrap().kind, TargetKind::Function);
        app.selected = Some(0x10f0);
        app.semantic.addresses.clear();
        app.show_selection_xrefs();
        assert_eq!(
            app.xref_target,
            Some(XrefTarget {
                address: 0x10f0,
                kind: TargetKind::Address
            })
        );
        // Text never establishes a target: duplicate labels keep exact calls.
        for address in [0x1000, 0x1040] {
            app.edit_annotation(
                address,
                Annotation {
                    label: "dup".into(),
                    ..Default::default()
                },
            );
        }
        app.select_instruction(0x1004);
        app.show_selection_xrefs();
        assert_eq!(app.xref_target.unwrap().address, 0x1040);
    }

    #[test]
    fn graph_call_targets_outside_file_backed_code_are_not_xref_targets() {
        let mut app = xref_app();
        // A crafted saved view can claim a call into data or unmapped memory.
        for target in [0x2000, 0x1101, 0x9000] {
            edit_view(&mut app, |view| view.calls[0].target = Some(target));
            app.set_call_index(None);
            app.select_instruction(0x1004);
            assert_eq!(
                app.selection_xref_targets().targets,
                [XrefTarget {
                    address: 0x1004,
                    kind: TargetKind::Address
                }],
                "{target:#x}"
            );
        }
    }

    #[test]
    fn decompiler_call_tokens_resolve_directly_and_legacy_text_does_not() {
        let source = "void f() { helper(); }";
        let mut app = call_navigation_app(source);
        let call = source.find("helper").unwrap();
        edit_semantics(&mut app, |semantics| {
            semantics.tokens = vec![crate::semantic::SemanticToken {
                start: call,
                end: call + "helper".len(),
                kind: TokenKind::Call { target: 0x1040 },
            }]
        });
        app.select_decompiled_byte(call + 1);
        app.show_selection_xrefs();
        assert_eq!(
            app.xref_target,
            Some(XrefTarget {
                address: 0x1040,
                kind: TargetKind::CallTarget
            })
        );
        // Legacy text without tokens or mappings has no call evidence; the
        // name "helper" is never looked up.
        let mut legacy = call_navigation_app(source);
        legacy.select_decompiled_byte(call + 1);
        assert!(legacy.selected_call.is_none());
        legacy.show_selection_xrefs();
        assert_eq!(legacy.xref_target.unwrap().address, 0x1000);
    }

    #[test]
    fn xref_shortcut_respects_focus_dialogs_repeats_and_file_jobs() {
        // Each press is released so egui does not report the next as a repeat.
        let tap = |modifiers| {
            let press = key_event(egui::Key::X, modifiers);
            let egui::Event::Key {
                key,
                physical_key,
                modifiers,
                ..
            } = press
            else {
                unreachable!()
            };
            vec![
                press,
                egui::Event::Key {
                    key,
                    physical_key,
                    pressed: false,
                    repeat: false,
                    modifiers,
                },
            ]
        };
        let x = || tap(egui::Modifiers::NONE);
        let context = egui::Context::default();
        let mut app = xref_app();
        app.select_instruction(0x1004);
        keyboard_frame(&context, &mut app, vec![]);
        context.memory_mut(|memory| memory.request_focus(egui::Id::unique("function-filter")));
        keyboard_frame(&context, &mut app, vec![]);
        let mut typed = x();
        typed.insert(1, egui::Event::Text("x".into()));
        keyboard_frame(&context, &mut app, typed);
        assert_eq!(app.function_filter, "x");
        assert!(app.xref_target.is_none() && app.tab == Tab::Listing);
        context.memory_mut(|memory| memory.surrender_focus(egui::Id::unique("function-filter")));
        let (_sender, receiver) = mpsc::sync_channel(1);
        app.file_job = Some(receiver);
        keyboard_frame(&context, &mut app, x());
        assert!(app.xref_target.is_none());
        app.file_job = None;
        app.begin_go_to();
        keyboard_frame(&context, &mut app, x());
        assert!(app.xref_target.is_none());
        app.browser_dialog = None;
        let repeat = egui::Event::Key {
            key: egui::Key::X,
            physical_key: Some(egui::Key::X),
            pressed: true,
            repeat: true,
            modifiers: egui::Modifiers::NONE,
        };
        keyboard_frame(&context, &mut app, vec![repeat]);
        assert!(app.xref_target.is_none());
        keyboard_frame(&context, &mut app, tap(egui::Modifiers::SHIFT));
        assert!(app.xref_target.is_none());
        keyboard_frame(&context, &mut app, x());
        assert_eq!(app.xref_target.unwrap().address, 0x1040);
        assert!(app.tab == Tab::References);
    }

    #[test]
    fn listing_and_graph_context_menus_offer_each_exact_target() {
        for (tab, name) in [(Tab::Listing, "listing"), (Tab::Graph, "graph")] {
            let context = egui::Context::default();
            theme::install(&context);
            let mut app = xref_app();
            app.tab = tab;
            let screen = Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1000.0, 700.0),
            ));
            let frame = |app: &mut DesktopApp, events| {
                let mut output = context.run_ui(
                    egui::RawInput {
                        screen_rect: screen,
                        events,
                        time: Some(1.0),
                        ..Default::default()
                    },
                    |ui| app.main_panel(ui),
                );
                output.textures_delta.clear();
                output
            };
            // Graph call names are laid out off-thread after the first frame.
            frame(&mut app, vec![]);
            app.settle_graph();
            let output = frame(&mut app, vec![]);
            let point = text_position(&output, "00001008", 3);
            frame(&mut app, secondary_events(point));
            // The captured instruction survives pointer movement over the menu.
            let output = frame(
                &mut app,
                vec![egui::Event::PointerMoved(egui::pos2(990.0, 690.0))],
            );
            let text = rendered_text(&output);
            for item in [
                "Xrefs to data access target 2000",
                "Xrefs to data access target 2010",
                "Xrefs to this function",
            ] {
                assert!(text.iter().any(|t| t == item), "{name} {item}");
            }
            assert!(!text.iter().any(|t| t.contains("call target 1040")));
            let point = text_position(&output, "Xrefs to data access target 2010", 0);
            frame(&mut app, pointer_events(point));
            assert_eq!(
                app.xref_target,
                Some(XrefTarget {
                    address: 0x2010,
                    kind: TargetKind::DataAccess
                }),
                "{name}"
            );
            assert!(app.tab == Tab::References && app.reference_data);
            assert_eq!(app.view().unwrap().address, 0x1000);
        }
    }

    #[test]
    fn explicit_xrefs_filter_rows_and_keep_saved_provenance_visible() {
        let context = egui::Context::default();
        theme::install(&context);
        let mut app = xref_app();
        app.saved_references = true;
        app.open_xrefs(XrefTarget {
            address: 0x1040,
            kind: TargetKind::Function,
        });
        // Independent of the displayed function.
        assert_eq!(app.view().unwrap().address, 0x1000);
        let frame = |app: &mut DesktopApp| {
            let mut output =
                context.run_ui(egui::RawInput::default(), |ui| app.references_panel(ui));
            output.textures_delta.clear();
            rendered_text(&output)
        };
        let text = frame(&mut app);
        assert!(text.iter().any(|t| t.starts_with("Saved analysis")));
        assert!(
            text.iter()
                .any(|t| t == "References to function 0x1040  next")
        );
        // Two calls to it (one recursive) and its own outgoing call.
        assert!(text.iter().any(|t| t == "3 matching calls"));
        assert!(
            !text
                .iter()
                .any(|t| t.contains("does not establish absence"))
        );
        app.reference_direction = CallDirection::Outgoing;
        assert!(frame(&mut app).iter().any(|t| t == "1 matching calls"));
        app.reference_direction = CallDirection::All;
        app.reference_filter = "entry".into();
        assert!(frame(&mut app).iter().any(|t| t == "1 matching calls"));
        app.reference_filter = "0x1044".into();
        assert!(frame(&mut app).iter().any(|t| t == "2 matching calls"));
        app.reference_filter = "missing".into();
        assert!(frame(&mut app).iter().any(|t| t == "0 matching calls"));
        // Rows recompute when names change, not only when the query does.
        app.reference_filter = "renamed".into();
        frame(&mut app);
        app.edit_annotation(
            0x1000,
            Annotation {
                label: "renamed".into(),
                ..Default::default()
            },
        );
        assert!(frame(&mut app).iter().any(|t| t == "1 matching calls"));
        // Data view: exact-start string accesses with access filtering.
        app.reference_filter.clear();
        app.open_xrefs(XrefTarget {
            address: 0x2010,
            kind: TargetKind::StringStart,
        });
        assert!(app.reference_data);
        let text = frame(&mut app);
        assert!(text.iter().any(|t| t == "Exact start"));
        assert!(text.iter().any(|t| t == "1 references starting at 0x2010"));
        app.reference_access = AccessFilter::Read;
        assert!(
            frame(&mut app)
                .iter()
                .any(|t| t == "0 references starting at 0x2010")
        );
        // Current function resets to the displayed function's own accesses.
        app.reference_access = AccessFilter::All;
        app.xref_target = None;
        assert!(
            frame(&mut app)
                .iter()
                .any(|t| t == "2 references from this function")
        );
    }

    #[test]
    fn string_rows_own_x_and_list_taken_addresses_with_their_own_filter() {
        let mut app = xref_app();
        let mut report = app.call_index.as_ref().unwrap().report.clone();
        report.addresses = Some(Box::new(AddressAnalysis {
            references: vec![AddressReference {
                function: 0x1000,
                address: 0x1000,
                target: 0x2010,
                provenance: DataProvenance::InstructionLocal,
            }],
            candidates_examined: 1,
            ..Default::default()
        }));
        app.set_call_index(Some(Arc::new(crate::call_analysis::CallIndex::new(report))));
        // A Strings row is the X target ahead of any residual code selection.
        app.tab = Tab::Strings;
        app.select_string(0x2010);
        app.show_selection_xrefs();
        assert_eq!(
            app.xref_target,
            Some(XrefTarget {
                address: 0x2010,
                kind: TargetKind::StringStart
            })
        );
        assert!(app.tab == Tab::References && app.reference_data);
        for scale in [1.0, 1.25] {
            let context = egui::Context::default();
            theme::install(&context);
            context.set_pixels_per_point(scale);
            let frame = |app: &mut DesktopApp| {
                let mut output =
                    context.run_ui(egui::RawInput::default(), |ui| app.references_panel(ui));
                output.textures_delta.clear();
                rendered_text(&output)
            };
            app.reference_access = AccessFilter::All;
            let text = frame(&mut app);
            // The write access and the address-taking, each in its own row.
            assert!(text.iter().any(|t| t == "2 references starting at 0x2010"));
            assert!(text.iter().any(|t| t == "Address"));
            assert!(text.iter().any(|t| t == "\u{2014}"));
            assert!(text.iter().any(|t| t == "0 calls \u{b7} 2 data refs"));
            app.reference_access = AccessFilter::Address;
            assert!(
                frame(&mut app)
                    .iter()
                    .any(|t| t == "1 references starting at 0x2010")
            );
            app.reference_access = AccessFilter::Read;
            assert!(
                frame(&mut app)
                    .iter()
                    .any(|t| t == "0 references starting at 0x2010")
            );
        }
        // Listing and Graph restore code-selection scope.
        app.tab = Tab::Listing;
        assert_ne!(
            app.selection_xref_targets().targets[0].kind,
            TargetKind::StringStart
        );
        // Selecting code, or another binary generation, drops the string.
        app.tab = Tab::Strings;
        app.select_string(0x2010);
        app.generation = app.generation.wrapping_add(1);
        assert!(app.string_target().is_none());
        app.generation = app.generation.wrapping_sub(1);
        assert_eq!(app.string_target(), Some(0x2010));
        app.select_instruction(0x1008);
        assert!(app.string_target().is_none());
        // The source column navigates to the exact taking instruction.
        app.tab = Tab::Strings;
        app.select_string(0x2010);
        app.show_selection_xrefs();
        let context = egui::Context::default();
        app.navigate_reference(0x1000, 0x1000, &context);
        assert_eq!(app.selected, Some(0x1000));
        assert!(app.tab == Tab::Listing && app.string_target().is_none());
    }

    #[test]
    fn reference_headers_wrap_within_narrow_panels_at_fractional_scale() {
        let mut app = xref_app();
        app.saved_references = true;
        app.open_xrefs(XrefTarget {
            address: 0x2010,
            kind: TargetKind::StringStart,
        });
        for (scale, data) in [(1.0, true), (1.25, true), (1.25, false)] {
            app.reference_data = data;
            for width in [760.0, 560.0, 420.0] {
                let context = egui::Context::default();
                theme::install(&context);
                context.set_pixels_per_point(scale);
                let mut output = context.run_ui(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(width, 500.0),
                        )),
                        ..Default::default()
                    },
                    |ui| app.references_panel(ui),
                );
                output.textures_delta.clear();
                // The panel width in points after egui applies the scale.
                let visible = context.content_rect().width();
                // Table columns scroll horizontally; header text must not clip.
                let rows = output
                    .shapes
                    .iter()
                    .filter_map(|shape| match &shape.shape {
                        egui::epaint::Shape::Text(text)
                            if matches!(text.galley.text(), "Kind" | "Function") =>
                        {
                            Some(text.pos.y)
                        }
                        _ => None,
                    })
                    .reduce(f32::min);
                for shape in &output.shapes {
                    if let egui::epaint::Shape::Text(text) = &shape.shape {
                        let bounds = text.galley.rect.translate(text.pos.to_vec2());
                        assert!(
                            bounds.right() <= visible + 0.5
                                || rows.is_some_and(|row| bounds.top() >= row),
                            "{scale} {width}: {:?} ends at {}",
                            text.galley.text(),
                            bounds.right()
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn selection_changes_and_invalidation_drop_captured_xref_targets() {
        // Choices belong to the selection that produced them.
        let mut app = xref_app();
        app.select_instruction(0x1008);
        app.show_selection_xrefs();
        assert!(app.xref_choices.is_some());
        app.select_instruction(0x1004);
        assert!(app.xref_choices.is_none());
        app.select_instruction(0x1008);
        app.show_selection_xrefs();
        app.select_decompiled_byte(0);
        assert!(app.xref_choices.is_none());
        // A chosen call token does not outlive its pseudocode.
        let source = "void f() { helper(); }";
        let call = source.find("helper").unwrap();
        let mut app = call_navigation_app(source);
        edit_semantics(&mut app, |semantics| {
            semantics.tokens = vec![crate::semantic::SemanticToken {
                start: call,
                end: call + "helper".len(),
                kind: TokenKind::Call { target: 0x1040 },
            }]
        });
        app.select_decompiled_byte(call);
        assert_eq!(app.selected_call, Some(0x1040));
        app.invalidate_signature_analysis();
        assert!(app.selected_call.is_none());
        assert!(
            app.selection_xref_targets()
                .targets
                .iter()
                .all(|t| t.kind != TargetKind::CallTarget)
        );
    }

    #[test]
    fn decompiler_menu_offers_every_mapped_target_until_state_changes() {
        let context = egui::Context::default();
        theme::install(&context);
        let mut app = xref_app();
        let frame = |app: &mut DesktopApp, events| {
            let mut output = context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(800.0, 600.0),
                    )),
                    events,
                    time: Some(1.0),
                    ..Default::default()
                },
                |ui| app.side_panel(ui),
            );
            output.textures_delta.clear();
            output
        };
        let output = frame(&mut app, vec![]);
        let byte = app.decompiled().find("return").unwrap() + 2;
        let point = text_position(&output, "return", byte);
        frame(&mut app, secondary_events(point));
        let text = rendered_text(&frame(&mut app, vec![]));
        for item in [
            "Xrefs to call target 1040",
            "Xrefs to data access target 2000",
            "Xrefs to data access target 2010",
        ] {
            assert!(text.iter().any(|t| t == item), "{item}");
        }
        // An annotation edit expires the captured targets.
        app.edit_annotation(
            0x1004,
            Annotation {
                comment: "changed".into(),
                ..Default::default()
            },
        );
        let text = rendered_text(&frame(&mut app, vec![]));
        assert!(!text.iter().any(|t| t.starts_with("Xrefs to")));
    }

    #[test]
    fn xref_choices_and_targets_expire_with_their_state() {
        let context = egui::Context::default();
        let mut app = xref_app();
        app.select_instruction(0x1008);
        app.show_selection_xrefs();
        assert!(app.xref_choices.is_some());
        // New evidence (discovery, restore, signature invalidation) expires choices.
        app.invalidate_signature_analysis();
        let mut output = context.run_ui(egui::RawInput::default(), |ui| app.references_panel(ui));
        output.textures_delta.clear();
        assert!(app.xref_choices.is_none());
        let mut app = xref_app();
        app.select_instruction(0x1008);
        app.show_selection_xrefs();
        app.navigate(0x1040, true, &context);
        let mut output = context.run_ui(egui::RawInput::default(), |ui| app.references_panel(ui));
        output.textures_delta.clear();
        assert!(app.xref_choices.is_none());
        // Closing the binary clears every contextual reference state.
        app.open_xrefs(XrefTarget {
            address: 0x2000,
            kind: TargetKind::DataAccess,
        });
        app.reference_filter = "x".into();
        app.reference_access = AccessFilter::Write;
        app.clear_binary();
        assert!(app.xref_target.is_none() && app.xref_choices.is_none());
        assert!(app.reference_filter.is_empty() && app.reference_access == AccessFilter::All);
        assert!(app.reference_rows.is_none() && app.call_index.is_none());
    }

    #[test]
    fn navigation_clears_old_semantic_links_and_cross_function_views() {
        let mut app = semantic_app();
        app.select_decompiled_byte(app.decompiled().find("return").unwrap());
        app.navigate(0x1040, true, &egui::Context::default());
        assert!(app.semantic.mappings.is_empty());
        assert!(app.semantic.addresses.is_empty());
        assert!(app.semantic.ranges.is_empty());
        assert!(app.view().is_none());
        assert!(app.canvas.is_none());
        assert!(app.listing().is_empty());
        app.select_decompiled_byte(0);
        assert_eq!(app.selected, Some(0x1040));
    }

    #[test]
    fn decompiler_navigation_uses_only_semantic_targets_even_with_duplicate_names() {
        let mut app = call_navigation_app("next()");
        assert_eq!(app.decompiler_call_target(1), None); // Legacy text cache fails closed.
        edit_semantics(&mut app, |semantics| {
            semantics.tokens.push(crate::semantic::SemanticToken {
                start: 0,
                end: 4,
                kind: TokenKind::Call { target: 0x1040 },
            })
        });
        assert_eq!(app.decompiler_call_target(1), Some(0x1040));
        assert_eq!(app.decompiler_call_target(4), None);
        app.info.as_mut().unwrap().functions.push(FunctionInfo {
            address: 0x1080,
            name: "next".into(),
        });
        edit_view(&mut app, |view| view.calls.clear());
        assert_eq!(app.decompiler_call_target(1), Some(0x1040));
        edit_semantics(&mut app, |semantics| semantics.tokens.clear());
        assert_eq!(app.decompiler_call_target(1), None);
    }

    #[test]
    fn double_clicking_decompiler_call_text_navigates_and_records_history() {
        let context = egui::Context::default();
        theme::install(&context);
        let source = "void entry() { next(); }";
        let mut app = call_navigation_app(source);
        let start = source.find("next").unwrap();
        edit_semantics(&mut app, |semantics| {
            semantics.tokens.push(crate::semantic::SemanticToken {
                start,
                end: start + 4,
                kind: TokenKind::Call { target: 0x1040 },
            })
        });
        let mut output = context.run_ui(egui::RawInput::default(), |ui| app.side_panel(ui));
        let point = output
            .shapes
            .iter()
            .find_map(|shape| {
                if let egui::epaint::Shape::Text(text) = &shape.shape
                    && text.galley.text() == source
                {
                    let cursor = egui::text::CCursor::new(source.find("next").unwrap() + 2);
                    Some(text.pos + text.galley.pos_from_cursor(cursor).center().to_vec2())
                } else {
                    None
                }
            })
            .expect("rendered decompiler call");
        output.textures_delta.clear();
        for (index, time) in [1.0, 1.15].into_iter().enumerate() {
            let events = vec![
                egui::Event::PointerMoved(point),
                egui::Event::PointerButton {
                    pos: point,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
                egui::Event::PointerButton {
                    pos: point,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: egui::Modifiers::NONE,
                },
            ];
            let mut output = context.run_ui(
                egui::RawInput {
                    time: Some(time),
                    events,
                    ..Default::default()
                },
                |ui| app.side_panel(ui),
            );
            output.textures_delta.clear();
            if index == 0 {
                assert_eq!(app.selected, Some(0x1000));
            }
        }
        assert_eq!(app.selected, Some(0x1040));
        assert_eq!(
            app.history
                .iter()
                .map(|place| place.address())
                .collect::<Vec<_>>(),
            [0x1000, 0x1040]
        );
    }

    #[test]
    fn selected_local_rename_and_undo_share_the_annotation_history() {
        let mut app = semantic_app();
        let context = egui::Context::default();
        let identity = LocalIdentity {
            function: 0x1000,
            engine: crate::semantic::LOCAL_FINGERPRINT.into(),
            storage: crate::semantic::LocalStorage::Register,
            offset: 0,
            size: 4,
            verification: "a".repeat(64),
        };
        let byte = app.decompiled().find("café").unwrap();
        edit_semantics(&mut app, |semantics| {
            semantics.locals.push(crate::semantic::LocalVariable {
                identity: identity.clone(),
                name: "café".into(),
                signature_parameter: None,
            })
        });
        edit_semantics(&mut app, |semantics| {
            semantics.tokens.push(crate::semantic::SemanticToken {
                start: byte,
                end: byte + "café".len(),
                kind: TokenKind::Local { local: Some(0) },
            })
        });
        app.edit_annotation(
            0x1004,
            Annotation {
                comment: "keep me".into(),
                ..Default::default()
            },
        );
        let original = app.decompiled().to_owned();
        let original_semantics = app.semantics().clone();
        // Exercise native egui pointer selection, keyboard dispatch, modal text
        // selection/replacement, Enter application, and Ctrl+Z outside editors.
        theme::install(&context);
        let mut output = context.run_ui(egui::RawInput::default(), |ui| app.side_panel(ui));
        let point = text_position(&output, "return café", byte + 1);
        output.textures_delta.clear();
        let mut output = context.run_ui(
            egui::RawInput {
                events: pointer_events(point),
                time: Some(1.0),
                ..Default::default()
            },
            |ui| app.side_panel(ui),
        );
        output.textures_delta.clear();
        assert_eq!(app.selected_local, Some(0));
        assert_eq!(app.selected, Some(0x1004));
        keyboard_frame(
            &context,
            &mut app,
            vec![key_event(egui::Key::L, egui::Modifiers::NONE)],
        );
        assert!(
            matches!(&app.browser_dialog.as_ref().unwrap().kind, BrowserDialogKind::RenameLocal { identity: selected } if selected == &identity)
        );
        keyboard_frame(&context, &mut app, vec![]);
        keyboard_frame(
            &context,
            &mut app,
            vec![egui::Event::Text("local_value".into())],
        );
        assert_eq!(app.browser_dialog.as_ref().unwrap().text, "local_value");
        keyboard_frame(
            &context,
            &mut app,
            vec![key_event(egui::Key::Enter, egui::Modifiers::NONE)],
        );
        assert!(app.browser_dialog.is_none());
        assert_eq!(
            app.session.as_ref().unwrap().local_renames[0].name,
            "local_value"
        );
        assert_eq!(app.session.as_ref().unwrap().version, 2);
        // Rendering while the replacement is pending must not reuse source rows
        // from the old text. The returned offsets then place the same comment
        // above the renamed statement without modifying the engine's source.
        let mut output = context.run_ui(egui::RawInput::default(), |ui| app.side_panel(ui));
        output.textures_delta.clear();
        let renamed = original.replace("café", "local_value");
        let mut semantics = original_semantics;
        semantics.locals[0].name = "local_value".into();
        semantics.tokens[0].end = byte + "local_value".len();
        app.receive(
            Pending {
                id: 1,
                request: Request::Decompile { address: 0x1000 },
                started: Instant::now(),
                selection: app.selection_generation,
                revision: app.revision,
                byte_origin: (app.selected, app.tab),
                bytes: None,
                result: None,
            },
            Response::Decompiled {
                address: 0x1000,
                mappings: vec![CodeMapping {
                    start: renamed.find("return").unwrap(),
                    end: renamed.find(';').unwrap() + 1,
                    addresses: vec![0x1004, 0x1008],
                }],
                text: renamed.clone(),
                semantics,
            },
            &context,
        );
        let mut output = context.run_ui(egui::RawInput::default(), |ui| app.side_panel(ui));
        let rows = rendered_text(&output);
        let comment = rows.iter().position(|row| row.contains("keep me")).unwrap();
        let statement = rows
            .iter()
            .position(|row| row.contains("return local_value"))
            .unwrap();
        assert!(comment < statement);
        assert_eq!(rows.iter().filter(|row| row.contains("keep me")).count(), 1);
        assert_eq!(app.decompiled(), renamed);
        output.textures_delta.clear();
        keyboard_frame(&context, &mut app, vec![]);
        keyboard_frame(
            &context,
            &mut app,
            vec![key_event(
                egui::Key::Z,
                egui::Modifiers {
                    ctrl: true,
                    command: true,
                    ..Default::default()
                },
            )],
        );
        assert!(app.session.as_ref().unwrap().local_renames.is_empty());
        assert_eq!(
            app.session.as_ref().unwrap().annotations[&0x1004].comment,
            "keep me"
        );
        keyboard_frame(
            &context,
            &mut app,
            vec![egui::Event::Key {
                key: egui::Key::Z,
                physical_key: Some(egui::Key::Z),
                pressed: false,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
        );
        keyboard_frame(
            &context,
            &mut app,
            vec![key_event(
                egui::Key::Z,
                egui::Modifiers {
                    ctrl: true,
                    command: true,
                    ..Default::default()
                },
            )],
        );
        assert!(
            !app.session
                .as_ref()
                .unwrap()
                .annotations
                .contains_key(&0x1004)
        );
        app.decompiler_rename_context = true;
        app.selected_local = None;
        app.begin_rename();
        assert!(app.browser_dialog.is_none());
        assert!(app.status.contains("unsupported"));
    }

    #[test]
    fn edits_store_bounded_deltas_and_do_not_mark_later_revisions_saved() {
        let mut app = DesktopApp::empty(None);
        app.session = Some(Session::new("a".repeat(64)));
        for index in 0..40 {
            app.edit_annotation(
                index,
                Annotation {
                    comment: format!("note {index}"),
                    ..Default::default()
                },
            );
        }
        assert_eq!(app.undo.len(), HISTORY_LIMIT);
        let saved_snapshot = app.revision;
        app.edit_annotation(41, Annotation::default());
        app.saved_revision = saved_snapshot;
        assert!(app.dirty());
    }

    #[test]
    fn restored_project_shows_saved_highlighted_analysis_and_keeps_its_binary_until_close() {
        let directory = tempfile::tempdir().unwrap();
        let binary = directory.path().join("fixture.bin");
        std::fs::write(&binary, [0_u8; 256]).unwrap();
        let mut app = keyboard_app();
        let info = app.info.as_mut().unwrap();
        info.path = binary.to_string_lossy().into_owned();
        info.sha256 = crate::session::fingerprint(&binary).unwrap();
        info.source_identity = FileIdentity::from_file(&std::fs::File::open(&binary).unwrap());
        let protection = BinaryProtection::open(&binary)
            .unwrap()
            .bind_snapshot(info)
            .unwrap();
        let mut session = Session::new(info.sha256.clone());
        session.annotations.insert(
            0x1000,
            Annotation {
                label: "restored_entry".into(),
                comment: "restored header comment".into(),
                ..Default::default()
            },
        );
        session.annotations.insert(
            0x1004,
            Annotation {
                comment: "restored statement comment".into(),
                ..Default::default()
            },
        );
        let source = "int restored_entry() { return 7; }\n";
        let data = ProjectData {
            definitions: Default::default(),
            types: Default::default(),
            debug_source: None,
            debug_state: String::new(),
            use_debug_info: true,
            debug_skip: Vec::new(),
            info: info.clone(),
            session: session.clone(),
            view: Some(FunctionView {
                address: 0x1000,
                blocks: vec![],
                edges: vec![],
                calls: vec![],
                warnings: vec![],
            }),
            decompiled: Some(source.into()),
            mappings: vec![CodeMapping {
                start: source.find("return").unwrap(),
                end: source.find(';').unwrap() + 1,
                addresses: vec![0x1004],
            }],
            semantics: Default::default(),
            strings: vec![StringEntry {
                length: None,
                address: 0x1040,
                text: "saved string".into(),
                encoding: "ASCII".into(),
            }],
            strings_truncated: true,
            crypto: vec![],
            crypto_truncated: false,
            selected_address: Some(0x1000),
            discovery: None,
            function_results: Vec::new(),
        };
        let project_path = directory.path().join("analysis.grproj");
        data.save(&project_path, &protection, true).unwrap();
        let project = ProjectData::load(&project_path).unwrap();
        let extracted = project.binary.as_ref().unwrap().path().to_owned();
        app.session = Some(project.data.session.clone());
        app.restore_project(
            ProjectOpen {
                project_writer: Default::default(),
                cached_listing: Default::default(),
                function_results: Vec::new(),
                project,
                project_path: project_path.clone(),
                binary_path: extracted.clone(),
                discovery_index: None,
            },
            &egui::Context::default(),
        );
        app.settle_graph();
        assert_eq!(app.project_path, Some(project_path));
        assert_eq!(app.status, "Project opened · saved analysis");
        assert!(app.saved_analysis);
        assert!(app.code.is_some());
        assert!(app.decompiled().contains("restored_entry"));
        let context = egui::Context::default();
        theme::install(&context);
        let mut output = context.run_ui(egui::RawInput::default(), |ui| app.side_panel(ui));
        let text = rendered_text(&output);
        assert!(
            text.iter()
                .any(|row| row.contains("restored header comment"))
        );
        assert!(
            text.iter()
                .any(|row| row.contains("restored statement comment"))
        );
        output.textures_delta.clear();
        assert_eq!(app.decompiled(), source);
        assert_eq!(
            app.history
                .iter()
                .map(|place| place.address())
                .collect::<Vec<_>>(),
            [0x1000]
        );
        assert_eq!(app.strings[0].text, "saved string");
        assert!(app.strings_truncated);
        assert!(extracted.exists());
        keyboard_frame(&egui::Context::default(), &mut app, vec![]);
        app.stop_worker();
        assert!(
            extracted.exists(),
            "Cancelling analysis retains the project image for restarts"
        );
        app.clear_binary();
        assert!(!extracted.exists());
        assert!(app.project_path.is_none());
        assert!(!app.saved_analysis);
    }

    #[test]
    fn project_save_results_preserve_edits_made_during_background_save_and_cancelled_intents() {
        let mut app = keyboard_app();
        app.edit_annotation(0x1000, Annotation::default());
        let saved = app.revision;
        app.edit_annotation(0x1040, Annotation::default());
        let (tx, rx) = mpsc::channel();
        app.file_job = Some(rx);
        app.after_save = Some(Intent::Close);
        tx.send(FileEvent::ProjectSaved {
            generation: app.generation,
            result_revision: app.result_revision,
            revision: saved,
            embedded: true,
            result: Ok(Some("analysis.grproj".into())),
        })
        .unwrap();
        app.poll_files(&egui::Context::default());
        assert!(app.dirty());
        assert!(app.info.is_some());
        assert!(matches!(app.intent, Some(Intent::Close)));
        assert_eq!(app.saved_revision, saved);
        let (tx, rx) = mpsc::channel();
        app.file_job = Some(rx);
        app.after_save = app.intent.take();
        tx.send(FileEvent::ProjectSaved {
            generation: app.generation,
            result_revision: app.result_revision,
            revision: app.revision,
            embedded: true,
            result: Ok(None),
        })
        .unwrap();
        app.poll_files(&egui::Context::default());
        assert!(app.dirty());
        assert!(matches!(app.intent, Some(Intent::Close)));
    }

    #[test]
    fn saved_references_restore_with_provenance_until_discovery_runs_again() {
        let context = egui::Context::default();
        theme::install(&context);
        let mut app = keyboard_app();
        let info = app.info.clone().unwrap();
        let mut state = crate::discovery::Discovery::new(Some(0x1000), [0x1000, 0x1040], false);
        let Some(Request::DiscoverBatch { binding, .. }) = state.begin(1, 1, 0) else {
            panic!()
        };
        let batch = DiscoveryBatch {
            binding,
            inventory: InventoryChange::Replace {
                revision: 1,
                functions: info.functions.clone(),
            },
            truncated: false,
            patterns: None,
            outcomes: vec![DiscoveryOutcome {
                address: 0x1000,
                status: DiscoveryStatus::Done,
            }],
            analysis: CallAnalysis {
                references: vec![CallReference {
                    caller: 0x1000,
                    address: 0x1004,
                    target: 0x1040,
                }],
                functions_examined: 1,
                decode_attempts: 2,
                ..Default::default()
            },
            pointers: None,
            admissions: Vec::new(),
            recovery_records: 0,
        };
        crate::discovery::commit_replacement(&mut state, &info, &batch).unwrap();
        let saved = Arc::new(state.save());
        let data = ProjectData {
            definitions: Default::default(),
            types: Default::default(),
            debug_source: None,
            debug_state: String::new(),
            use_debug_info: true,
            debug_skip: Vec::new(),
            info: info.clone(),
            session: app.session.clone().unwrap(),
            view: None,
            decompiled: None,
            mappings: Vec::new(),
            semantics: Default::default(),
            strings: Vec::new(),
            strings_truncated: false,
            crypto: Vec::new(),
            crypto_truncated: false,
            selected_address: None,
            discovery: Some(saved.clone()),
            function_results: Vec::new(),
        };
        app.restore_project(
            ProjectOpen {
                project_writer: Default::default(),
                cached_listing: Default::default(),
                function_results: Vec::new(),
                discovery_index: Some(Arc::new(crate::call_analysis::CallIndex::from_snapshot(
                    saved.clone(),
                ))),
                project: LoadedProject {
                    data,
                    binary: None,
                    source_hint: "fixture".into(),
                    cache_compatible: true,
                    displayed_entry: None,
                },
                project_path: "analysis.grproj".into(),
                binary_path: "fixture".into(),
            },
            &context,
        );
        app.settle_graph();
        assert!(app.saved_references);
        assert!(Arc::ptr_eq(app.discovery_saved.as_ref().unwrap(), &saved));
        assert_eq!(app.call_index.as_ref().unwrap().incoming[&0x1040], [0]);
        assert!(
            app.discovery_summary
                .as_ref()
                .unwrap()
                .starts_with("Saved discovery: 1 examined · 1 remaining")
        );
        app.tab = Tab::References;
        let mut output = context.run_ui(egui::RawInput::default(), |ui| app.main_panel(ui));
        output.textures_delta.clear();
        assert!(output.shapes.iter().any(|shape| matches!(&shape.shape,
            egui::epaint::Shape::Text(text) if text.galley.text() == "Saved analysis")));

        // Discover never resumes or trusts saved statuses; it starts fresh.
        app.request(Request::Discover, &context);
        assert!(!app.saved_references && app.call_index.is_none());
        assert!(app.discovery_saved.is_none());
        while app.discovery_job.is_some() {
            app.poll_discovery(&context);
        }
        let fresh = app.discovery_saved.as_ref().unwrap();
        assert_eq!((fresh.batches, fresh.pending.len()), (0, 2));

        // Rediscover discards session results too.
        app.discovery.as_mut().unwrap().batches = 3;
        app.rediscover(&context);
        while app.discovery_job.is_some() {
            app.poll_discovery(&context);
        }
        assert_eq!(app.discovery.as_ref().unwrap().batches, 0);
    }

    #[test]
    fn json_export_does_not_mark_an_existing_project_saved() {
        let mut app = keyboard_app();
        app.project_path = Some("analysis.grproj".into());
        app.edit_annotation(0x1000, Annotation::default());
        let (tx, rx) = mpsc::channel();
        app.file_job = Some(rx);
        tx.send(FileEvent::Saved {
            generation: app.generation,
            revision: app.revision,
            result: Ok(Some("annotations.json".into())),
        })
        .unwrap();
        app.poll_files(&egui::Context::default());
        assert!(app.dirty());
        assert_eq!(
            app.project_path.as_deref(),
            Some(std::path::Path::new("analysis.grproj"))
        );
    }

    #[test]
    fn opening_a_project_path_preserves_unsaved_work_before_loading() {
        let mut app = keyboard_app();
        app.edit_annotation(0x1000, Annotation::default());
        app.request_intent(
            Intent::OpenPath("other.GRPROJ".into()),
            &egui::Context::default(),
        );
        assert!(is_project_path(std::path::Path::new("other.GRPROJ")));
        assert!(!is_project_path(std::path::Path::new("program.exe")));
        assert!(matches!(app.intent, Some(Intent::OpenPath(_))));
        assert!(app.file_job.is_none());
        assert!(app.dirty());
    }

    #[test]
    fn navigation_addresses_and_display_cropping_are_unicode_safe() {
        assert_eq!(parse_address(" 0x401000 ").unwrap(), 0x401000);
        assert_eq!(parse_address("FFFFFFFFFFFFFFFF").unwrap(), u64::MAX);
        assert!(parse_address("10000000000000000").is_err());
        assert_eq!(crop("🦀hello", 1), "🦀…");
    }

    #[test]
    fn stopping_workers_retains_source_protection_until_the_binary_is_closed() {
        let source = std::env::current_exe().unwrap();
        let protection = BinaryProtection::open(&source).unwrap();
        let mut app = DesktopApp::empty(None);
        app.binary_protection = Some(protection.clone());
        app.binary_path = Some(source);
        app.stop_worker();
        assert!(
            app.binary_protection
                .as_ref()
                .unwrap()
                .same_source(&protection)
        );
        app.clear_binary();
        assert!(app.binary_protection.is_none());
    }

    #[test]
    fn closed_binary_drops_all_binary_scoped_views_and_notes() {
        let mut app = DesktopApp::empty(None);
        app.session = Some(Session::new("a".repeat(64)));
        app.crypto.push(CryptoMatch {
            address: 1,
            algorithm: "test".into(),
            signature: "test".into(),
            length: 1,
        });
        app.edit_annotation(1, Annotation::default());
        app.clear_binary();
        assert!(app.session.is_none());
        assert!(app.crypto.is_empty());
        assert!(!app.dirty());
        assert!(app.undo.is_empty());
    }

    #[test]
    fn stale_decompiler_and_graph_results_are_not_displayed() {
        let mut app = DesktopApp::empty(None);
        app.auto_decompile = false;
        app.selection_generation = 2;
        let pending = Pending {
            id: 1,
            request: Request::Graph { address: 0x1000 },
            started: Instant::now(),
            selection: 1,
            revision: 0,
            byte_origin: (None, Tab::Listing),
            bytes: None,
            result: None,
        };
        app.receive(
            pending,
            Response::Graph {
                view: FunctionView {
                    address: 0x1000,
                    blocks: Vec::new(),
                    edges: Vec::new(),
                    calls: Vec::new(),
                    warnings: Vec::new(),
                },
            },
            &egui::Context::default(),
        );
        app.settle_graph();
        assert!(app.view().is_none());
        let pending = Pending {
            id: 2,
            request: Request::Decompile { address: 0x1000 },
            started: Instant::now(),
            selection: 2,
            revision: 0,
            byte_origin: (None, Tab::Listing),
            bytes: None,
            result: None,
        };
        app.revision = 1;
        app.receive(
            pending,
            Response::Decompiled {
                address: 0x1000,
                mappings: Vec::new(),
                semantics: Default::default(),
                text: "stale output".into(),
            },
            &egui::Context::default(),
        );
        assert!(app.decompiled().is_empty());
    }

    fn status_frame(
        context: &egui::Context,
        app: &DesktopApp,
        now: Instant,
        width: f32,
        events: Vec<egui::Event>,
    ) -> (egui::FullOutput, egui::Rect) {
        let mut rect = egui::Rect::NOTHING;
        let mut output = context.run_ui(
            egui::RawInput {
                time: Some(context.input(|input| input.time) + 0.25),
                events,
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(width, 160.0),
                )),
                ..Default::default()
            },
            |ui| {
                rect = egui::Panel::bottom("status")
                    .frame(theme::status_frame(ui.style()))
                    .show(ui, |ui| app.status_bar_at(ui, now))
                    .response
                    .rect;
            },
        );
        output.textures_delta.clear();
        (output, rect)
    }

    fn run_progress_app(now: Instant) -> DesktopApp {
        let mut app = keyboard_app();
        app.discovery = Some(crate::discovery::Discovery::new(
            None,
            [0x1000, 0x1040],
            false,
        ));
        app.discovery_running = true;
        app.begin_discovery_activity(now);
        app.update_discovery_summary();
        app
    }

    fn run_pending(app: &DesktopApp, request: Request, started: Instant) -> Pending {
        Pending {
            id: 1,
            request,
            started,
            selection: app.selection_generation,
            revision: app.revision,
            byte_origin: (app.selected, app.tab),
            bytes: None,
            result: None,
        }
    }

    fn run_commit(app: &DesktopApp, state: &mut crate::discovery::Discovery, count: usize) {
        let request = state
            .begin(app.generation, app.worker_epoch, app.revision)
            .unwrap();
        let Request::DiscoverBatch { binding, seeds, .. } = request else {
            panic!()
        };
        let batch = DiscoveryBatch {
            binding,
            inventory: InventoryChange::Replace {
                revision: binding.batch,
                functions: app.info.as_ref().unwrap().functions.clone(),
            },
            truncated: false,
            patterns: None,
            outcomes: seeds
                .iter()
                .take(count)
                .map(|&address| DiscoveryOutcome {
                    address,
                    status: DiscoveryStatus::Done,
                })
                .collect(),
            analysis: CallAnalysis {
                functions_examined: count,
                decode_attempts: count,
                ..Default::default()
            },
            pointers: None,
            admissions: Vec::new(),
            recovery_records: 0,
        };
        crate::discovery::commit_replacement(state, app.info.as_ref().unwrap(), &batch).unwrap();
    }

    fn run_update(app: &mut DesktopApp, state: crate::discovery::Discovery) {
        let (sender, receiver) = mpsc::sync_channel(1);
        app.discovery_job = Some(receiver);
        sender
            .send(DiscoveryUpdate {
                budget_exhausted: false,
                partial_index: None,
                generation: app.generation,
                saved: Arc::new(state.save()),
                state,
                publication: Ok(None),
            })
            .unwrap();
    }

    #[test]
    fn run_progress_persists_through_gaps_setup_replay_and_adoption() {
        let start = Instant::now();
        let now = start + Duration::from_secs(3);
        let context = egui::Context::default();
        let mut app = run_progress_app(start);
        assert!(
            app.analysis_presentation(start + Duration::from_millis(199))
                .is_none()
        );
        assert!(
            app.analysis_presentation(start + Duration::from_millis(200))
                .is_some()
        );
        let work = theme::BarProgress::KnownFunctions {
            processed: 0,
            total: 2,
        };
        assert_eq!(app.analysis_presentation(now).unwrap().progress, work);

        // Initial preparation has no counts; the clock starts before the job.
        let activity = app.discovery_activity.take().unwrap();
        app.discovery = None;
        app.begin_discovery_activity(start);
        let (sender, receiver) = mpsc::sync_channel(1);
        app.discovery_job = Some(receiver);
        assert_eq!(
            app.analysis_presentation(now).unwrap().phase,
            "Preparing discovery"
        );
        drop(sender);
        app.discovery_job = None;
        app.discovery_activity = Some(activity);
        app.discovery = Some(crate::discovery::Discovery::new(
            None,
            [0x1000, 0x1040],
            false,
        ));

        for request in [
            Request::Graph { address: 0x1000 },
            Request::Bytes {
                address: 0x1000,
                length: 4,
            },
        ] {
            app.pending = Some(run_pending(&app, request, now));
            let display = app.analysis_presentation(now).unwrap();
            assert_eq!(display.phase, "Discovery waiting");
            assert!(display.foreground.is_some());
            assert_eq!(display.elapsed, Duration::from_secs(3));
            assert_eq!(display.known.unwrap().total, 2);
            assert_eq!(display.progress, theme::BarProgress::Activity);
            assert_eq!(
                app.pending.as_ref().unwrap().started,
                now,
                "run clocks do not change deadlines"
            );
        }
        app.pending = Some(run_pending(
            &app,
            Request::SyncFunctions { functions: vec![] },
            now,
        ));
        assert_eq!(app.analysis_presentation(now).unwrap().phase, "Restoring");
        app.pending = None;
        app.signature_replay = Some(SignatureReplay {
            types: None,
            signatures: vec![],
            context: String::new(),
            generation: app.generation,
            revision: app.revision,
            epoch: app.worker_epoch,
            sent: false,
        });
        assert_eq!(app.analysis_presentation(now).unwrap().phase, "Restoring");
        app.signature_replay = None;
        app.analysis_progress = Some(AnalysisProgress {
            stage: AnalysisStage::Calls,
            functions_examined: 99,
            decode_attempts: 999,
        });
        assert_eq!(
            app.analysis_presentation(now).unwrap().progress,
            work,
            "batch-local counts are not added"
        );
        app.analysis_progress = None;
        let mut state = app.discovery.take().unwrap();
        run_commit(&app, &mut state, 1);
        run_update(&mut app, state);
        let display = app.analysis_presentation(now).unwrap();
        assert_eq!(display.phase, "Adopting");
        assert_eq!(display.progress, theme::BarProgress::Activity);
        assert_eq!(
            display.known.unwrap().processed,
            0,
            "unaccepted results do not advance progress"
        );
        app.poll_discovery(&context);
        let display = app.analysis_presentation(now).unwrap();
        assert_eq!(
            display.progress,
            theme::BarProgress::KnownFunctions {
                processed: 1,
                total: 2
            }
        );
        assert_eq!(display.elapsed, Duration::from_secs(3));
        app.stop_worker_transport();
        assert_eq!(
            app.analysis_presentation(now).unwrap().elapsed,
            Duration::from_secs(3)
        );
    }

    #[test]
    fn run_progress_cancel_late_adoption_fresh_resume_and_invalidation() {
        let context = egui::Context::default();
        let start = Instant::now();
        let now = start + Duration::from_secs(3);
        let mut app = run_progress_app(start);
        let mut state = app.discovery.take().unwrap();
        run_commit(&app, &mut state, 1);
        run_update(&mut app, state);
        app.stop_worker();
        assert!(app.analysis_presentation(now).is_none());
        app.poll_discovery(&context);
        assert_eq!(app.discovery.as_ref().unwrap().progress().processed, 1);
        assert!(
            app.analysis_presentation(now).is_none(),
            "late adoption retains results without restarting a canceled bar"
        );
        app.begin_discovery_activity(now);
        assert!(
            app.analysis_presentation(now + Duration::from_millis(199))
                .is_none()
        );
        let display = app
            .analysis_presentation(now + Duration::from_millis(200))
            .unwrap();
        assert_eq!(display.elapsed, Duration::from_millis(200));
        assert_eq!(display.known.unwrap().processed, 1);
        app.invalidate_signature_analysis();
        assert!(
            app.analysis_presentation(now + Duration::from_secs(1))
                .is_none()
        );
        app.begin_discovery_activity(start);
        app.generation += 1;
        assert!(app.analysis_presentation(now).is_none());
        app.begin_discovery_activity(start);
        app.clear_binary();
        assert!(app.analysis_presentation(now).is_none());
    }

    #[test]
    fn run_progress_patterns_are_activity_and_final_adoption_settles_auto_run() {
        let context = egui::Context::default();
        let start = Instant::now();
        let now = start + Duration::from_secs(3);
        let mut app = run_progress_app(start);
        app.analysis_options = AnalysisOptions {
            strings: false,
            crypto: false,
            functions: true,
        };
        app.start_auto_analysis_at(start);
        let plan = app.analysis_plan.as_mut().unwrap();
        plan.current = plan.steps.pop_front();
        let mut state = app.discovery.take().unwrap();
        state.start_patterns();
        run_commit(&app, &mut state, 2);
        run_update(&mut app, state);
        assert_eq!(app.analysis_presentation(now).unwrap().phase, "Adopting");
        app.poll_discovery(&context);
        let display = app.analysis_presentation(now).unwrap();
        assert_eq!(display.phase, "Patterns");
        assert_eq!(display.known.unwrap().processed, 2);
        assert_eq!(
            display.progress,
            theme::BarProgress::Activity,
            "N/N does not imply discovery completion"
        );
        assert!(app.discovery_running);
        assert!(
            app.discovery_summary
                .as_ref()
                .unwrap()
                .contains("· running")
        );
        let mut state = app.discovery.take().unwrap();
        let phase = state.patterns.as_mut().unwrap();
        phase.cursor = None;
        phase.admitted = 7;
        phase.scanned_bytes = 8192;
        run_update(&mut app, state);
        app.poll_discovery(&context);
        assert!(app.discovery_activity.is_none());
        assert!(!app.discovery_running);
        let summary = app.discovery_summary.as_ref().unwrap();
        assert!(!summary.contains("· running") && !summary.contains("· paused"));
        assert!(summary.contains("7 pattern starts from 8 KiB"));
        app.pump_analysis(&context);
        assert!(app.analysis_plan.is_none());
        assert!(app.analysis_presentation(now).is_none());
    }

    #[test]
    fn final_seed_adoption_keeps_partial_warning_without_live_status() {
        let context = egui::Context::default();
        theme::install(&context);
        let start = Instant::now();
        let mut app = run_progress_app(start);
        let mut state = crate::discovery::Discovery::new(None, [0x1000, 0x1040], true);
        run_commit(&app, &mut state, 2);
        run_update(&mut app, state);
        app.poll_discovery(&context);
        assert!(!app.discovery_running);
        assert!(app.discovery_activity.is_none());
        assert!(
            app.analysis_presentation(start + Duration::from_secs(3))
                .is_none()
        );
        let summary = app.discovery_summary.as_ref().unwrap();
        assert!(summary.contains("partial coverage"));
        assert!(!summary.contains("· running") && !summary.contains("· paused"));
        assert!(app.status_notes().any(|note| note == summary));
        status_frame(&context, &app, start, 1000.0, vec![]);
        let (output, _) = status_frame(&context, &app, start, 1000.0, vec![]);
        let position = text_position(&output, "    1", 0) + egui::vec2(8.0, 5.0);
        status_frame(&context, &app, start, 1000.0, pointer_events(position));
        let (output, _) = status_frame(&context, &app, start, 1000.0, vec![]);
        assert!(rendered_text(&output).iter().any(|text| text == summary));
    }

    #[test]
    fn run_progress_auto_ordinals_and_origin_survive_scan_preemption() {
        let context = egui::Context::default();
        let start = Instant::now();
        let now = start + Duration::from_secs(3);
        let mut app = keyboard_app();
        app.analysis_options.crypto = true;
        app.start_auto_analysis_at(start);
        app.pump_analysis(&context);
        assert_eq!(app.analysis_presentation(now).unwrap().step, Some((1, 3)));
        app.pending = Some(run_pending(&app, app.string_request(), now));
        app.request(Request::Graph { address: 0x1040 }, &context);
        assert_eq!(app.analysis_plan.as_ref().unwrap().current, None);
        app.pending = Some(run_pending(&app, Request::Graph { address: 0x1040 }, now));
        let display = app.analysis_presentation(now).unwrap();
        assert_eq!(display.phase, "Analysis waiting");
        assert_eq!(display.step, Some((1, 3)));
        app.pending = None;
        app.pump_analysis(&context);
        assert_eq!(app.analysis_presentation(now).unwrap().step, Some((1, 3)));
        app.receive(
            run_pending(&app, app.string_request(), now),
            Response::Strings {
                strings: vec![],
                truncated: false,
            },
            &context,
        );
        app.pump_analysis(&context);
        let display = app.analysis_presentation(now).unwrap();
        assert_eq!(display.phase, "Constants");
        assert_eq!(display.step, Some((2, 3)));
        assert_eq!(display.elapsed, Duration::from_secs(3));
        app.pending = Some(run_pending(&app, Request::Crypto, now));
        app.request(Request::Graph { address: 0x1000 }, &context);
        assert_eq!(app.analysis_presentation(now).unwrap().step, Some((2, 3)));
        app.pending = None;
        app.pump_analysis(&context);
        assert_eq!(app.analysis_presentation(now).unwrap().step, Some((2, 3)));
        app.receive(
            run_pending(&app, Request::Crypto, now),
            Response::Crypto {
                matches: vec![],
                truncated: false,
            },
            &context,
        );
        app.pump_analysis(&context);
        let display = app.analysis_presentation(now).unwrap();
        assert_eq!(display.step, Some((3, 3)));
        assert_eq!(display.elapsed, Duration::from_secs(3));
        app.stop_worker();
        assert!(app.analysis_presentation(now).is_none());
    }

    #[test]
    fn budget_partial_publication_waits_for_save_pin_and_shares_accounted_snapshot() {
        let context = egui::Context::default();
        let mut app = run_progress_app(Instant::now());
        let state = crate::discovery::Discovery::new(None, [0x1000], false);
        let mut snapshot = state.save();
        snapshot.report.references = (0..4096)
            .map(|offset| crate::model::CallReference {
                caller: 0x1000,
                address: 0x1000 + offset,
                target: 0x1040,
            })
            .collect();
        let saved = Arc::new(snapshot);
        let index = Arc::new(crate::call_analysis::CallIndex::from_snapshot(
            saved.clone(),
        ));
        app.results = crate::function_results::FunctionResults::new(64 * 1024 * 1024);
        assert!(app.results.retain_discovery(&index, &[]));
        let budget = app.results.usage().charged;
        app.results = crate::function_results::FunctionResults::new(budget);
        assert!(app.results.retain_discovery(&index, &[]));
        app.discovery_saved = Some(saved.clone());
        app.call_index = Some(index);
        let mut partial = (*saved).clone();
        partial.report.partial = true;
        let partial = Arc::new(partial);
        let partial_index = Arc::new(crate::call_analysis::CallIndex::from_snapshot(
            partial.clone(),
        ));
        app.deferred_discovery = Some(DiscoveryUpdate {
            budget_exhausted: true,
            partial_index: Some(partial_index),
            generation: app.generation,
            state,
            saved: partial.clone(),
            publication: Ok(None),
        });
        // The save pins the old large evidence allocation. Publication must
        // defer without losing it, rather than installing an uncharged clone.
        app.poll_discovery(&context);
        assert!(app.deferred_discovery.is_some());
        assert!(Arc::ptr_eq(app.discovery_saved.as_ref().unwrap(), &saved));
        assert_eq!(app.results.usage().charged, budget);
        drop(saved);
        drop(partial);
        app.poll_discovery(&context);
        assert!(app.deferred_discovery.is_none());
        let saved = app.discovery_saved.as_ref().unwrap();
        assert!(saved.report.partial);
        assert_eq!(saved.report.references.len(), 4096);
        assert!(Arc::ptr_eq(
            saved,
            app.call_index.as_ref().unwrap().snapshot()
        ));
        assert!(app.results.usage().charged <= budget);
        assert!(app.results.usage().charged > 4096 * size_of::<crate::model::CallReference>());
        assert!(!app.inventory_synced && app.worker_inventory.is_none());
    }

    #[test]
    fn committed_replay_does_not_replenish_run_recovery_allowance() {
        let context = egui::Context::default();
        let mut app = run_progress_app(Instant::now());
        app.discovery_resumes = MAX_DISCOVERY_RESUMES;
        let info = app.info.as_ref().unwrap();
        let (inventory, _) = crate::discovery::WorkerInventory::adopt(
            info,
            None,
            None,
            app.worker_epoch,
            InventoryChange::Replace {
                revision: 1,
                functions: info.functions.clone(),
            },
            false,
        )
        .unwrap();
        let state =
            crate::discovery::Discovery::new(None, info.functions.iter().map(|f| f.address), false);
        let saved = Arc::new(state.save());
        app.deferred_discovery = Some(DiscoveryUpdate {
            budget_exhausted: false,
            partial_index: None,
            generation: app.generation,
            state,
            saved: saved.clone(),
            publication: Ok(Some(DiscoveryPublication {
                functions: None,
                inventory,
                truncated: false,
                index: Arc::new(crate::call_analysis::CallIndex::from_snapshot(saved)),
            })),
        });
        app.poll_discovery(&context);
        assert_eq!(app.status, "Discovery batch committed");
        assert_eq!(app.discovery_resumes, MAX_DISCOVERY_RESUMES);
        app.stop_after_failure(true, &context);
        assert!(app.client.is_none());
        assert!(!app.discovery_running);
    }

    #[test]
    fn run_progress_survives_recovery_open_but_terminal_failure_ends_it() {
        // The recovery Open starts a real worker.
        test_worker().unwrap_or_else(|error| panic!("{error}"));
        let context = egui::Context::default();
        let start = Instant::now();
        let now = start + Duration::from_secs(3);
        let mut app = run_progress_app(start);
        app.binary_path = Some(std::env::current_exe().unwrap());
        app.analysis_options = AnalysisOptions {
            strings: false,
            crypto: false,
            functions: true,
        };
        app.start_auto_analysis_at(start);
        app.stop_after_failure(true, &context);
        let deadline = Instant::now() + Duration::from_secs(3);
        while app.file_job.is_some() {
            assert!(Instant::now() < deadline);
            app.poll_files(&context);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(app.client.is_some(), "recovery must start successfully");
        let display = app.analysis_presentation(now).unwrap();
        assert_eq!(display.phase, "Restoring");
        assert_eq!(display.elapsed, Duration::from_secs(3));
        assert_eq!(display.step, Some((1, 1)));
        assert_eq!(display.known.unwrap().total, 2);
        assert_eq!(app.discovery_activity.as_ref().unwrap().started, start);
        app.stop_after_failure(false, &context);
        assert!(app.analysis_presentation(now).is_none());
        assert!(app.analysis_plan.is_none());
    }

    #[test]
    fn run_progress_saved_results_stay_idle_and_last_scan_settles_before_navigation() {
        let context = egui::Context::default();
        let start = Instant::now();
        let now = start + Duration::from_secs(3);
        let mut app = keyboard_app();
        let state = crate::discovery::Discovery::new(None, [0x1000], false);
        app.discovery_saved = Some(Arc::new(state.save()));
        app.saved_references = true;
        app.cached_functions = true;
        app.discovery_summary = Some("Saved discovery: partial coverage".into());
        assert!(app.analysis_presentation(now).is_none());
        for (strings, step) in [(true, AnalysisStep::Strings), (false, AnalysisStep::Crypto)] {
            app.analysis_options = AnalysisOptions {
                strings,
                crypto: !strings,
                functions: false,
            };
            app.start_auto_analysis_at(start);
            app.pump_analysis(&context);
            assert_eq!(app.analysis_plan.as_ref().unwrap().current, Some(step));
            app.pending = Some(run_pending(&app, Request::Graph { address: 0x1000 }, now));
            // Final analysis adoption may settle while foreground work is present.
            let (request, response) = if strings {
                (
                    app.string_request(),
                    Response::Strings {
                        strings: vec![],
                        truncated: false,
                    },
                )
            } else {
                (
                    Request::Crypto,
                    Response::Crypto {
                        matches: vec![],
                        truncated: false,
                    },
                )
            };
            app.receive(run_pending(&app, request, start), response, &context);
            assert!(app.analysis_plan.is_none());
            assert!(
                app.analysis_presentation(now).is_none(),
                "fresh standalone work retains its own 200 ms delay"
            );
            app.pending = None;
        }
    }

    #[test]
    fn run_progress_both_modes_keep_narrow_rows_and_warning_popup() {
        let start = Instant::now();
        let now = start + Duration::from_secs(3);
        for width in [1440.0, 1000.0, 520.0, 260.0] {
            let context = egui::Context::default();
            theme::install(&context);
            let mut app = run_progress_app(start);
            app.status = "Very long status ".repeat(100);
            status_frame(&context, &app, now, width, vec![]);
            let (_, known_rect) = status_frame(&context, &app, now, width, vec![]);
            let (sender, receiver) = mpsc::sync_channel(1);
            app.discovery_job = Some(receiver);
            let (output, activity_rect) = status_frame(&context, &app, now, width, vec![]);
            assert_eq!(known_rect, activity_rect);
            assert!(activity_rect.height() <= theme::ROW_HEIGHT + 8.0);
            for shape in &output.shapes {
                if let egui::epaint::Shape::Text(text) = &shape.shape {
                    assert_eq!(text.galley.rows.len(), 1);
                }
            }
            let position = text_position(&output, "    1", 0) + egui::vec2(8.0, 5.0);
            status_frame(&context, &app, now, width, pointer_events(position));
            let (output, _) = status_frame(&context, &app, now, width, vec![]);
            assert!(
                rendered_text(&output)
                    .iter()
                    .any(|text| text.contains("partial coverage"))
            );
            drop(sender);
        }
    }

    #[test]
    fn run_progress_hover_explains_counts_in_both_modes() {
        let start = Instant::now();
        let now = start + Duration::from_secs(3);
        let context = egui::Context::default();
        theme::install(&context);
        context.style_mut_of(egui::Theme::Dark, |style| {
            style.interaction.tooltip_delay = 0.0
        });
        let mut app = run_progress_app(start);
        status_frame(&context, &app, now, 1000.0, vec![]);
        for adopting in [false, true] {
            let (_sender, receiver) = mpsc::sync_channel(1);
            app.discovery_job = adopting.then_some(receiver);
            let (_, rect) = status_frame(&context, &app, now, 1000.0, vec![]);
            status_frame(
                &context,
                &app,
                now,
                1000.0,
                vec![egui::Event::PointerMoved(egui::pos2(
                    rect.right() - 40.0,
                    rect.center().y,
                ))],
            );
            let (output, _) = status_frame(&context, &app, now, 1000.0, vec![]);
            assert!(
                rendered_text(&output)
                    .iter()
                    .any(|text| text.contains("excludes in-flight work")
                        && text.contains("Total may grow"))
            );
        }
    }

    #[test]
    fn status_notes_filter_only_exact_legacy_text_without_changing_project_data() {
        let context = egui::Context::default();
        theme::install(&context);
        let now = Instant::now();
        let mut app = keyboard_app();
        let legacy = vec![
            "Prototype analysis: symbols and supported PE function metadata load immediately; deeper function discovery is explicit. Optimized C++/Rust types and source reconstruction are incomplete.".into(),
            "Function lists are capped at 262144 entries, 8 MiB of names, and 256 bytes per name in this prototype.".into(),
        ];
        app.info.as_mut().unwrap().warnings = legacy.clone();
        status_frame(&context, &app, now, 1000.0, vec![]);
        let (output, _) = status_frame(&context, &app, now, 1000.0, vec![]);
        assert!(
            !rendered_text(&output)
                .iter()
                .any(|text| text.starts_with("    "))
        );
        assert_eq!(app.info.as_ref().unwrap().warnings, legacy);

        let near_legacy = format!("{} Additional coverage warning.", legacy[1]);
        app.info.as_mut().unwrap().warnings.extend([
            crate::packing::UPX_PACKED_WARNING.into(),
            near_legacy.clone(),
        ]);
        let stored = app.info.as_ref().unwrap().warnings.clone();
        assert_eq!(
            app.status_notes().collect::<Vec<_>>(),
            [crate::packing::UPX_PACKED_WARNING, &near_legacy]
        );
        let (output, _) = status_frame(&context, &app, now, 1000.0, vec![]);
        let position = text_position(&output, "    2", 0) + egui::vec2(8.0, 5.0);
        status_frame(&context, &app, now, 1000.0, pointer_events(position));
        let (output, _) = status_frame(&context, &app, now, 1000.0, vec![]);
        let texts = rendered_text(&output);
        assert!(
            texts
                .iter()
                .any(|text| text == crate::packing::UPX_PACKED_WARNING)
        );
        assert!(texts.contains(&near_legacy));
        assert!(!texts.contains(&legacy[0]));
        assert!(!texts.contains(&legacy[1]));
        assert_eq!(app.info.as_ref().unwrap().warnings, stored);
    }

    #[test]
    fn status_bar_stays_one_row_with_long_multiline_text_and_partial_discovery() {
        for width in [1440.0, 1000.0, 520.0, 260.0] {
            let context = egui::Context::default();
            theme::install(&context);
            let now = Instant::now();
            let mut app = keyboard_app();
            app.status = format!("{}\nmore details", "Discovery batch committed ".repeat(100));
            app.discovery = Some(crate::discovery::Discovery::new(
                Some(0x1000),
                [0x1000],
                false,
            ));
            app.discovery_running = true;
            app.update_discovery_summary();
            app.pending = Some(Pending {
                id: 1,
                request: Request::SyncSignatures {
                    signatures: Vec::new(),
                    binary_sha256: String::new(),
                    context: String::new(),
                },
                started: now,
                selection: 0,
                revision: 0,
                byte_origin: (None, Tab::Listing),
                bytes: None,
                result: None,
            });
            status_frame(&context, &app, now, width, vec![]);
            let (output, idle_rect) = status_frame(
                &context,
                &app,
                now + Duration::from_millis(199),
                width,
                vec![],
            );
            assert!(
                !rendered_text(&output)
                    .iter()
                    .any(|text| text.contains("Applying function signatures"))
            );
            let (output, busy_rect) = status_frame(
                &context,
                &app,
                now + Duration::from_millis(200),
                width,
                vec![],
            );
            assert!(
                rendered_text(&output)
                    .iter()
                    .any(|text| text.contains("Applying function signatures"))
            );
            assert_eq!(idle_rect, busy_rect);
            assert!(
                busy_rect.height() <= theme::ROW_HEIGHT + 8.0,
                "{busy_rect:?}"
            );
            assert!(rendered_text(&output).iter().any(|text| text == "    1"));
            for shape in &output.shapes {
                if let egui::epaint::Shape::Text(text) = &shape.shape {
                    assert_eq!(text.galley.rows.len(), 1, "{:?}", text.galley.text());
                    assert!(
                        text.pos.y >= busy_rect.top()
                            && text.pos.y + text.galley.size().y <= busy_rect.bottom()
                    );
                    assert!(shape.clip_rect.left() >= 0.0 && shape.clip_rect.right() <= width);
                }
            }
            // Saved partial coverage continues to show an indicator after reopen.
            app.discovery_saved = app.discovery.take().map(|state| Arc::new(state.save()));
            assert_eq!(app.status_notes().count(), 1);
        }
    }

    #[test]
    fn status_bar_prints_the_location_file_offset_as_a_go_query() {
        for scale in [1.0, 1.25] {
            let context = egui::Context::default();
            theme::install(&context);
            context.set_pixels_per_point(scale);
            let now = Instant::now();
            let mut app = file_app();
            let token = |app: &DesktopApp, width| {
                let (output, rect) = status_frame(&context, app, now, width, vec![]);
                assert!(rect.height() <= theme::ROW_HEIGHT + 8.0, "{rect:?}");
                for shape in &output.shapes {
                    if let egui::epaint::Shape::Text(text) = &shape.shape {
                        assert_eq!(text.galley.rows.len(), 1, "{:?}", text.galley.text());
                    }
                }
                let tokens: Vec<_> = rendered_text(&output)
                    .into_iter()
                    .filter(|text| text.starts_with("file("))
                    .collect();
                assert!(tokens.len() <= 1, "{tokens:?}");
                tokens.into_iter().next()
            };
            app.tab = Tab::Listing;
            app.selected = Some(0x1004);
            assert_eq!(token(&app, 1100.0).as_deref(), Some("file(0x404)"));
            // Hidden with the identity on narrow bars.
            assert_eq!(token(&app, 520.0), None);
            // The Hex selection, not the code selection, while Hex is shown.
            app.go_to("8004", &context).unwrap();
            app.selected = Some(0x1004);
            assert_eq!(app.tab, Tab::Hex);
            assert_eq!(token(&app, 1100.0).as_deref(), Some("file(0x2704)"));
            app.tab = Tab::Listing;
            assert_eq!(token(&app, 1100.0).as_deref(), Some("file(0x404)"));
            // Zero-fill, unmapped and empty selections have no offset.
            for selected in [Some(0x8020), Some(0x9000), Some(0x7000), None] {
                app.selected = selected;
                assert_eq!(token(&app, 1100.0), None, "{selected:?}");
            }
            // The token is what Go accepts.
            app.selected = Some(0x31ff);
            let query = token(&app, 1100.0).unwrap();
            assert_eq!(app.resolve_location(&query), Ok(0x31ff));
        }
    }

    #[test]
    fn analysis_activity_stays_bottom_right_and_disappears_on_cancel() {
        let context = egui::Context::default();
        theme::install(&context);
        let mut app = DesktopApp::empty(None);
        app.pending = Some(Pending {
            result: None,
            id: 1,
            request: Request::Decompile { address: 0x1000 },
            started: Instant::now() - Duration::from_secs(2),
            selection: 0,
            revision: 0,
            byte_origin: (None, Tab::Listing),
            bytes: None,
        });
        let frame = |app: &mut DesktopApp| {
            let mut output = context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1000.0, 640.0),
                    )),
                    ..Default::default()
                },
                |ui| app.draw(ui),
            );
            output.textures_delta.clear();
            output
        };
        // Settle panel sizing before checking placement at the minimum window size.
        frame(&mut app);
        let output = frame(&mut app);
        let position = text_position(&output, "Decompiling ·", 0);
        assert!(position.x > 650.0 && position.x < 1000.0, "{position:?}");
        assert!(position.y > 600.0 && position.y < 640.0, "{position:?}");
        app.stop_worker();
        let output = frame(&mut app);
        assert!(!output.shapes.iter().any(|shape| matches!(&shape.shape,
            egui::epaint::Shape::Text(text) if text.galley.text().contains("Decompiling ·"))));
    }

    #[test]
    fn analyze_prompt_queues_the_checked_analyses_and_skips_discovery_for_packed_images() {
        let context = egui::Context::default();
        theme::install(&context);
        let frame = |app: &mut DesktopApp, events| {
            let mut output = context.run_ui(
                egui::RawInput {
                    events,
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1200.0, 800.0),
                    )),
                    ..Default::default()
                },
                |ui| app.draw(ui),
            );
            output.textures_delta.clear();
            output
        };
        let click = |output: &egui::FullOutput, label: &str| {
            output
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::epaint::Shape::Text(text) if text.galley.text() == label => {
                        Some(text.pos + text.galley.rect.center().to_vec2())
                    }
                    _ => None,
                })
                .map(pointer_events)
                .expect("rendered dialog control")
        };
        for packed in [false, true] {
            let mut app = keyboard_app();
            if packed {
                app.info
                    .as_mut()
                    .unwrap()
                    .warnings
                    .push(crate::packing::UPX_PACKED_WARNING.into());
            }
            app.analyze_prompt = Some(AnalyzePrompt {
                generation: app.generation,
                first_open: true,
            });
            frame(&mut app, Vec::new());
            let output = frame(&mut app, Vec::new());
            let events = click(&output, "FindCrypt constants");
            frame(&mut app, events);
            let output = frame(&mut app, Vec::new());
            let events = click(&output, "Analyze");
            frame(&mut app, events);
            assert!(app.analyze_prompt.is_none());
            // Without a worker the first scan is marked current but sends nothing.
            let plan = app.analysis_plan.as_ref().expect("analysis plan");
            assert_eq!(plan.current, Some(AnalysisStep::Strings));
            let expected = if packed {
                vec![AnalysisStep::Crypto]
            } else {
                vec![AnalysisStep::Crypto, AnalysisStep::Functions]
            };
            assert_eq!(Vec::from(plan.steps.clone()), expected);
        }
        let mut app = keyboard_app();
        app.analyze_prompt = Some(AnalyzePrompt {
            generation: app.generation,
            first_open: true,
        });
        frame(&mut app, Vec::new());
        frame(&mut app, pointer_events(egui::pos2(1100.0, 700.0)));
        let output = frame(&mut app, Vec::new());
        assert!(
            app.analyze_prompt.is_some(),
            "backdrop clicks keep the prompt"
        );
        let events = click(&output, "Not now");
        frame(&mut app, events);
        assert!(app.analyze_prompt.is_none() && app.analysis_plan.is_none());
    }

    #[test]
    fn auto_analysis_waits_for_idle_requeues_preempted_scans_and_keeps_the_tab() {
        let context = egui::Context::default();
        let mut app = keyboard_app();
        let pending = |app: &DesktopApp, request| Pending {
            id: 1,
            request,
            started: Instant::now(),
            selection: app.selection_generation,
            revision: app.revision,
            byte_origin: (app.selected, app.tab),
            bytes: None,
            result: None,
        };
        app.start_auto_analysis();
        app.pending = Some(pending(&app, Request::Graph { address: 0x1000 }));
        app.pump_analysis(&context);
        assert_eq!(app.analysis_plan.as_ref().unwrap().current, None);
        app.pending = None;
        app.pump_analysis(&context);
        assert_eq!(
            app.analysis_plan.as_ref().unwrap().current,
            Some(AnalysisStep::Strings)
        );
        // Navigating restarts the busy worker; the interrupted scan runs again later.
        app.pending = Some(pending(&app, app.string_request()));
        app.navigate(0x1040, true, &context);
        let plan = app.analysis_plan.as_ref().unwrap();
        assert_eq!(plan.current, None);
        assert_eq!(
            Vec::from(plan.steps.clone()),
            [AnalysisStep::Strings, AnalysisStep::Functions]
        );
        app.pending = None;
        app.pump_analysis(&context);
        app.receive(
            pending(&app, app.string_request()),
            Response::Strings {
                strings: Vec::new(),
                truncated: false,
            },
            &context,
        );
        assert!(app.strings_scanned);
        assert!(app.tab == Tab::Listing);
        app.pump_analysis(&context);
        assert_eq!(
            app.analysis_plan.as_ref().unwrap().current,
            Some(AnalysisStep::Functions)
        );
        while app.discovery_job.is_some() {
            app.poll_discovery(&context);
        }
        app.pump_analysis(&context);
        assert!(app.analysis_plan.is_none());
        assert_eq!(app.status, "Auto analysis finished");
    }

    #[test]
    fn worker_restart_replays_only_missing_or_renamed_inventory_entries() {
        let function = |address, name: &str| FunctionInfo {
            address,
            name: name.into(),
        };
        let long = format!("{}é", "x".repeat(MAX_FUNCTION_NAME_BYTES - 1));
        let worker = [
            function(0x1000, "entry"),
            function(0x1040, "next"),
            function(0x1060, inventory_name(&long)),
        ];
        let desired = [
            function(0x1000, "entry"),
            function(0x1040, "renamed"),
            function(0x1060, &long),
            function(0x1080, "FUN_00001080"),
        ];
        assert_eq!(
            replay_addresses(&worker, &desired),
            [0x1040, 0x1080],
            "Unchanged and already-truncated labels need no replay request"
        );
    }

    #[test]
    fn byte_reads_queued_during_discovery_keep_the_original_selection_binding() {
        let context = egui::Context::default();
        let mut app = keyboard_app();
        let binding = DiscoveryBinding {
            generation: app.generation,
            epoch: 1,
            revision: app.revision,
            batch: 1,
        };
        app.pending = Some(Pending {
            result: None,
            id: 7,
            request: Request::DiscoverBatch {
                binding,
                inventory_base: None,
                seeds: vec![0x1000],
                patterns: None,
            },
            started: Instant::now(),
            selection: app.selection_generation,
            revision: app.revision,
            byte_origin: (app.selected, app.tab),
            bytes: None,
        });
        app.request(
            Request::Bytes {
                address: 0x1000,
                length: 4,
            },
            &context,
        );
        let (request, origin) = app.discovery_bytes.take().unwrap();
        app.selection_generation += 1;
        app.pending = None;
        app.schedule_open_follow(request.into(), origin);
        assert!(
            app.pending.is_none(),
            "A stale queued read must not be rebound to the new selection"
        );
        assert!(app.queue.is_empty());
    }

    #[test]
    fn navigation_between_batches_keeps_and_adopts_program_wide_results() {
        let context = egui::Context::default();
        let mut app = keyboard_app();
        app.worker_epoch = 3;
        app.discovery_running = true;
        let info = app.info.as_ref().unwrap();
        let mut state = crate::discovery::Discovery::new(
            Some(info.entry),
            info.functions.iter().map(|f| f.address),
            false,
        );
        let request = state
            .begin(app.generation, app.worker_epoch, app.revision)
            .unwrap();
        let Request::DiscoverBatch { binding, seeds, .. } = &request else {
            panic!()
        };
        let batch = DiscoveryBatch {
            binding: *binding,
            inventory: InventoryChange::Replace {
                revision: 1,
                functions: info.functions.clone(),
            },
            truncated: false,
            patterns: None,
            outcomes: seeds
                .iter()
                .map(|&address| DiscoveryOutcome {
                    address,
                    status: DiscoveryStatus::Done,
                })
                .collect(),
            analysis: CallAnalysis {
                functions_examined: seeds.len(),
                decode_attempts: seeds.len(),
                references: vec![CallReference {
                    caller: 0x1000,
                    address: 0x1000,
                    target: 0x1040,
                }],
                ..Default::default()
            },
            pointers: None,
            admissions: Vec::new(),
            recovery_records: 0,
        };
        app.discovery = Some(state);
        app.call_index = Some(Arc::new(crate::call_analysis::CallIndex::new(
            CallAnalysis::default(),
        )));
        app.pending = Some(Pending {
            result: None,
            id: 7,
            request,
            started: Instant::now(),
            selection: app.selection_generation,
            revision: app.revision,
            byte_origin: (app.selected, app.tab),
            bytes: None,
        });
        app.navigate(0x1040, true, &context);
        assert!(matches!(
            app.queue.front().map(|queued| &queued.request),
            Some(Request::Graph { address: 0x1040 })
        ));
        assert!(app.discovery_running);
        assert!(app.call_index.is_some());
        let pending = app.pending.take().unwrap();
        app.receive(pending, Response::DiscoveryBatch { batch }, &context);
        // Cancellation after a terminal reply keeps this completed batch even
        // if its background validation has not yet been adopted by the UI.
        app.stop_worker();
        let started = Instant::now();
        while app.discovery_job.is_some() {
            assert!(started.elapsed() < Duration::from_secs(5));
            app.poll_discovery(&context);
            std::thread::yield_now();
        }
        assert_eq!(app.discovery.as_ref().unwrap().batches, 1);
        assert_eq!(app.call_index.as_ref().unwrap().report.references.len(), 1);
        assert!(!app.discovery_running);
        assert!(
            app.discovery_summary
                .as_ref()
                .unwrap()
                .contains("2 examined")
        );
    }

    #[test]
    fn progress_is_request_bound_nonterminal_and_does_not_extend_deadlines() {
        let context = egui::Context::default();
        let mut app = keyboard_app();
        let started = Instant::now() - Duration::from_secs(3);
        app.pending = Some(Pending {
            result: None,
            id: 7,
            request: Request::Discover,
            started,
            selection: app.selection_generation,
            revision: app.revision,
            byte_origin: (app.selected, app.tab),
            bytes: None,
        });
        for stage in [
            AnalysisStage::Seeds,
            AnalysisStage::Calls,
            AnalysisStage::Publish,
        ] {
            app.receive_worker_reply(
                WorkerResponse {
                    id: 7,
                    response: Response::Progress {
                        progress: AnalysisProgress {
                            stage,
                            functions_examined: 0,
                            decode_attempts: 0,
                        },
                    },
                },
                &context,
            );
            assert_eq!(app.pending.as_ref().unwrap().started, started);
            assert!(app.call_index.is_none());
        }
        app.receive_worker_reply(
            WorkerResponse {
                id: 7,
                response: Response::Functions {
                    functions: app.info.as_ref().unwrap().functions.clone(),
                    truncated: false,
                    analysis: CallAnalysis::default(),
                },
            },
            &context,
        );
        assert!(app.pending.is_none());
        assert!(app.call_index.is_some());
        assert!(app.analysis_progress.is_none());
        app.clear_binary();
        assert!(app.call_index.is_none());
    }

    #[test]
    fn invalid_progress_and_stale_analysis_cannot_replace_reference_evidence() {
        let context = egui::Context::default();
        let mut app = keyboard_app();
        app.pending = Some(Pending {
            result: None,
            id: 7,
            request: Request::Discover,
            started: Instant::now(),
            selection: 0,
            revision: 0,
            byte_origin: (None, Tab::Listing),
            bytes: None,
        });
        app.receive_worker_reply(
            WorkerResponse {
                id: 99,
                response: Response::Progress {
                    progress: AnalysisProgress {
                        stage: AnalysisStage::Seeds,
                        functions_examined: 0,
                        decode_attempts: 0,
                    },
                },
            },
            &context,
        );
        assert!(app.pending.is_none());
        assert!(app.status.contains("unexpected request ID"));
        app.pending = Some(Pending {
            result: None,
            id: 7,
            request: Request::Discover,
            started: Instant::now(),
            selection: 0,
            revision: 0,
            byte_origin: (None, Tab::Listing),
            bytes: None,
        });
        app.receive_worker_reply(
            WorkerResponse {
                id: 7,
                response: Response::Progress {
                    progress: AnalysisProgress {
                        stage: AnalysisStage::Seeds,
                        functions_examined: MAX_ANALYSIS_FUNCTIONS + 1,
                        decode_attempts: 0,
                    },
                },
            },
            &context,
        );
        assert!(app.pending.is_none());
        assert!(app.status.contains("Invalid worker analysis progress"));
        let pending = Pending {
            id: 7,
            request: Request::Discover,
            started: Instant::now(),
            selection: 0,
            revision: 0,
            byte_origin: (None, Tab::Listing),
            bytes: None,
            result: None,
        };
        app.revision += 1;
        app.receive(
            pending,
            Response::Functions {
                functions: vec![],
                truncated: false,
                analysis: CallAnalysis::default(),
            },
            &context,
        );
        assert!(app.call_index.is_none());
        assert_eq!(app.info.as_ref().unwrap().functions.len(), 2);
    }

    #[test]
    fn reference_source_navigation_selects_once_and_explains_display_omissions() {
        let context = egui::Context::default();
        for pc in [0x1004, 0x104c] {
            let mut app = semantic_app();
            let view = app.view().unwrap().clone();
            app.auto_decompile = false;
            // From another function, the caller is loaded before selecting.
            app.navigate(0x1040, true, &context);
            app.navigate_reference(0x1000, pc, &context);
            assert!(app.semantic.mappings.is_empty());
            assert!(app.view().is_none());
            let pending = Pending {
                id: 1,
                request: Request::Graph { address: 0x1000 },
                started: Instant::now(),
                selection: app.selection_generation,
                revision: app.revision,
                byte_origin: (app.selected, app.tab),
                bytes: None,
                result: None,
            };
            app.receive(pending, Response::Graph { view }, &context);
            app.settle_graph();
            assert_eq!(app.selected, Some(pc));
            assert!(app.semantic.addresses.contains(&pc));
            assert_eq!(app.pending_listing_scroll, (pc == 0x1004).then_some(1));
            assert_eq!(app.undisplayed_call, (pc == 0x104c).then_some(pc));
            assert!(app.reference_focus.is_none());
            assert!(app.tab == Tab::Listing);

            // Within the displayed caller, selection is immediate.
            let mut app = semantic_app();
            app.navigate_reference(0x1000, pc, &context);
            assert_eq!(app.view().unwrap().address, 0x1000);
            assert_eq!(app.selected, Some(pc));
            assert_eq!(app.pending_listing_scroll, (pc == 0x1004).then_some(1));
            assert_eq!(app.undisplayed_call, (pc == 0x104c).then_some(pc));
            assert!(app.reference_focus.is_none() && app.queue.is_empty());
        }
    }

    #[test]
    fn reference_history_records_exact_source_instructions_and_owners() {
        let context = egui::Context::default();
        let mut app = semantic_app();
        let caller = app.view().unwrap().clone();
        app.auto_decompile = false;
        app.select_instruction(0x1008);
        // A callsite in another function is recorded as its exact instruction.
        app.navigate_reference(0x1040, 0x1044, &context);
        assert_eq!(
            app.history
                .iter()
                .map(|place| place.address())
                .collect::<Vec<_>>(),
            [0x1008, 0x1044]
        );
        assert_eq!(app.reference_focus, Some((0x1040, 0x1044)));
        assert_eq!(app.comment_owners.get(&0x1044), Some(&0x1040));
        assert_eq!(app.comment_owners.get(&0x1008), Some(&0x1000));
        // Back returns to the departure instruction inside its own owner.
        app.history_step(false, &context);
        assert_eq!(app.history_index, 0);
        assert_eq!(app.reference_focus, Some((0x1000, 0x1008)));
        app.receive(
            Pending {
                id: 1,
                request: Request::Graph { address: 0x1000 },
                started: Instant::now(),
                selection: app.selection_generation,
                revision: app.revision,
                byte_origin: (app.selected, app.tab),
                bytes: None,
                result: None,
            },
            Response::Graph { view: caller },
            &context,
        );
        app.settle_graph();
        assert_eq!(app.selected, Some(0x1008));
        // Forward reopens the recorded owner, not a guessed function at the PC.
        app.history_step(true, &context);
        assert_eq!(app.reference_focus, Some((0x1040, 0x1044)));
        assert_eq!(
            app.history
                .iter()
                .map(|place| place.address())
                .collect::<Vec<_>>(),
            [0x1008, 0x1044]
        );
    }

    /// No worker process is needed to exercise delivery order. A pending
    /// function request holds the real GUI queue while tests deliver byte replies.
    fn hex_app() -> DesktopApp {
        let mut app = semantic_app();
        app.info.as_mut().unwrap().sections = vec![
            SectionInfo {
                arm_mode: None,
                name: ".text".into(),
                address: 0x1000,
                size: 0x2200,
                file_offset: 0,
                file_size: 0x2200,
                executable: true,
            },
            SectionInfo {
                arm_mode: None,
                name: ".data".into(),
                address: 0x8000,
                size: 0x100,
                file_offset: 0x2200,
                file_size: 32,
                executable: false,
            },
        ];
        app.info.as_mut().unwrap().file_len = 0x2220;
        app.pending = Some(Pending {
            result: None,
            id: 99,
            request: Request::Graph { address: 0x1000 },
            started: Instant::now(),
            selection: app.selection_generation,
            revision: app.revision,
            byte_origin: (app.selected, app.tab),
            bytes: None,
        });
        app
    }

    fn deferred_bytes(app: &mut DesktopApp) -> Pending {
        let (request, origin) = app.discovery_bytes.take().expect("deferred byte action");
        Pending {
            result: None,
            id: 100,
            request,
            started: Instant::now(),
            selection: origin.selection,
            revision: origin.revision,
            byte_origin: origin.byte_origin,
            bytes: origin.bytes,
        }
    }

    fn data_page(value: u8) -> Vec<u8> {
        let mut bytes = vec![0; 0x100];
        bytes[..32].fill(value);
        bytes
    }

    fn byte_payload(pending: &Pending, value: u8) -> Response {
        let Request::Bytes { address, length } = pending.request else {
            panic!("byte request")
        };
        Response::Bytes {
            address,
            bytes: if address == 0x8000 && length == 0x100 {
                data_page(value)
            } else {
                vec![value; length]
            },
        }
    }

    fn assert_decoder_source(app: &mut DesktopApp, address: u64, bytes: &[u8]) {
        let context = egui::Context::default();
        theme::install(&context);
        let mut output = context.run_ui(egui::RawInput::default(), |ui| {
            let _ = app.decoder.show(ui);
        });
        output.textures_delta.clear();
        let text = rendered_text(&output);
        assert!(
            text.iter()
                .any(|text| text == &format!("Source: {address:#x}, {} bytes", bytes.len())),
            "{text:?}"
        );
        assert!(text.iter().any(|text| text == &hex(bytes)), "{text:?}");
    }

    #[test]
    fn hex_section_and_decode_actions_preserve_function_context_and_project_state() {
        let context = egui::Context::default();
        let mut app = hex_app();
        app.semantic.select_instruction(0x1004);
        app.history = vec![0x1040, 0x1000]
            .into_iter()
            .map(crate::linkage_ui::Place::Code)
            .collect();
        app.history_index = 1;
        let selected = app.selected;
        let address_field = app.address.clone();
        let selection = app.selection_generation;
        let revision = app.revision;
        let history = app.history.clone();
        let code = app.decompiled().to_owned();
        let mappings = serde_json::to_string(app.semantic.mappings.as_ref()).unwrap();
        let semantic_addresses = app.semantic.addresses.clone();
        let view = serde_json::to_string(&app.view()).unwrap();
        let listing = serde_json::to_string(&app.listing().iter().collect::<Vec<_>>()).unwrap();
        let dirty = app.dirty();
        app.open_hex_section(1, &context);
        assert!(app.tab == Tab::Hex);
        let pending = deferred_bytes(&mut app);
        assert!(matches!(
            pending.request,
            Request::Bytes {
                address: 0x8000,
                length: 0x100
            }
        ));
        let response = byte_payload(&pending, 0x41);
        app.receive(pending, response, &context);
        assert_eq!(
            app.hex.loaded_page(),
            Some((0x8000, data_page(0x41).as_slice()))
        );
        assert!(app.tab == Tab::Hex);
        app.handle_hex_action(
            HexAction::Decode {
                address: 0x8002,
                bytes: vec![0x41; 3],
            },
            &context,
        );
        assert!(app.tab == Tab::Decode);
        assert_decoder_source(&mut app, 0x8002, &[0x41; 3]);
        assert_eq!(app.selected, selected);
        assert_eq!(app.address, address_field);
        assert_eq!(app.selection_generation, selection);
        assert_eq!(app.revision, revision);
        assert_eq!(app.history, history);
        assert_eq!(app.history_index, 1);
        assert_eq!(app.decompiled(), code);
        assert_eq!(
            serde_json::to_string(app.semantic.mappings.as_ref()).unwrap(),
            mappings
        );
        assert_eq!(app.semantic.addresses, semantic_addresses);
        assert_eq!(serde_json::to_string(&app.view()).unwrap(), view);
        assert_eq!(
            serde_json::to_string(&app.listing().iter().collect::<Vec<_>>()).unwrap(),
            listing
        );
        assert_eq!(app.dirty(), dirty);
        assert!(app.canvas.is_some());
        assert!(app.code.is_some());
    }

    #[test]
    fn hex_destination_never_depends_on_the_tab_active_when_bytes_arrive() {
        let context = egui::Context::default();
        let mut app = hex_app();
        app.decode_loaded_bytes(0x1010, vec![0xde, 0xad]);
        app.open_hex_section(1, &context);
        let pending = deferred_bytes(&mut app);
        app.tab = Tab::Strings;
        let response = byte_payload(&pending, 0x42);
        app.receive(pending, response, &context);
        assert!(app.tab == Tab::Strings);
        assert_eq!(
            app.hex.loaded_page(),
            Some((0x8000, data_page(0x42).as_slice()))
        );
        assert_decoder_source(&mut app, 0x1010, &[0xde, 0xad]);

        // A normal Request::Bytes still means Decode, even while Hex is visible.
        app.tab = Tab::Hex;
        app.request(
            Request::Bytes {
                address: 0x1000,
                length: 2,
            },
            &context,
        );
        let pending = deferred_bytes(&mut app);
        let response = byte_payload(&pending, 0x43);
        app.receive(pending, response, &context);
        assert!(app.tab == Tab::Decode);
        assert_decoder_source(&mut app, 0x1000, &[0x43; 2]);
        assert_eq!(
            app.hex.loaded_page(),
            Some((0x8000, data_page(0x42).as_slice()))
        );
    }

    #[test]
    fn stale_hex_page_and_its_late_error_cannot_replace_a_newer_page() {
        let context = egui::Context::default();
        for error in [false, true] {
            for completed in [false, true] {
                let mut app = hex_app();
                app.open_hex_section(0, &context);
                let old = deferred_bytes(&mut app);
                app.open_hex_section(1, &context);
                let mut new = Some(deferred_bytes(&mut app));
                if completed {
                    let pending = new.take().unwrap();
                    let response = byte_payload(&pending, 0x42);
                    app.receive(pending, response, &context);
                } else {
                    app.status = "new page pending".into();
                }
                app.tab = Tab::References;
                let response = if error {
                    Response::Error {
                        message: "old page failed".into(),
                    }
                } else {
                    byte_payload(&old, 0x41)
                };
                app.receive(old, response, &context);
                assert!(app.tab == Tab::References);
                assert_eq!(
                    app.pending.as_ref().unwrap().id,
                    99,
                    "late errors must not stop the worker"
                );
                if let Some(pending) = new {
                    assert!(
                        app.hex.is_loading(),
                        "an old error must not cancel the new pending page"
                    );
                    assert_eq!(app.status, "new page pending");
                    let response = byte_payload(&pending, 0x42);
                    app.receive(pending, response, &context);
                }
                assert_eq!(
                    app.hex.loaded_page(),
                    Some((0x8000, data_page(0x42).as_slice()))
                );
                assert_eq!(app.status, "Hex page loaded");
                assert!(app.tab == Tab::References);
            }
        }
    }

    #[test]
    fn a_hex_copy_and_an_instruction_copy_both_supersede_old_decoder_reads() {
        let context = egui::Context::default();
        for from_hex in [false, true] {
            let mut app = hex_app();
            app.request(
                Request::Bytes {
                    address: 0x1000,
                    length: 4,
                },
                &context,
            );
            let old = deferred_bytes(&mut app);
            if from_hex {
                app.open_hex_section(1, &context);
                let page = deferred_bytes(&mut app);
                let response = byte_payload(&page, 0x55);
                app.receive(page, response, &context);
                app.handle_hex_action(
                    HexAction::Decode {
                        address: 0x8000,
                        bytes: vec![0x55; 2],
                    },
                    &context,
                );
            } else {
                app.decode_loaded_bytes(0x1004, vec![0x55; 2]);
            }
            let copied = if from_hex { 0x8000 } else { 0x1004 };
            let intent = app.byte_intent;
            let response = byte_payload(&old, 0x11);
            app.receive(old, response, &context);
            assert_decoder_source(&mut app, copied, &[0x55; 2]);
            assert!(app.tab == Tab::Decode);
            assert_eq!(app.byte_intent, intent);
            assert_eq!(app.pending.as_ref().unwrap().id, 99);
        }
    }

    #[test]
    fn byte_context_changes_reject_pages_decoder_payloads_and_late_errors() {
        let context = egui::Context::default();
        for page in [false, true] {
            for changed in 0..4 {
                for error in [false, true] {
                    let mut app = hex_app();
                    app.decode_loaded_bytes(0x1010, vec![0xaa, 0xbb]);
                    if page {
                        app.open_hex_section(1, &context);
                    } else {
                        app.request(
                            Request::Bytes {
                                address: 0x1000,
                                length: 2,
                            },
                            &context,
                        );
                    }
                    let pending = deferred_bytes(&mut app);
                    match changed {
                        0 => {
                            app.generation += 1;
                            app.clear_views();
                        }
                        1 => app.selection_generation += 1,
                        2 => app.revision += 1,
                        3 => app.selected = Some(0x1008),
                        _ => unreachable!(),
                    }
                    app.tab = Tab::References;
                    app.status = "new context".into();
                    let response = if error {
                        Response::Error {
                            message: "old context failed".into(),
                        }
                    } else {
                        byte_payload(&pending, 0x11)
                    };
                    app.receive(pending, response, &context);
                    assert!(app.hex.loaded_page().is_none());
                    assert!(!app.hex.is_loading(), "a stale current page needs Retry");
                    assert!(app.tab == Tab::References);
                    assert_eq!(app.status, "new context");
                    assert_eq!(app.pending.as_ref().unwrap().id, 99);
                    if changed != 0 {
                        assert_decoder_source(&mut app, 0x1010, &[0xaa, 0xbb]);
                    }
                }
            }
        }
    }

    fn retry_hex_page(app: &mut DesktopApp, context: &egui::Context) {
        let frame = |app: &mut DesktopApp, events| {
            let mut output = context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1000.0, 720.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ui| app.main_panel(ui),
            );
            output.textures_delta.clear();
            output
        };
        let _ = frame(app, vec![]);
        let output = frame(app, vec![]);
        let point = output
            .shapes
            .iter()
            .find_map(|shape| {
                if let egui::epaint::Shape::Text(text) = &shape.shape
                    && text.galley.text() == "Retry"
                {
                    Some(text.pos + text.galley.size() * 0.5)
                } else {
                    None
                }
            })
            .expect("failed pages expose an explicit Retry button");
        let _ = frame(app, pointer_events(point));
    }

    #[test]
    fn short_page_and_byte_errors_require_an_explicit_retry_without_stopping_analysis() {
        let context = egui::Context::default();
        theme::install(&context);
        for error in [false, true] {
            let mut app = hex_app();
            app.open_hex_section(1, &context);
            let pending = deferred_bytes(&mut app);
            let response = if error {
                Response::Error {
                    message: "page unavailable".into(),
                }
            } else {
                Response::Bytes {
                    address: 0x8000,
                    bytes: vec![1; 0xff],
                }
            };
            app.receive(pending, response, &context);
            assert!(
                app.hex.loaded_page().is_none(),
                "a short page must never be padded or adopted"
            );
            assert!(!app.hex.is_loading());
            assert_eq!(app.pending.as_ref().unwrap().id, 99);
            let intent = app.byte_intent;
            for _ in 0..3 {
                let mut output = context.run_ui(egui::RawInput::default(), |ui| app.main_panel(ui));
                output.textures_delta.clear();
                assert!(
                    app.discovery_bytes.is_none(),
                    "painting a failed page must not retry"
                );
            }
            assert_eq!(app.byte_intent, intent);
            retry_hex_page(&mut app, &context);
            let retry = deferred_bytes(&mut app);
            let response = byte_payload(&retry, 0x33);
            app.receive(retry, response, &context);
            assert_eq!(
                app.hex.loaded_page(),
                Some((0x8000, data_page(0x33).as_slice()))
            );
        }
    }

    #[test]
    fn cancelling_a_page_drops_queued_bytes_and_retry_gets_a_fresh_intent() {
        let context = egui::Context::default();
        theme::install(&context);
        let mut app = hex_app();
        app.open_hex_section(1, &context);
        let old = deferred_bytes(&mut app);
        let old_intent = app.byte_intent;
        app.stop_worker();
        assert!(!app.hex.is_loading());
        assert!(app.discovery_bytes.is_none());
        for _ in 0..3 {
            let mut output = context.run_ui(egui::RawInput::default(), |ui| app.main_panel(ui));
            output.textures_delta.clear();
        }
        assert!(app.discovery_bytes.is_none());
        // Hold a replacement worker operation while the explicit retry queues.
        app.pending = hex_app().pending;
        retry_hex_page(&mut app, &context);
        assert!(app.byte_intent > old_intent);
        let retry = deferred_bytes(&mut app);
        let response = byte_payload(&old, 0x11);
        app.receive(old, response, &context);
        assert!(
            app.hex.is_loading(),
            "cancelled delivery cannot finish the retry"
        );
        let response = byte_payload(&retry, 0x66);
        app.receive(retry, response, &context);
        assert_eq!(
            app.hex.loaded_page(),
            Some((0x8000, data_page(0x66).as_slice()))
        );
    }

    #[test]
    fn busy_worker_page_clicks_coalesce_without_reopening_and_keep_the_original_origin() {
        let context = egui::Context::default();
        for request in [
            Request::Graph { address: 0x1000 },
            Request::Decompile { address: 0x1000 },
            Request::Strings,
            Request::Crypto,
            Request::Rename {
                address: 0x1000,
                name: "entry".into(),
            },
            Request::Bytes {
                address: 0x1000,
                length: 2,
            },
        ] {
            let mut app = hex_app();
            app.pending.as_mut().unwrap().request = request;
            app.worker_epoch = 17;
            app.queue
                .push_back(Request::Decompile { address: 0x1000 }.into());
            let selection = app.selection_generation;
            let revision = app.revision;
            let selected = app.selected;
            app.open_hex_section(0, &context);
            let old_intent = app.byte_intent;
            app.open_hex_section(1, &context);
            let (request, origin) = app.discovery_bytes.as_ref().unwrap();
            assert!(matches!(
                request,
                Request::Bytes {
                    address: 0x8000,
                    length: 0x100
                }
            ));
            assert!(origin.bytes.unwrap().intent > old_intent);
            assert!(matches!(
                origin.bytes.unwrap().destination,
                ByteDestination::HexPage { .. }
            ));
            assert_eq!(origin.selection, selection);
            assert_eq!(origin.revision, revision);
            assert_eq!(origin.byte_origin.0, selected);
            assert!(origin.byte_origin.1 == Tab::Hex);
            assert_eq!(app.pending.as_ref().unwrap().id, 99);
            assert_eq!(app.worker_epoch, 17);
            assert!(app.opening.is_none());
            assert_eq!(app.queue.len(), 1);
            app.tab = Tab::Crypto;
            let (request, origin) = app.discovery_bytes.take().unwrap();
            app.selection_generation += 1;
            app.pending = None;
            app.schedule_open_follow(request.into(), origin);
            assert!(app.pending.is_none());
            assert!(!app.hex.is_loading());
            assert!(app.tab == Tab::Crypto);
        }
    }

    #[test]
    fn opening_and_adoption_defer_bytes_without_replacing_function_followups() {
        let context = egui::Context::default();
        for opening in [false, true] {
            let mut app = hex_app();
            if opening {
                app.opening = Some(Opening {
                    inspected: None,
                    path: PathBuf::from("retained-image"),
                    preserve: true,
                    follow: Some(Request::Decompile { address: 0x1000 }.into()),
                    revision: app.revision,
                    follow_origin: app.request_origin(),
                });
            } else {
                app.pending = None;
                app.discovery_job = Some(mpsc::sync_channel(1).1);
            }
            app.open_hex_section(0, &context);
            app.open_hex_section(1, &context);
            assert!(matches!(
                app.discovery_bytes,
                Some((
                    Request::Bytes {
                        address: 0x8000,
                        length: 0x100
                    },
                    _
                ))
            ));
            if opening {
                assert!(matches!(
                    app.opening
                        .as_ref()
                        .unwrap()
                        .follow
                        .as_ref()
                        .map(|follow| &follow.request),
                    Some(&Request::Decompile { address: 0x1000 })
                ));
            } else {
                assert!(app.discovery_job.is_some());
                assert!(app.opening.is_none());
            }
        }

        // A navigation action arriving during a byte-triggered reopen moves the
        // original byte consumer into the same deferred slot rather than losing it.
        let mut app = hex_app();
        app.open_hex_section(1, &context);
        let (read, origin) = app.discovery_bytes.take().unwrap();
        app.opening = Some(Opening {
            inspected: None,
            path: PathBuf::from("retained-image"),
            preserve: true,
            follow: Some(read.into()),
            revision: app.revision,
            follow_origin: origin,
        });
        app.request(Request::Decompile { address: 0x1000 }, &context);
        let (read, deferred) = app.discovery_bytes.as_ref().unwrap();
        assert!(matches!(
            read,
            Request::Bytes {
                address: 0x8000,
                length: 0x100
            }
        ));
        assert_eq!(deferred.bytes.unwrap().intent, origin.bytes.unwrap().intent);
        assert_eq!(deferred.selection, origin.selection);
        assert_eq!(deferred.revision, origin.revision);
        assert!(deferred.byte_origin.1 == origin.byte_origin.1);
    }

    #[test]
    fn invalid_byte_ranges_do_not_interrupt_a_busy_worker_or_enter_the_queue() {
        let context = egui::Context::default();
        let mut app = hex_app();
        for (address, length) in [(0x1000, 0), (0x1000, MAX_BYTE_READ + 1), (u64::MAX, 2)] {
            app.request(Request::Bytes { address, length }, &context);
            assert!(app.discovery_bytes.is_none());
            assert!(app.opening.is_none());
            assert_eq!(app.pending.as_ref().unwrap().id, 99);
            assert!(app.status.contains("Invalid byte read range"));
        }
    }

    #[test]
    fn malformed_stale_bytes_and_wrong_request_ids_still_stop_the_worker() {
        let context = egui::Context::default();
        for malformed in 0..3 {
            let mut app = hex_app();
            app.open_hex_section(1, &context);
            let old = deferred_bytes(&mut app);
            app.decode_loaded_bytes(0x1000, vec![0x90]);
            let response = match malformed {
                0 => Response::Bytes {
                    address: 0x8001,
                    bytes: vec![0; 0x100],
                },
                1 => Response::Bytes {
                    address: 0x8000,
                    bytes: vec![0; 0x101],
                },
                _ => Response::Crypto {
                    matches: vec![],
                    truncated: false,
                },
            };
            app.receive(old, response, &context);
            assert!(
                app.pending.is_none(),
                "protocol violations remain fatal even for stale reads"
            );
            assert!(app.status.contains("worker stopped"));
            assert_decoder_source(&mut app, 0x1000, &[0x90]);
        }
        let mut app = hex_app();
        app.receive_worker_reply(
            WorkerResponse {
                id: 98,
                response: Response::Bytes {
                    address: 0x1000,
                    bytes: vec![0],
                },
            },
            &context,
        );
        assert!(app.pending.is_none());
        assert!(app.status.contains("unexpected request ID"));
    }

    #[test]
    fn hex_pages_survive_ordinary_tab_paints_and_never_request_on_idle_frames() {
        let context = egui::Context::default();
        theme::install(&context);
        let mut app = hex_app();
        app.open_hex_section(1, &context);
        let pending = deferred_bytes(&mut app);
        let response = byte_payload(&pending, 0x77);
        app.receive(pending, response, &context);
        app.pending = None;
        let intent = app.byte_intent;
        for tab in [
            Tab::Decode,
            Tab::Listing,
            Tab::Hex,
            Tab::References,
            Tab::Hex,
        ] {
            app.tab = tab;
            for _ in 0..3 {
                let mut output = context.run_ui(egui::RawInput::default(), |ui| app.main_panel(ui));
                output.textures_delta.clear();
                assert!(app.discovery_bytes.is_none());
                assert!(app.pending.is_none());
                assert!(app.opening.is_none());
            }
            assert_eq!(
                app.hex.loaded_page(),
                Some((0x8000, data_page(0x77).as_slice()))
            );
        }
        assert_eq!(app.byte_intent, intent);
        app.clear_views();
        assert!(app.hex.loaded_page().is_none());
        assert!(!app.hex.is_loading());
    }

    #[test]
    fn empty_desktop_and_all_tabs_render_without_a_worker() {
        let context = egui::Context::default();
        theme::install(&context);
        let mut app = DesktopApp::empty(None);
        assert!(app.tab == Tab::Listing);
        for tab in [
            Tab::Graph,
            Tab::Listing,
            Tab::Strings,
            Tab::Crypto,
            Tab::Decode,
            Tab::Hex,
            Tab::References,
        ] {
            app.tab = tab;
            let mut output = context.run_ui(egui::RawInput::default(), |ui| app.draw(ui));
            assert!(!output.shapes.is_empty());
            output.textures_delta.clear();
        }
        assert!(app.client.is_none());
    }

    #[test]
    fn accepted_decompiler_output_renders_highlighted_utf8_and_clears_on_close() {
        let context = egui::Context::default();
        theme::install(&context);
        let mut app = keyboard_app();
        show_view(
            &mut app,
            FunctionView {
                address: 0x1000,
                blocks: Vec::new(),
                edges: Vec::new(),
                calls: Vec::new(),
                warnings: Vec::new(),
            },
        );
        let text =
            "uint4 café(int param_1) {\n /* multiline\n    🦀 */\n return param_1 + 0x10;\n}\n";
        app.receive(
            Pending {
                result: None,
                id: 1,
                request: Request::Decompile { address: 0x1000 },
                started: Instant::now(),
                selection: 0,
                revision: 0,
                byte_origin: (None, Tab::Listing),
                bytes: None,
            },
            Response::Decompiled {
                address: 0x1000,
                mappings: Vec::new(),
                semantics: Default::default(),
                text: text.into(),
            },
            &context,
        );
        assert_eq!(app.decompiled(), text);
        assert!(app.code.is_some());
        let mut output = context.run_ui(egui::RawInput::default(), |ui| app.side_panel(ui));
        assert!(!output.shapes.is_empty());
        output.textures_delta.clear();
        app.clear_binary();
        assert!(app.code.is_none());
        assert!(app.decompiled().is_empty());
    }

    #[test]
    fn desktop_rejects_oversized_decompiler_text_before_highlighting() {
        let context = egui::Context::default();
        let mut app = keyboard_app();
        show_view(
            &mut app,
            FunctionView {
                address: 0x1000,
                blocks: Vec::new(),
                edges: Vec::new(),
                calls: Vec::new(),
                warnings: Vec::new(),
            },
        );
        for extra in [0, 1] {
            let text = format!("//{}", "x".repeat(MAX_DECOMPILED_BYTES - 2 + extra));
            app.receive(
                Pending {
                    result: None,
                    id: 1,
                    request: Request::Decompile { address: 0x1000 },
                    started: Instant::now(),
                    selection: 0,
                    revision: 0,
                    byte_origin: (None, Tab::Listing),
                    bytes: None,
                },
                Response::Decompiled {
                    address: 0x1000,
                    mappings: Vec::new(),
                    semantics: Default::default(),
                    text,
                },
                &context,
            );
            if extra == 0 {
                assert_eq!(app.decompiled().len(), MAX_DECOMPILED_BYTES);
                assert!(app.code.is_some());
            } else {
                assert!(app.decompiled().is_empty());
                assert!(app.code.is_none());
                assert!(code_lines(&app.code).is_empty());
                assert!(app.status.contains("exceeded the 2 MiB limit"));
                assert!(app.client.is_none());
            }
        }
    }
    pub(super) fn retained_app() -> DesktopApp {
        let mut app = semantic_app();
        let view = app.view().unwrap().clone();
        let text = app.decompiled().to_owned();
        let mappings = app.semantic.mappings.to_vec();
        let semantics = app.semantics().clone();
        app.results.open(&"a".repeat(64), &[]);
        app.results
            .update_inputs(app.info.as_ref().unwrap().functions.clone(), vec![]);
        let deadline = Instant::now() + Duration::from_secs(2);
        while app.results.preparing() {
            assert!(Instant::now() < deadline);
            app.results.poll_inputs();
            std::thread::yield_now();
        }
        let binding = app.results.binding(0x1000, String::new()).unwrap();
        let graph = app.results.admit_graph(
            Some(&binding),
            PreparedGraph::new(view),
            ResultOrigin::Saved,
            None,
        );
        let code = app.results.admit_decompilation(
            Some(&binding),
            PreparedDecompilation::prepare(0x1000, text, mappings, semantics),
            ResultOrigin::Saved,
            None,
        );
        app.adopt_graph(graph, ResultOrigin::Saved);
        app.adopt_decompilation(code, ResultOrigin::Saved);
        let binding = app.results.binding(0x1040, String::new()).unwrap();
        app.results.admit_graph(
            Some(&binding),
            PreparedGraph::new(FunctionView {
                address: 0x1040,
                blocks: vec![BasicBlock {
                    address: 0x1040,
                    instructions: vec![Instruction {
                        address: 0x1040,
                        bytes: vec![0xc3],
                        mnemonic: "ret".into(),
                        operands: String::new(),
                    }],
                }],
                edges: vec![],
                calls: vec![],
                warnings: vec![],
            }),
            ResultOrigin::Computed,
            None,
        );
        app.results.admit_decompilation(
            Some(&binding),
            PreparedDecompilation::prepare(
                0x1040,
                "return;".into(),
                vec![],
                SemanticInfo::default(),
            ),
            ResultOrigin::Computed,
            None,
        );
        app
    }

    #[test]
    fn saved_additional_functions_restore_without_worker_requests_and_refresh_invalidates() {
        let context = egui::Context::default();
        let source = retained_app();
        let info = source.info.clone().unwrap();
        let functions = crate::project::SavedFunction::capture(
            source.results.snapshot(),
            Some(0x1000),
            &info.sections,
        );
        assert_eq!(functions.len(), 1);
        let mut data = ProjectData {
            definitions: Default::default(),
            types: Default::default(),
            debug_source: None,
            debug_state: String::new(),
            use_debug_info: true,
            debug_skip: Vec::new(),
            info: info.clone(),
            session: source.session.clone().unwrap(),
            view: Some(source.view().unwrap().clone()),
            decompiled: Some(source.decompiled().into()),
            mappings: source.semantic.mappings.to_vec(),
            semantics: source.semantics().clone(),
            strings: vec![],
            strings_truncated: false,
            crypto: vec![],
            crypto_truncated: false,
            selected_address: Some(0x1008),
            discovery: None,
            function_results: functions,
        };
        let prepared = crate::project::prepare_functions(&mut data);
        let mut app = retained_app();
        app.results.close();
        app.results.open(&info.sha256, &[]);
        app.results.update_inputs(info.functions.clone(), vec![]);
        let deadline = Instant::now() + Duration::from_secs(2);
        while app.results.preparing() {
            assert!(Instant::now() < deadline);
            app.results.poll_inputs();
            std::thread::yield_now();
        }
        app.restore_project(
            ProjectOpen {
                project_writer: Default::default(),
                cached_listing: Default::default(),
                project: LoadedProject {
                    data,
                    binary: None,
                    source_hint: String::new(),
                    cache_compatible: true,
                    displayed_entry: Some(0x1000),
                },
                project_path: "functions.grproj".into(),
                binary_path: "fixture".into(),
                discovery_index: None,
                function_results: prepared,
            },
            &context,
        );
        app.settle_graph();
        assert_eq!(app.selected, Some(0x1008));
        app.navigate(0x1040, true, &context);
        assert_eq!(app.view().unwrap().address, 0x1040);
        assert_eq!(app.decompiled(), "return;");
        assert!(app.cached_graph && app.saved_analysis);
        assert!(app.client.is_none() && app.pending.is_none() && app.queue.is_empty());
        app.history_step(false, &context);
        assert_eq!(app.selected, Some(0x1008));
        app.results.refresh(0x1040);
        assert!(app.results.lookup(0x1040, "").graph.is_none());
        assert!(app.results.lookup(0x1000, "").graph.is_some());
    }

    #[test]
    fn full_hits_restore_exact_instruction_history_and_saved_provenance_synchronously() {
        let context = egui::Context::default();
        let mut app = retained_app();
        let graph = app.graph.clone().unwrap();
        let code = app.code.clone().unwrap();
        app.navigate_location(0x1008, Some(0x1000), true, &context);
        app.navigate(0x1040, true, &context);
        assert_eq!(app.view().unwrap().address, 0x1040);
        assert!(!app.saved_analysis);
        app.history_step(false, &context);
        assert_eq!(app.selected, Some(0x1008));
        assert!(Arc::ptr_eq(app.graph.as_ref().unwrap(), &graph));
        assert!(Arc::ptr_eq(app.code.as_ref().unwrap(), &code));
        assert!(app.cached_graph && app.saved_analysis);
        assert!(app.reference_focus.is_none());
        assert!(app.pending_listing_scroll.is_some());
        app.history_step(true, &context);
        assert_eq!(app.view().unwrap().address, 0x1040);
        app.navigate_location(0x1004, Some(0x1000), true, &context);
        assert_eq!(app.selected, Some(0x1004));
        assert!(!app.semantic.ranges.is_empty());
        assert!(app.client.is_none() && app.pending.is_none() && app.queue.is_empty());
    }

    #[test]
    fn old_function_reply_after_refresh_cannot_display_or_enter_the_store() {
        let context = egui::Context::default();
        let mut app = retained_app();
        let old = app.results.binding(0x1000, String::new()).unwrap();
        app.results
            .refresh_decompilation(0x1000, crate::function_results::Invalidation::Refresh);
        app.clear_decompilation();
        app.receive(
            Pending {
                id: 1,
                request: Request::Decompile { address: 0x1000 },
                started: Instant::now(),
                selection: app.selection_generation,
                revision: app.revision,
                byte_origin: (app.selected, app.tab),
                bytes: None,
                result: Some(old),
            },
            Response::Decompiled {
                address: 0x1000,
                text: "late stale result".into(),
                mappings: vec![],
                semantics: SemanticInfo::default(),
            },
            &context,
        );
        assert!(app.code.is_none());
        let hit = app.results.lookup(0x1000, "");
        assert!(hit.graph.is_some() && hit.decompiled.is_none());
    }

    #[test]
    fn result_adoption_during_save_stays_dirty_and_failed_signature_ack_keeps_committed_references()
    {
        let context = egui::Context::default();
        let mut app = retained_app();
        app.project_path = Some("snapshot.grproj".into());
        let revision = app.result_revision;
        app.navigate(0x1040, true, &context);
        let (sender, receiver) = mpsc::channel();
        app.file_job = Some(receiver);
        sender
            .send(FileEvent::ProjectSaved {
                generation: app.generation,
                revision: app.revision,
                result_revision: revision,
                embedded: true,
                result: Ok(Some("snapshot.grproj".into())),
            })
            .unwrap();
        app.poll_files(&context);
        assert!(app.dirty());
        let publication = Arc::new(crate::call_analysis::CallIndex::new(CallAnalysis::default()));
        app.set_call_index(Some(publication.clone()));
        let (pending, mut response) = signature_ack(&mut app, vec![test_signature()], None);
        if let Response::SignaturesSynced { unapplied, .. } = &mut response {
            unapplied.push(SignatureStatus {
                function: 0x1000,
                reason: "not applied".into(),
            });
        }
        app.receive(pending, response, &context);
        assert!(Arc::ptr_eq(app.call_index.as_ref().unwrap(), &publication));
        assert!(app.results.lookup(0x1000, "").complete(true));
    }
    #[test]
    fn comment_and_presentation_label_import_keeps_current_results_and_sends_no_work() {
        let mut app = retained_app();
        let graph = app.graph.clone().unwrap();
        let code = app.code.clone().unwrap();
        let mut imported = app.session.as_ref().unwrap().clone();
        imported.annotations.insert(
            0x1004,
            Annotation {
                label: "display_only".into(),
                comment: "imported comment".into(),
                ..Default::default()
            },
        );
        let (sender, receiver) = mpsc::channel();
        app.file_job = Some(receiver);
        sender
            .send(FileEvent::Loaded {
                generation: app.generation,
                revision: app.revision,
                hash: imported.binary_sha256.clone(),
                result: Ok(Some((imported, "notes.json".into()))),
            })
            .unwrap();
        app.poll_files(&egui::Context::default());
        assert!(Arc::ptr_eq(app.graph.as_ref().unwrap(), &graph));
        assert!(Arc::ptr_eq(app.code.as_ref().unwrap(), &code));
        assert!(!app.results.preparing());
        assert!(app.results.lookup(0x1000, "").complete(true));
        assert!(app.pending.is_none() && app.opening.is_none() && app.queue.is_empty());
    }

    #[test]
    fn import_of_another_functions_local_override_keeps_current_graph_and_code() {
        let mut app = retained_app();
        let graph = app.graph.clone().unwrap();
        let code = app.code.clone().unwrap();
        let mut imported = app.session.as_ref().unwrap().clone();
        imported.local_renames.push(LocalRename {
            identity: LocalIdentity {
                function: 0x1040,
                engine: crate::semantic::LOCAL_FINGERPRINT.into(),
                storage: crate::semantic::LocalStorage::Stack,
                offset: 8,
                size: 4,
                verification: "a".repeat(64),
            },
            name: "other_local".into(),
        });
        let (sender, receiver) = mpsc::channel();
        app.file_job = Some(receiver);
        sender
            .send(FileEvent::Loaded {
                generation: app.generation,
                revision: app.revision,
                hash: imported.binary_sha256.clone(),
                result: Ok(Some((imported, "notes.json".into()))),
            })
            .unwrap();
        app.poll_files(&egui::Context::default());
        let deadline = Instant::now() + Duration::from_secs(2);
        while app.results.preparing() {
            assert!(Instant::now() < deadline);
            app.results.poll_inputs();
            std::thread::yield_now();
        }
        assert!(Arc::ptr_eq(app.graph.as_ref().unwrap(), &graph));
        assert!(Arc::ptr_eq(app.code.as_ref().unwrap(), &code));
        assert!(app.results.lookup(0x1000, "").complete(true));
        assert!(
            app.results
                .lookup(0x1040, &app.results.local_state(0x1040))
                .decompiled
                .is_none()
        );
        assert!(app.pending.is_none() && app.opening.is_none() && app.queue.is_empty());
    }
    #[test]
    fn a_cache_hit_during_reopen_retires_the_old_queued_destination() {
        let context = egui::Context::default();
        let mut app = retained_app();
        let origin = app.request_origin();
        app.opening = Some(Opening {
            inspected: None,
            path: "fixture".into(),
            preserve: true,
            follow: Some(Request::Graph { address: 0x1000 }.into()),
            revision: app.revision,
            follow_origin: origin,
        });
        app.navigate(0x1040, true, &context);
        assert!(app.opening.as_ref().unwrap().follow.is_none());
        app.schedule_open_follow(Request::Graph { address: 0x1000 }.into(), origin);
        assert_eq!(app.view().unwrap().address, 0x1040);
        assert_eq!(app.decompiled(), "return;");
        assert!(app.pending.is_none() && app.queue.is_empty());
    }

    #[test]
    fn committed_worker_recovery_reuses_results_without_laundering_saved_provenance() {
        let mut app = retained_app();
        let code = app.code.clone().unwrap();
        app.graph = None;
        app.clear_decompilation();
        let origin = app.request_origin();
        app.schedule_open_follow(Request::Graph { address: 0x1000 }.into(), origin);
        assert!(Arc::ptr_eq(app.code.as_ref().unwrap(), &code));
        assert!(app.saved_analysis && app.cached_graph);
        assert!(app.pending.is_none() && app.queue.is_empty());
    }
    #[test]
    fn identical_cache_adoption_stays_saved_and_fresh_code_adoption_becomes_dirty() {
        let context = egui::Context::default();
        let mut app = retained_app();
        app.project_path = Some("snapshot.grproj".into());
        app.saved_revision = app.revision;
        app.saved_result_revision = app.result_revision;
        app.navigate_to(0x1000, app.selected, false, &context);
        assert!(!app.dirty());
        let binding = app.results.binding(0x1000, String::new()).unwrap();
        app.receive(
            Pending {
                id: 1,
                request: Request::Decompile { address: 0x1000 },
                started: Instant::now(),
                selection: app.selection_generation,
                revision: app.revision,
                byte_origin: (app.selected, app.tab),
                bytes: None,
                result: Some(binding),
            },
            Response::Decompiled {
                address: 0x1000,
                text: "new analysis".into(),
                mappings: vec![],
                semantics: SemanticInfo::default(),
            },
            &context,
        );
        assert!(app.dirty());
        assert_eq!(app.revision, app.saved_revision);
    }

    /// Function scope: linkage data opens Hex there.
    fn linkage_app(sha256: &str) -> (DesktopApp, crate::linkage::LinkageTable) {
        let mut app = DesktopApp::empty(None);
        app.program.scope = program_listing::ListingScope::Function;
        app.info = Some(crate::linkage_ui::fixture::info(sha256));
        app.session = Some(Session::new(sha256.into()));
        app.selected = Some(0x1000);
        app.address = "1000".into();
        app.rebuild_filter();
        app.linkage.begin(app.generation, app.worker_epoch);
        let table = crate::linkage_ui::fixture::table(
            sha256,
            vec![crate::linkage::LinkageGap::DelayVariant],
        );
        (app, table)
    }

    fn linkage_reply(
        app: &DesktopApp,
        request: Request,
        table: &crate::linkage::LinkageTable,
    ) -> (Pending, Response) {
        let Request::Linkage { cursor, .. } = &request else {
            panic!("expected a linkage request");
        };
        let page = table.page(*cursor).unwrap();
        (
            Pending {
                id: 1,
                request,
                started: Instant::now(),
                selection: app.selection_generation,
                revision: app.revision,
                byte_origin: (app.selected, app.tab),
                bytes: None,
                result: None,
            },
            Response::Linkage {
                summary: table.summary().clone(),
                page,
            },
        )
    }

    fn adopt_linkage(app: &mut DesktopApp, table: &crate::linkage::LinkageTable) {
        let context = egui::Context::default();
        while let Some(request) = app.linkage.request(app.generation, app.worker_epoch) {
            let (pending, reply) = linkage_reply(app, request, table);
            app.receive(pending, reply, &context);
        }
        for _ in 0..5000 {
            app.poll_linkage();
            if app.linkage.status() != crate::linkage_ui::Status::Loading {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(app.linkage.status(), crate::linkage_ui::Status::Ready);
    }

    #[test]
    fn linkage_rows_navigate_exactly_and_never_create_functions() {
        use crate::linkage_ui::{LinkageItem, fixture};
        let context = egui::Context::default();
        let (mut app, table) = linkage_app(&"a".repeat(64));
        adopt_linkage(&mut app, &table);
        assert!(app.results.usage().charged > 0, "linkage is charged");
        let functions = app.info.as_ref().unwrap().functions.clone();
        let unchanged = |app: &DesktopApp| {
            assert_eq!(app.info.as_ref().unwrap().functions, functions);
            assert!(app.pending.is_none() && app.opening.is_none());
            assert!(
                !app.queue
                    .iter()
                    .any(|request| matches!(request.request, Request::Graph { .. }))
            );
        };
        // A data export opens Hex at its exact address.
        app.open_linkage(LinkageItem::Export(1), &context);
        assert_eq!(app.tab, Tab::Hex);
        assert_eq!(app.selected, Some(fixture::DATA_EXPORT));
        assert_eq!(
            app.history.last().map(|place| place.address()),
            Some(fixture::DATA_EXPORT)
        );
        assert_eq!(app.linkage.selected(), Some(LinkageItem::Export(1)));
        unchanged(&app);
        // Forwarders and unresolved entries only become selected.
        let history = app.history.clone();
        for id in [2, 3] {
            app.open_linkage(LinkageItem::Export(id), &context);
            assert_eq!(app.linkage.selected(), Some(LinkageItem::Export(id)));
            assert_eq!(
                (app.tab, &app.history, app.selected),
                (Tab::Hex, &history, Some(fixture::DATA_EXPORT))
            );
        }
        // An import goes to its verified stub through code navigation.
        let generation = app.selection_generation;
        app.open_linkage(LinkageItem::Import(0), &context);
        assert_eq!(app.selected, Some(fixture::STUB));
        assert_eq!(app.tab, Tab::Listing);
        assert_ne!(app.selection_generation, generation);
        assert_eq!(
            app.history.last().map(|place| place.address()),
            Some(fixture::STUB)
        );
        // Its slot-only namesake in another library opens its slot instead.
        app.open_linkage(LinkageItem::Import(1), &context);
        assert_eq!(
            (app.tab, app.selected),
            (Tab::Hex, Some(fixture::SLOT_ONLY))
        );
        unchanged(&app);
        // Back/Forward revisit the exact addresses.
        app.history_step(false, &context);
        assert_eq!(app.selected, Some(fixture::STUB));
        app.history_step(false, &context);
        assert_eq!(app.selected, Some(fixture::DATA_EXPORT));
        app.history_step(true, &context);
        assert_eq!(app.selected, Some(fixture::STUB));
        app.history_step(true, &context);
        assert_eq!(
            (app.tab, app.selected),
            (Tab::Hex, Some(fixture::SLOT_ONLY))
        );
        assert_eq!(app.hex.focused_span(), Some((fixture::SLOT_ONLY, 8)));
        assert!(app.semantic.addresses.is_empty());
        // Returning to the same VA with a different span retains both steps.
        app.navigate_data(fixture::SLOT_ONLY, 1, &context);
        app.history_step(false, &context);
        assert_eq!(app.hex.focused_span(), Some((fixture::SLOT_ONLY, 8)));
        app.history_step(true, &context);
        assert_eq!(app.hex.focused_span(), Some((fixture::SLOT_ONLY, 1)));
        for offset in 0..300 {
            app.navigate_data(fixture::SLOT_ONLY, 1 + offset % 8, &context);
        }
        assert_eq!(app.history.len(), 256);
        assert_eq!(app.history_index, 255);
        app.history_step(false, &context);
        app.navigate_data(fixture::DATA_EXPORT, 1, &context);
        assert_eq!(app.history_index + 1, app.history.len());
        assert_eq!(app.info.as_ref().unwrap().functions, functions);
    }

    #[test]
    fn linkage_x_uses_exact_addresses_or_the_bounded_chooser() {
        use crate::linkage_ui::{LinkageItem, fixture};
        let context = egui::Context::default();
        theme::install(&context);
        let (mut app, table) = linkage_app(&"a".repeat(64));
        adopt_linkage(&mut app, &table);
        // Several verified locations become explicit choices.
        app.selected_call = Some(0x1000);
        app.select_linkage(LinkageItem::Import(0));
        assert!(app.selected_call.is_none(), "stale call token cleared");
        app.show_selection_xrefs();
        let choices = app.xref_choices.as_ref().expect("target chooser");
        assert_eq!(
            choices
                .set
                .targets
                .iter()
                .map(|target| (target.address, target.kind))
                .collect::<Vec<_>>(),
            [
                (fixture::STUB, TargetKind::Function),
                (0x1030, TargetKind::Address),
                (fixture::SLOT, TargetKind::DataAccess),
                (0x2020, TargetKind::DataAccess),
            ]
        );
        assert_eq!(app.tab, Tab::References);
        // One exact address opens References directly, through the X key.
        app.select_linkage(LinkageItem::Import(1));
        keyboard_frame(
            &context,
            &mut app,
            vec![key_event(egui::Key::X, egui::Modifiers::NONE)],
        );
        assert!(app.xref_choices.is_none());
        assert_eq!(
            app.xref_target,
            Some(XrefTarget {
                address: fixture::SLOT_ONLY,
                kind: TargetKind::DataAccess
            })
        );
        // A forwarder has no address, so X does nothing.
        let status = app.status.clone();
        app.select_linkage(LinkageItem::Export(2));
        app.show_selection_xrefs();
        assert_eq!(app.xref_target.unwrap().address, fixture::SLOT_ONLY);
        assert!(app.xref_choices.is_none());
        assert_eq!(app.status, status);
        // Once the selection moves, X follows it rather than the row.
        app.select_linkage(LinkageItem::Export(1));
        app.select_instruction(0x1000);
        assert_eq!(
            app.selection_xref_targets().targets,
            [XrefTarget {
                address: 0x1000,
                kind: TargetKind::Function
            }]
        );
    }

    fn paged_linkage_table(sha256: &str) -> crate::linkage::LinkageTable {
        let records = std::iter::once(crate::linkage::LinkageRecord::Library(
            crate::linkage::Library {
                id: 0,
                name: "paged.dll".into(),
            },
        ))
        .chain((0..1500).map(|id| {
            crate::linkage::LinkageRecord::Import(crate::linkage_ui::fixture::import(
                id,
                Some(&format!("paged_{id}")),
                Some(0),
            ))
        }))
        .collect();
        crate::linkage::LinkageTable::new(records, Vec::new()).with_image(sha256)
    }

    #[test]
    fn late_linkage_pages_after_a_new_binary_or_cancel_are_dropped() {
        let context = egui::Context::default();
        let (mut app, _) = linkage_app(&"a".repeat(64));
        let table = paged_linkage_table(&"a".repeat(64));
        let first = app
            .linkage
            .request(app.generation, app.worker_epoch)
            .unwrap();
        let (pending, reply) = linkage_reply(&app, first, &table);
        app.receive(pending, reply, &context);
        let second = app
            .linkage
            .request(app.generation, app.worker_epoch)
            .unwrap();
        assert!(matches!(second, Request::Linkage { cursor, digest: Some(_) } if cursor > 0));
        // Cancel discards received pages; the late reply changes nothing.
        let (pending, reply) = linkage_reply(&app, second.clone(), &table);
        app.stop_worker();
        app.receive(pending, reply, &context);
        assert_eq!(app.linkage.status(), crate::linkage_ui::Status::Loading);
        assert!(matches!(
            app.linkage.request(app.generation, app.worker_epoch),
            Some(Request::Linkage {
                cursor: 0,
                digest: None
            })
        ));
        // A replacement worker for the same image starts from the first page.
        app.worker_epoch += 1;
        app.linkage.begin(app.generation, app.worker_epoch);
        assert!(matches!(
            app.linkage.request(app.generation, app.worker_epoch),
            Some(Request::Linkage {
                cursor: 0,
                digest: None
            })
        ));
        // A page answering the previous binary is dropped after a new open.
        let first = app
            .linkage
            .request(app.generation, app.worker_epoch)
            .unwrap();
        let (pending, reply) = linkage_reply(&app, first, &table);
        app.receive(pending, reply, &context);
        let (pending, reply) = linkage_reply(&app, second, &table);
        app.clear_views();
        app.generation += 1;
        app.linkage.begin(app.generation, app.worker_epoch);
        app.receive(pending, reply, &context);
        assert_eq!(app.linkage.status(), crate::linkage_ui::Status::Loading);
        assert!(app.status.is_empty() || !app.status.contains("linkage"));
        adopt_linkage(&mut app, &table);
        assert_eq!(
            app.linkage.prepared().unwrap().linkage().imports.len(),
            1500
        );
        // A tampered current page fails closed; a worker error only loses the table.
        app.clear_views();
        app.generation += 1;
        app.linkage.begin(app.generation, app.worker_epoch);
        let request = app
            .linkage
            .request(app.generation, app.worker_epoch)
            .unwrap();
        let (pending, mut reply) = linkage_reply(&app, request.clone(), &table);
        if let Response::Linkage { page, .. } = &mut reply {
            page.entries.swap(0, 1);
        }
        app.receive(pending, reply, &context);
        assert_eq!(app.linkage.status(), crate::linkage_ui::Status::Unavailable);
        assert!(app.status.contains("linkage"), "{}", app.status);
        assert!(
            app.linkage
                .request(app.generation, app.worker_epoch)
                .is_none()
        );
        app.clear_views();
        app.generation += 1;
        app.linkage.begin(app.generation, app.worker_epoch);
        let (pending, _) = linkage_reply(&app, request, &table);
        app.receive(
            pending,
            Response::Error {
                message: "linkage failed".into(),
            },
            &context,
        );
        assert_eq!(app.linkage.status(), crate::linkage_ui::Status::Unavailable);
        assert_eq!(app.status, "linkage failed");
    }

    #[test]
    fn linkage_tree_fits_narrow_and_wide_docks_at_fractional_scale() {
        fn frame(
            context: &egui::Context,
            app: &mut DesktopApp,
            width: f32,
            events: Vec<egui::Event>,
        ) -> egui::FullOutput {
            let time = context.input(|input| input.time) + 0.05;
            let mut output = context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1000.0, 800.0),
                    )),
                    time: Some(time),
                    events,
                    ..Default::default()
                },
                |root| {
                    egui::Panel::left("linkage-tree-test")
                        .exact_size(width)
                        .frame(egui::Frame::NONE)
                        .show(root, |ui| app.symbol_tree(ui));
                },
            );
            output.textures_delta.clear();
            output
        }
        fn bars(output: &egui::FullOutput) -> Vec<egui::Rect> {
            output
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::epaint::Shape::Rect(rect)
                        if rect.rect.width().min(rect.rect.height()) < 20.0
                            && rect.rect.width().max(rect.rect.height()) > 60.0 =>
                    {
                        Some(rect.rect)
                    }
                    _ => None,
                })
                .collect()
        }

        let context = egui::Context::default();
        theme::install(&context);
        context.set_pixels_per_point(1.25);
        context.all_styles_mut(|style| {
            style.animation_time = 0.0;
            style.spacing.scroll = egui::style::ScrollStyle::solid();
        });
        let (mut app, table) = linkage_app(&"a".repeat(64));
        app.client = None;
        frame(&context, &mut app, 260.0, vec![]);
        let output = frame(&context, &mut app, 260.0, vec![]);
        assert!(!rendered_text(&output).iter().any(|t| t.contains("Loading")));
        adopt_linkage(&mut app, &table);
        frame(&context, &mut app, 260.0, vec![]);
        let output = frame(&context, &mut app, 260.0, vec![]);
        let text = rendered_text(&output);
        assert!(
            text.iter()
                .any(|t| t.starts_with("Imports (4)") && t.ends_with("Partial"))
        );
        let imports = text_position(&output, "Imports (4)", 0);
        frame(&context, &mut app, 260.0, pointer_events(imports));
        let output = frame(&context, &mut app, 260.0, vec![]);
        let group = text_position(&output, "KERNEL32.dll (2)", 0);
        frame(&context, &mut app, 260.0, pointer_events(group));
        let output = frame(&context, &mut app, 260.0, vec![]);
        let exports = text_position(&output, "Exports (5)", 0);
        frame(&context, &mut app, 260.0, pointer_events(exports));
        for width in [150.0, 260.0, 431.0, 260.0] {
            frame(&context, &mut app, width, vec![]);
            let output = frame(&context, &mut app, width, vec![]);
            let again = frame(&context, &mut app, width, vec![]);
            assert_eq!(
                bars(&output),
                bars(&again),
                "no scrollbar flicker at {width}"
            );
            let rows: Vec<_> = output
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::epaint::Shape::Text(text)
                        if ["fn", "Shared", "code_export", "data_export", "ordinal 9"]
                            .contains(&text.galley.text()) =>
                    {
                        Some((shape.clip_rect, text.galley.rows.len()))
                    }
                    _ => None,
                })
                .collect();
            assert!(rows.len() >= 5, "{width}: {rows:?}");
            for (clip, lines) in rows {
                assert_eq!(lines, 1);
                assert!(clip.right() <= width + 0.5, "{width}: {clip:?}");
            }
            // Expanded lists stay within their content height: no scrollbars.
            assert!(
                bars(&output)
                    .iter()
                    .all(|bar| bar.height() < bar.width() || bar.height() > 300.0),
                "{width}: {:?}",
                bars(&output)
            );
        }
        // Clicking selects; double-clicking a data row opens Hex.
        let output = frame(&context, &mut app, 260.0, vec![]);
        let data = text_position(&output, "data_export", 0);
        frame(&context, &mut app, 260.0, pointer_events(data));
        assert_eq!(
            app.linkage.selected(),
            Some(crate::linkage_ui::LinkageItem::Export(1))
        );
        assert_ne!(app.tab, Tab::Hex);
        frame(&context, &mut app, 260.0, pointer_events(data));
        assert_eq!(app.tab, Tab::Hex);
        assert_eq!(app.selected, Some(crate::linkage_ui::fixture::DATA_EXPORT));
    }

    fn function_dock_frame(
        context: &egui::Context,
        app: &mut DesktopApp,
        width: f32,
        events: Vec<egui::Event>,
    ) -> egui::FullOutput {
        let time = context.input(|input| input.time) + 0.05;
        let mut output = context.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1000.0, 800.0),
                )),
                time: Some(time),
                events,
                ..Default::default()
            },
            |root| {
                egui::Panel::left("function-dock-test")
                    .exact_size(width)
                    .frame(egui::Frame::NONE)
                    .show(root, |ui| app.navigation_panel(ui));
            },
        );
        output.textures_delta.clear();
        output
    }

    /// Centers of every galley whose whole text is `text`, top to bottom.
    fn exact_text(output: &egui::FullOutput, text: &str) -> Vec<egui::Pos2> {
        let mut found: Vec<egui::Pos2> = output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::epaint::Shape::Text(shown) if shown.galley.text() == text => {
                    Some(shown.galley.rect.translate(shown.pos.to_vec2()).center())
                }
                _ => None,
            })
            .collect();
        found.sort_by(|a, b| a.y.total_cmp(&b.y));
        found
    }

    fn selection_fill_at(output: &egui::FullOutput, point: egui::Pos2) -> bool {
        output.shapes.iter().any(|shape| {
            matches!(&shape.shape, egui::epaint::Shape::Rect(rect)
                if rect.fill == theme::SELECTION && rect.rect.contains(point))
        })
    }

    #[test]
    fn sorted_function_and_call_tables_keep_identities_through_renames_and_copies() {
        let context = egui::Context::default();
        theme::install(&context);
        context.set_pixels_per_point(1.25);
        context.all_styles_mut(|style| style.animation_time = 0.0);
        let mut app = xref_app();
        app.info.as_mut().unwrap().functions.push(FunctionInfo {
            address: 0x1080,
            name: "Alpha".into(),
        });
        app.rebuild_filter();
        let frame =
            |app: &mut DesktopApp, events| function_dock_frame(&context, app, 340.0, events);
        let order = |output: &egui::FullOutput, names: &[&str]| {
            let rows: Vec<f32> = names
                .iter()
                .map(|name| exact_text(output, name).last().unwrap().y)
                .collect();
            rows.windows(2).all(|pair| pair[0] < pair[1])
        };
        frame(&mut app, vec![]);
        let output = frame(&mut app, vec![]);
        assert!(order(&output, &["entry", "next", "Alpha"]), "native order");
        let name = exact_text(&output, "Name")[0];
        frame(&mut app, pointer_events(name));
        let output = frame(&mut app, vec![]);
        assert!(
            order(&output, &["Alpha", "entry", "next"]),
            "case-folded names"
        );
        // The displayed function stays highlighted by identity.
        assert!(selection_fill_at(&output, exact_text(&output, "entry")[0]));
        assert!(!selection_fill_at(&output, exact_text(&output, "Alpha")[0]));
        // A rename re-sorts by the effective label.
        app.edit_annotation(
            0x1080,
            Annotation {
                label: "zulu".into(),
                ..Default::default()
            },
        );
        frame(&mut app, vec![]);
        let output = frame(&mut app, vec![]);
        assert!(order(&output, &["entry", "next", "zulu"]), "renamed");
        frame(&mut app, pointer_events(exact_text(&output, "Name")[0]));
        let output = frame(&mut app, vec![]);
        assert!(order(&output, &["zulu", "next", "entry"]), "descending");
        let history = app.history.clone();
        frame(&mut app, secondary_events(exact_text(&output, "next")[0]));
        let output = frame(&mut app, vec![]);
        let output = frame(&mut app, pointer_events(exact_text(&output, "Copy row")[0]));
        let digits = theme::address_digits(0x1080);
        let expected = format!("{:0digits$x}\tnext", 0x1040);
        assert!(
            output
                .platform_output
                .commands
                .iter()
                .any(|command| matches!(
                    command,
                    egui::OutputCommand::CopyText(text) if *text == expected
                )),
            "{:?}",
            output.platform_output.commands
        );
        assert_eq!(app.history, history, "sorting and copying never navigate");
        // Edits and Go to use the clicked row's function, not the displayed one.
        let reopen = |app: &mut DesktopApp| {
            let output = frame(app, vec![]);
            frame(app, secondary_events(exact_text(&output, "next")[0]));
            frame(app, vec![])
        };
        let menu = reopen(&mut app);
        frame(&mut app, pointer_events(exact_text(&menu, "Rename…")[0]));
        assert!(matches!(
            app.browser_dialog.take().map(|dialog| dialog.kind),
            Some(BrowserDialogKind::Rename {
                address: 0x1040,
                function: true
            })
        ));
        assert_eq!(app.history, history);
        let menu = reopen(&mut app);
        frame(&mut app, pointer_events(exact_text(&menu, "Go to")[0]));
        assert_eq!(
            app.history.last(),
            Some(&crate::linkage_ui::Place::Code(0x1040))
        );
        assert_eq!(app.view().map(|view| view.address), None);
        let output = frame(&mut app, vec![]);
        assert!(
            order(&output, &["zulu", "next", "entry"]),
            "Go to keeps the sort"
        );
        app.navigate(0x1000, false, &context);

        // Calls: incoming, the self-call, then the self-call outgoing.
        app.open_xrefs(XrefTarget {
            address: 0x1040,
            kind: TargetKind::Function,
        });
        assert!(!app.reference_data);
        let references = |app: &mut DesktopApp, events| {
            let time = context.input(|input| input.time) + 0.05;
            let mut output = context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(760.0, 500.0),
                    )),
                    time: Some(time),
                    events,
                    ..Default::default()
                },
                |ui| app.references_panel(ui),
            );
            output.textures_delta.clear();
            output
        };
        references(&mut app, vec![]);
        let output = references(&mut app, vec![]);
        let sites = |output: &egui::FullOutput| {
            ["1004", "1044"].map(|site| {
                exact_text(output, site)
                    .iter()
                    .map(|p| p.y)
                    .collect::<Vec<_>>()
            })
        };
        let [early, late] = sites(&output);
        assert!(early.len() == 1 && late.len() == 2 && early[0] < late[0]);
        let site = exact_text(&output, "Call site")[0];
        references(&mut app, pointer_events(site));
        references(&mut app, vec![]);
        references(&mut app, pointer_events(site));
        let output = references(&mut app, vec![]);
        let [early, late] = sites(&output);
        assert!(late.iter().all(|&y| y < early[0]), "descending call sites");
        // Copy and click act on the row's own evidence, not its position.
        let to = exact_text(&output, "To")[0];
        references(&mut app, secondary_events(to));
        let output = references(&mut app, vec![]);
        let output = references(&mut app, pointer_events(exact_text(&output, "Copy row")[0]));
        assert!(
            output
                .platform_output
                .commands
                .iter()
                .any(|command| matches!(
                    command,
                    egui::OutputCommand::CopyText(text) if text == "To\t1040 next\t1044"
                )),
            "{:?}",
            output.platform_output.commands
        );
        for _ in 0..10 {
            references(&mut app, vec![]);
        }
        let output = references(&mut app, vec![]);
        references(&mut app, pointer_events(exact_text(&output, "1004")[0]));
        assert_eq!((app.tab, app.selected), (Tab::Listing, Some(0x1004)));
    }

    #[test]
    fn function_dock_tabs_share_linkage_selection_navigation_and_filters() {
        use crate::linkage_ui::{LinkageItem, Table, TreeAction, fixture};
        let context = egui::Context::default();
        theme::install(&context);
        context.set_pixels_per_point(1.25);
        context.all_styles_mut(|style| style.animation_time = 0.0);
        let (mut app, table) = linkage_app(&"a".repeat(64));
        app.client = None;
        adopt_linkage(&mut app, &table);
        let width = 340.0;
        let frame =
            |app: &mut DesktopApp, events| function_dock_frame(&context, app, width, events);
        frame(&mut app, vec![]);
        let output = frame(&mut app, vec![]);
        let [tab] = exact_text(&output, "Imports")[..] else {
            panic!("one Imports tab")
        };
        frame(&mut app, pointer_events(tab));
        assert_eq!(app.function_dock, FunctionDock::Imports);
        frame(&mut app, vec![]);
        let output = frame(&mut app, vec![]);
        // Flat: declared names across libraries; ordinal-only last.
        assert_eq!(
            app.linkage.flat_items(Table::Imports).unwrap(),
            [2, 0, 1, 3].map(LinkageItem::Import)
        );
        let text = rendered_text(&output);
        for shown in ["Library", "KERNEL32.dll", "USER32.dll", "Unknown library"] {
            assert!(text.iter().any(|t| t == shown), "{shown}: {text:?}");
        }
        assert!(
            text.iter()
                .any(|t| t.ends_with("1010") && t.starts_with('0'))
        );
        let row =
            |output: &egui::FullOutput, name: &str, index: usize| exact_text(output, name)[index];
        // A click selects the same item the Symbol Tree highlights.
        let history = app.history.clone();
        frame(&mut app, pointer_events(row(&output, "fn", 0)));
        assert_eq!(app.linkage.selected(), Some(LinkageItem::Import(2)));
        assert_eq!(app.linkage_target(), Some(LinkageItem::Import(2)));
        assert_eq!(app.history, history);
        let output = frame(&mut app, vec![]);
        assert!(selection_fill_at(&output, row(&output, "fn", 0)));
        let tree_imports = text_position(&output, "Imports (4)", 0);
        frame(&mut app, pointer_events(tree_imports));
        let output = frame(&mut app, vec![]);
        let group = text_position(&output, "KERNEL32.dll (2)", 0);
        frame(&mut app, pointer_events(group));
        let output = frame(&mut app, vec![]);
        let names = exact_text(&output, "fn");
        assert_eq!(names.len(), 2, "tree and flat rows");
        assert!(names.iter().all(|&name| selection_fill_at(&output, name)));
        // A tree selection is highlighted in the flat Exports.
        app.linkage_action(Some(TreeAction::Select(LinkageItem::Export(1))), &context);
        app.function_dock = FunctionDock::Exports;
        frame(&mut app, vec![]);
        let output = frame(&mut app, vec![]);
        assert!(selection_fill_at(&output, row(&output, "data_export", 0)));
        assert!(rendered_text(&output).iter().any(|t| t == "Ordinal"));
        // Double-click opens code through navigation and data in Hex.
        app.function_dock = FunctionDock::Imports;
        frame(&mut app, vec![]);
        let output = frame(&mut app, vec![]);
        let flat =
            |output: &egui::FullOutput, name: &str| *exact_text(output, name).last().unwrap();
        let shared = flat(&output, "Shared");
        let kernel = exact_text(&output, "Shared")
            .into_iter()
            .rev()
            .nth(1)
            .unwrap();
        assert!(kernel.y < shared.y);
        frame(&mut app, pointer_events(kernel));
        frame(&mut app, pointer_events(kernel));
        assert_eq!((app.tab, app.selected), (Tab::Listing, Some(fixture::STUB)));
        assert_eq!(
            app.history.last().map(|place| place.address()),
            Some(fixture::STUB)
        );
        assert_eq!(app.linkage.selected(), Some(LinkageItem::Import(0)));
        // Past the multi-click window, so the next pair is a new double-click.
        for _ in 0..10 {
            frame(&mut app, vec![]);
        }
        let output = frame(&mut app, vec![]);
        let shared = flat(&output, "Shared");
        frame(&mut app, pointer_events(shared));
        frame(&mut app, pointer_events(shared));
        assert_eq!(
            (app.tab, app.selected),
            (Tab::Hex, Some(fixture::SLOT_ONLY))
        );
        // The row menu offers the tree's explicit places.
        let output = frame(&mut app, vec![]);
        frame(&mut app, secondary_events(flat(&output, "fn")));
        let output = frame(&mut app, vec![]);
        let go = text_position(&output, "Go to slot 2010", 0);
        assert!(rendered_text(&output).iter().any(|t| t == "Xrefs to…"));
        frame(&mut app, pointer_events(go));
        assert_eq!((app.tab, app.selected), (Tab::Hex, Some(0x2010)));
        // Typing filters by library, raw name, ordinal, address and label.
        let output = frame(&mut app, vec![]);
        let hint = text_position(&output, "Filter name or address", 0);
        frame(&mut app, pointer_events(hint));
        frame(&mut app, vec![egui::Event::Text("kernel32".into())]);
        frame(&mut app, vec![]);
        assert_eq!(app.linkage_filters[Table::Imports as usize], "kernel32");
        assert_eq!(
            app.linkage.flat_items(Table::Imports).unwrap(),
            [2, 0].map(LinkageItem::Import)
        );
        context.memory_mut(|memory| memory.stop_text_input());
        app.edit_annotation(
            fixture::STUB,
            Annotation {
                label: "analyst_shared".into(),
                ..Annotation::default()
            },
        );
        for (query, expected) in [
            ("YAXXZ", vec![2]),
            ("ordinal 42", vec![3]),
            ("2018", vec![3]),
            ("analyst", vec![0]),
        ] {
            app.linkage_filters[Table::Imports as usize] = query.into();
            frame(&mut app, vec![]);
            assert_eq!(
                app.linkage.flat_items(Table::Imports).unwrap(),
                expected
                    .into_iter()
                    .map(LinkageItem::Import)
                    .collect::<Vec<_>>(),
                "{query}"
            );
        }
        app.function_dock = FunctionDock::Exports;
        for (query, expected) in [("ordinal 9", 3), ("2040", 1)] {
            app.linkage_filters[Table::Exports as usize] = query.into();
            frame(&mut app, vec![]);
            assert_eq!(
                app.linkage.flat_items(Table::Exports).unwrap(),
                [LinkageItem::Export(expected)],
                "{query}"
            );
        }
        // Functions keeps its own filter across tab switches.
        let click_tab = |app: &mut DesktopApp, label: &str| {
            let output = frame(app, vec![]);
            let [tab] = exact_text(&output, label)[..] else {
                panic!("one {label} tab")
            };
            frame(app, pointer_events(tab));
            frame(app, vec![]);
            frame(app, vec![])
        };
        click_tab(&mut app, "Functions");
        app.function_filter = "entry".into();
        app.restart_filter();
        let functions = app.filtered_functions.clone();
        assert_eq!(functions, [0]);
        click_tab(&mut app, "Imports");
        assert_eq!(app.function_dock, FunctionDock::Imports);
        assert_eq!(app.linkage_filters[Table::Imports as usize], "analyst");
        let output = click_tab(&mut app, "Functions");
        assert_eq!(app.function_dock, FunctionDock::Functions);
        assert_eq!(
            (app.function_filter.as_str(), &app.filtered_functions),
            ("entry", &functions)
        );
        assert!(rendered_text(&output).iter().any(|t| t == "entry"));
        // Another binary generation drops the flat list with the table.
        app.function_dock = FunctionDock::Imports;
        app.linkage_filters[Table::Imports as usize].clear();
        frame(&mut app, vec![]);
        assert!(app.linkage.flat_items(Table::Imports).is_some());
        app.generation += 1;
        app.linkage.begin(app.generation, app.worker_epoch);
        let output = frame(&mut app, vec![]);
        assert!(app.linkage.flat_items(Table::Imports).is_none());
        assert!(exact_text(&output, "Shared").is_empty());
    }

    #[test]
    fn function_dock_tabs_stay_reachable_and_fit_narrow_docks_at_fractional_scale() {
        use crate::linkage_ui::{LinkageItem, Table};
        fn bars(output: &egui::FullOutput) -> Vec<egui::Rect> {
            output
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::epaint::Shape::Rect(rect)
                        if rect.rect.width().min(rect.rect.height()) < 20.0
                            && rect.rect.width().max(rect.rect.height()) > 60.0 =>
                    {
                        Some(rect.rect)
                    }
                    _ => None,
                })
                .collect()
        }
        let labels = ["Functions", "Imports", "Exports"];
        for width in [150.0, 200.0, 260.0, 431.0] {
            let context = egui::Context::default();
            theme::install(&context);
            context.set_pixels_per_point(1.25);
            context.all_styles_mut(|style| style.animation_time = 0.0);
            let (mut app, table) = linkage_app(&"a".repeat(64));
            app.client = None;
            adopt_linkage(&mut app, &table);
            let frame =
                |app: &mut DesktopApp, events| function_dock_frame(&context, app, width, events);
            frame(&mut app, vec![]);
            let output = frame(&mut app, vec![]);
            let shown: Vec<_> = labels
                .iter()
                .map(|label| exact_text(&output, label).first().copied())
                .collect();
            let exports = if shown.iter().all(Option::is_some) {
                shown[2].unwrap()
            } else {
                // Collapsed to a view menu: every tab is one of its entries.
                assert!(shown[0].is_some(), "selected tab remains visible");
                let more = *exact_text(&output, "»")
                    .last()
                    .expect("Functions overflow chevron");
                frame(&mut app, pointer_events(more));
                let output = frame(&mut app, vec![]);
                for label in labels {
                    assert!(!exact_text(&output, label).is_empty(), "{width}: {label}");
                }
                *exact_text(&output, "Exports").last().unwrap()
            };
            frame(&mut app, pointer_events(exports));
            assert_eq!(app.function_dock, FunctionDock::Exports, "{width}");
            for dock in [FunctionDock::Exports, FunctionDock::Imports] {
                app.function_dock = dock;
                frame(&mut app, vec![]);
                let output = frame(&mut app, vec![]);
                let again = frame(&mut app, vec![]);
                assert_eq!(bars(&output), bars(&again), "{width}: no scrollbar flicker");
                let mut headings: Vec<_> = output
                    .shapes
                    .iter()
                    .filter_map(|shape| match &shape.shape {
                        egui::epaint::Shape::Text(text)
                            if ["Address", "Name", "Library", "Ordinal"]
                                .contains(&text.galley.text()) =>
                        {
                            Some(text.galley.rect.translate(text.pos.to_vec2()))
                        }
                        _ => None,
                    })
                    .collect();
                headings.sort_by(|a, b| a.left().total_cmp(&b.left()));
                for pair in headings.windows(2) {
                    assert!(
                        pair[0].right() + 2.0 < pair[1].left(),
                        "{width}: headings overlap: {pair:?}"
                    );
                }
                let rows: Vec<_> = output
                    .shapes
                    .iter()
                    .filter_map(|shape| match &shape.shape {
                        egui::epaint::Shape::Text(text)
                            if ["fn", "Shared", "code_export", "data_export", "KERNEL32.dll"]
                                .contains(&text.galley.text()) =>
                        {
                            Some((shape.clip_rect, text.galley.rows.len()))
                        }
                        _ => None,
                    })
                    .collect();
                assert!(rows.len() >= 2, "{width}: {rows:?}");
                for (clip, lines) in rows {
                    assert_eq!(lines, 1);
                    assert!(clip.right() <= width + 0.5, "{width}: {clip:?}");
                }
            }
            assert_eq!(
                app.linkage.flat_items(Table::Exports).unwrap().len(),
                5,
                "{width}"
            );
            assert!(
                app.linkage
                    .flat_items(Table::Imports)
                    .unwrap()
                    .contains(&LinkageItem::Import(0))
            );
        }
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn opened_migrates_embedded_and_external_macho_projects_without_desktop_parsing() {
        let directory = tempfile::tempdir().unwrap();
        let (bytes, base) = crate::architecture::fixtures::macho_with_stubs();
        let binary = directory.path().join("legacy-macho");
        std::fs::write(&binary, bytes).unwrap();
        let executable = test_worker().unwrap_or_else(|error| panic!("{error}"));
        let context = egui::Context::default();
        let start = |app: &mut DesktopApp, path: &std::path::Path| {
            let mut client =
                WorkerClient::start_using_executable(context.clone(), path, &executable).unwrap();
            if let Some(image) = app
                .opening_project
                .as_ref()
                .and_then(|project| project.project.binary.as_ref())
            {
                client.retain_source(Arc::new(image.clone()));
            }
            app.client = Some(client);
            app.worker_epoch += 1;
            app.opening = Some(Opening {
                inspected: None,
                path: path.to_owned(),
                preserve: false,
                follow: None,
                revision: app.revision,
                follow_origin: app.request_origin(),
            });
            app.send_direct(Request::Open {
                loader: Default::default(),
                debug: Default::default(),
                path: path.to_string_lossy().into_owned(),
            });
        };
        let settle = |app: &mut DesktopApp| {
            let deadline = Instant::now() + Duration::from_secs(30);
            while app.info.is_none()
                || app.pending.is_some()
                || !app.queue.is_empty()
                || app.results.preparing()
                || app.graph_preparation.awaits(|_| true)
            {
                app.poll_graph_preparation(&context);
                app.poll_worker(&context);
                assert!(Instant::now() < deadline, "{}", app.status);
                assert!(app.client.is_some(), "{}", app.status);
                std::thread::sleep(Duration::from_millis(2));
            }
        };
        let mut original = DesktopApp::empty(None);
        start(&mut original, &binary);
        settle(&mut original);
        let mut info = original.info.clone().unwrap();
        info.sections.retain(|section| section.name != "__stubs");
        let mut session = Session::new(info.sha256.clone());
        session.annotations.insert(
            base,
            Annotation {
                label: "migrated_note".into(),
                ..Default::default()
            },
        );
        let data = ProjectData {
            definitions: Default::default(),
            types: Default::default(),
            debug_source: None,
            debug_state: String::new(),
            use_debug_info: true,
            debug_skip: Vec::new(),
            info,
            session,
            view: Some(FunctionView {
                address: base,
                blocks: vec![],
                edges: vec![],
                calls: vec![],
                warnings: vec![],
            }),
            semantics: Default::default(),
            decompiled: None,
            mappings: vec![],
            strings: vec![],
            strings_truncated: false,
            crypto: vec![],
            crypto_truncated: false,
            selected_address: Some(base),
            discovery: None,
            function_results: Vec::new(),
        };
        for embedded in [true, false] {
            let path = directory.path().join("legacy.grproj");
            data.save(
                &path,
                original.binary_protection.as_ref().unwrap(),
                embedded,
            )
            .unwrap();
            let db = rusqlite::Connection::open(&path).unwrap();
            let body: Vec<u8> = db
                .query_row(
                    "SELECT value FROM project_data WHERE key='body'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            let mut body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            body["engine"] = crate::architecture::fixtures::LEGACY_MACHO_ENGINE.into();
            db.execute(
                "UPDATE project_data SET value=?1 WHERE key='body'",
                [serde_json::to_vec(&body).unwrap()],
            )
            .unwrap();
            drop(db);
            let loaded = ProjectData::load(&path).unwrap();
            let selected = loaded
                .binary
                .as_ref()
                .map_or(binary.as_path(), |image| image.path())
                .to_owned();
            let mut app = DesktopApp::empty(None);
            app.opening_project = Some(Box::new(ProjectOpen {
                project_writer: Default::default(),
                cached_listing: Default::default(),
                function_results: Vec::new(),
                project: loaded,
                project_path: path.clone(),
                binary_path: selected.clone(),
                discovery_index: None,
            }));
            start(&mut app, &selected);
            settle(&mut app);
            assert_eq!(app.project_path, Some(path));
            assert_eq!(
                app.session.as_ref().unwrap().annotations[&base].label,
                "migrated_note"
            );
            assert!(
                app.info
                    .as_ref()
                    .unwrap()
                    .sections
                    .iter()
                    .any(|section| section.name == "__stubs")
            );
            assert!(
                !app.cached_functions
                    && !app.saved_references
                    && !app.cached_strings
                    && !app.cached_crypto
            );
        }
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn project_saved_at_linkage_data_reopens_and_fetches_tree_without_navigation() {
        use crate::linkage_ui::{LinkageItem, Status};
        let directory = tempfile::tempdir().unwrap();
        #[cfg(target_os = "linux")]
        let binary = {
            let binary = directory.path().join("sample");
            assert!(
                std::process::Command::new("gcc")
                    .args(["-O0", "-g", "-rdynamic", "tests/fixtures/sample.c", "-o"])
                    .arg(&binary)
                    .status()
                    .unwrap()
                    .success()
            );
            binary
        };
        #[cfg(windows)]
        let binary = match std::env::var_os("GHIDRA_RUST_TEST_PE") {
            Some(path) => PathBuf::from(path),
            None => return, // scripts/build-windows.ps1 supplies the native fixture.
        };
        let executable = test_worker().unwrap_or_else(|error| panic!("{error}"));
        let context = egui::Context::default();
        let mut app = DesktopApp::empty(None);
        // Function scope first: linkage data opens Hex, and reopening keeps
        // the saved code selection.
        app.program.scope = program_listing::ListingScope::Function;
        // Use the application's executable rather than Cargo's test harness.
        let start = |app: &mut DesktopApp, path: PathBuf| {
            let mut client =
                WorkerClient::start_using_executable(context.clone(), &path, &executable).unwrap();
            if let Some(project) = &app.opening_project
                && let Some(binary) = &project.project.binary
            {
                client.retain_source(Arc::new(binary.clone()));
            }
            app.client = Some(client);
            app.worker_epoch += 1;
            app.opening = Some(Opening {
                inspected: None,
                path: path.clone(),
                preserve: false,
                follow: None,
                revision: app.revision,
                follow_origin: app.request_origin(),
            });
            app.send_direct(Request::Open {
                loader: Default::default(),
                debug: Default::default(),
                path: path.to_string_lossy().into_owned(),
            });
        };
        let settle = |app: &mut DesktopApp| {
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                // The displayed decompilation settles after its baseline frame.
                context
                    .run_ui(egui::RawInput::default(), |_| {})
                    .textures_delta
                    .clear();
                app.poll_graph_preparation(&context);
                app.poll_worker(&context);
                if app.linkage.status() == Status::Ready
                    && app.pending.is_none()
                    && app.file_job.is_none()
                    && app.queue.is_empty()
                    && !app.results.preparing()
                    && app.deferred_restore.is_none()
                    && app.preparing_baseline.is_none()
                    && app.upgrade.is_none()
                    && !app.graph_preparation.awaits(|_| true)
                {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "reopen did not settle: {}, tree {:?}",
                    app.status,
                    app.linkage.status()
                );
                assert!(app.client.is_some(), "worker stopped: {}", app.status);
                std::thread::sleep(Duration::from_millis(2));
            }
        };
        start(&mut app, binary);
        settle(&mut app);
        app.analyze_prompt = None;
        let code_pc = app.selected.unwrap();
        #[cfg(target_os = "linux")]
        let item = {
            let linkage = app.linkage.prepared().unwrap().linkage();
            let import = linkage
                .imports
                .iter()
                .find(|import| import.raw.as_deref() == Some("__libc_start_main"))
                .unwrap();
            assert!(import.stub.is_none());
            LinkageItem::Import(import.id)
        };
        #[cfg(windows)]
        let item = {
            let linkage = app.linkage.prepared().unwrap().linkage();
            LinkageItem::Export(
                linkage
                    .exports
                    .iter()
                    .find(|export| export.raw.as_deref() == Some("base64_message"))
                    .unwrap()
                    .id,
            )
        };
        app.open_linkage(item, &context);
        let data_address = app.selected.unwrap();
        assert_eq!(app.tab, Tab::Hex);
        assert_eq!(app.project_selection(), Some(code_pc));
        let project_path = directory.path().join("data-location.grproj");
        app.project_path = Some(project_path.clone());
        app.save_project(false, &context);
        while app.file_job.is_some() {
            app.poll_files(&context);
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(
            ProjectData::load(&project_path)
                .unwrap()
                .data
                .selected_address,
            Some(code_pc)
        );
        // Also exercise projects saved by the original feature: they persisted
        // a data selection alongside the previous displayed code results.
        let mut old = ProjectData::load(&project_path).unwrap().data;
        old.selected_address = Some(data_address);
        old.info.source_identity = app.info.as_ref().unwrap().source_identity;
        let legacy_path = directory.path().join("legacy-data-location.grproj");
        old.save(&legacy_path, app.binary_protection.as_ref().unwrap(), true)
            .unwrap();
        old.view = None;
        old.decompiled = None;
        old.mappings.clear();
        old.semantics = Default::default();
        let entry_path = directory.path().join("legacy-no-code-view.grproj");
        old.save(&entry_path, app.binary_protection.as_ref().unwrap(), true)
            .unwrap();
        // Without a saved view, reopening lands where a fresh open would.
        let opening_pc = start_address(app.info.as_ref().unwrap()).unwrap();
        let reopen = |app: &mut DesktopApp, path: PathBuf| {
            app.clear_binary();
            app.open_project(path, &context);
            while app.file_job.is_some() {
                app.poll_files(&context);
                std::thread::sleep(Duration::from_millis(2));
            }
            let opening = app
                .opening
                .as_ref()
                .unwrap_or_else(|| panic!("project starts worker verification: {}", app.status))
                .path
                .clone();
            // Replace only Cargo's harness process; keep the real file-load,
            // Opened verification, deferred restore and page-adoption paths.
            start(app, opening);
            settle(app);
        };
        let code_entry = app.view().unwrap().address;
        #[cfg(target_os = "linux")]
        {
            // An x64 project whose old pseudocode has been discarded still
            // has a saved graph. Recomputing its caller needs the callee's
            // analyst label, even without a type or signature to replay.
            let mut renamed = ProjectData::load(&project_path).unwrap().data;
            let callee = renamed
                .info
                .functions
                .iter()
                .find(|function| function.name == "branch_loop")
                .unwrap()
                .address;
            renamed.info.source_identity = app.info.as_ref().unwrap().source_identity;
            renamed.session.annotations.entry(callee).or_default().label = "analyst_loop".into();
            renamed.decompiled = None;
            renamed.mappings.clear();
            renamed.semantics = Default::default();
            let path = directory.path().join("renamed-callee.grproj");
            renamed
                .save(&path, app.binary_protection.as_ref().unwrap(), true)
                .unwrap();
            reopen(&mut app, path);
            assert!(
                app.decompiled().contains("analyst_loop("),
                "{} at {:?}: {}",
                app.status,
                app.view().map(|view| view.address),
                app.decompiled()
            );
        }
        let paths = [project_path, legacy_path, entry_path];
        for (path, expected_pc) in paths.iter().cloned().zip([code_pc, code_pc, opening_pc]) {
            reopen(&mut app, path);
            assert_eq!(app.selected, Some(expected_pc));
            assert_eq!(app.tab, Tab::Listing);
            assert!(app.view().is_some());
            assert!(!app.status.contains("outside file-backed"));
            assert_eq!(app.linkage.status(), Status::Ready);
            assert!(!app.linkage.prepared().unwrap().linkage().imports.is_empty());
        }
        // Program scope lands on the exact saved data row instead: over the
        // saved view, and over the opening function without one. Neither
        // opens a function at the data address.
        app.set_listing_scope(program_listing::ListingScope::Program);
        for (path, selected, entry) in [
            (&paths[0], code_pc, code_entry),
            (&paths[1], data_address, code_entry),
            (&paths[2], data_address, opening_pc),
        ] {
            reopen(&mut app, path.clone());
            assert_eq!(app.selected, Some(selected));
            assert_eq!(app.tab, Tab::Listing);
            assert!(app.data_location.is_none());
            assert_eq!(app.view().map(|view| view.address), Some(entry));
            assert_eq!(app.result_scope, Some(entry));
            assert_eq!(
                app.program.cursor.is_some() || app.program.landing.is_some(),
                selected == data_address,
                "only the saved data row holds the Program cursor"
            );
        }
        app.clear_binary();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn shared_library_without_main_or_entry_opens_at_a_known_function() {
        let directory = tempfile::tempdir().unwrap();
        let binary = directory.path().join("liblinkage.so");
        assert!(
            std::process::Command::new("gcc")
                .args(["-O0", "-fPIC", "-shared", "tests/fixtures/linkage.c", "-o"])
                .arg(&binary)
                .status()
                .unwrap()
                .success()
        );
        let executable = test_worker().unwrap_or_else(|error| panic!("{error}"));
        let context = egui::Context::default();
        let mut app = DesktopApp::empty(None);
        app.client = Some(
            WorkerClient::start_using_executable(context.clone(), &binary, &executable).unwrap(),
        );
        app.worker_epoch += 1;
        app.opening = Some(Opening {
            inspected: None,
            path: binary.clone(),
            preserve: false,
            follow: None,
            revision: app.revision,
            follow_origin: app.request_origin(),
        });
        app.send_direct(Request::Open {
            loader: Default::default(),
            debug: Default::default(),
            path: binary.to_string_lossy().into_owned(),
        });
        let deadline = Instant::now() + Duration::from_secs(30);
        while app.info.is_none()
            || app.pending.is_some()
            || !app.queue.is_empty()
            || app.graph_preparation.awaits(|_| true)
        {
            app.poll_graph_preparation(&context);
            app.poll_worker(&context);
            assert!(
                Instant::now() < deadline,
                "open did not settle: {}",
                app.status
            );
            assert!(app.client.is_some(), "worker stopped: {}", app.status);
            std::thread::sleep(Duration::from_millis(2));
        }
        let info = app.info.as_ref().unwrap();
        // A shared library declares no entry point and has no `main`.
        assert_eq!(info.entry, 0);
        assert!(
            info.functions
                .iter()
                .all(|function| function.name != "main")
        );
        assert!(
            !app.status.contains("outside file-backed"),
            "{}",
            app.status
        );
        let selected = app.selected.expect("opens at a known function");
        assert!(
            info.functions
                .iter()
                .any(|function| function.address == selected)
        );
        assert!(crate::call_analysis::code_address(info, selected));
        assert!(app.view().is_some());
        app.clear_binary();
    }

    #[test]
    fn saved_projects_omit_linkage_and_reopen_rebuilds_it_from_the_image() {
        use crate::linkage_ui::{LinkageItem, Status, fixture};
        let directory = tempfile::tempdir().unwrap();
        let binary = directory.path().join("fixture.bin");
        std::fs::write(&binary, [0_u8; 0x400]).unwrap();
        let sha256 = crate::session::fingerprint(&binary).unwrap();
        let (mut app, table) = linkage_app(&sha256);
        let info = app.info.as_mut().unwrap();
        info.path = binary.to_string_lossy().into_owned();
        info.source_identity = FileIdentity::from_file(&std::fs::File::open(&binary).unwrap());
        let protection = BinaryProtection::open(&binary)
            .unwrap()
            .bind_snapshot(info)
            .unwrap();
        adopt_linkage(&mut app, &table);
        app.edit_annotation(
            fixture::STUB,
            Annotation {
                label: "analyst_shared".into(),
                ..Annotation::default()
            },
        );
        app.select_linkage(LinkageItem::Import(2));
        app.function_filter = "shared".into();
        app.restart_filter();
        let data = ProjectData {
            definitions: Default::default(),
            types: Default::default(),
            debug_source: None,
            debug_state: String::new(),
            use_debug_info: true,
            debug_skip: Vec::new(),
            info: app.info.clone().unwrap(),
            session: app.session.clone().unwrap(),
            view: None,
            decompiled: None,
            mappings: Vec::new(),
            semantics: Default::default(),
            strings: Vec::new(),
            strings_truncated: false,
            crypto: Vec::new(),
            crypto_truncated: false,
            selected_address: app.selected,
            discovery: None,
            function_results: Vec::new(),
        };
        let project_path = directory.path().join("linkage.grproj");
        data.save(&project_path, &protection, true).unwrap();
        let bytes = std::fs::read(&project_path).unwrap();
        for declared in ["USER32.dll", "data_export", "OTHER.Func", "?fn@@YAXXZ"] {
            assert!(
                !bytes
                    .windows(declared.len())
                    .any(|window| window == declared.as_bytes()),
                "{declared} is not persisted"
            );
        }
        // Reopen: a new generation starts empty and fetches from the image.
        let project = ProjectData::load(&project_path).unwrap();
        let extracted = project.binary.as_ref().unwrap().path().to_owned();
        app.clear_views();
        app.generation += 1;
        app.function_filter.clear();
        app.restart_filter();
        app.session = Some(project.data.session.clone());
        app.restore_project(
            ProjectOpen {
                project_writer: Default::default(),
                cached_listing: Default::default(),
                function_results: Vec::new(),
                project,
                project_path,
                binary_path: extracted,
                discovery_index: None,
            },
            &egui::Context::default(),
        );
        app.settle_graph();
        app.linkage.begin(app.generation, app.worker_epoch);
        assert_eq!(app.linkage.status(), Status::Loading);
        assert!(app.linkage.selected().is_none() && app.linkage.prepared().is_none());
        adopt_linkage(&mut app, &fixture::table(&sha256, Vec::new()));
        let linkage = app.linkage.prepared().unwrap().linkage();
        assert_eq!(linkage.digest, table.summary().digest);
        // The saved label still names the import at its exact stub.
        let import = &linkage.imports[0];
        assert_eq!(
            crate::linkage_ui::shown_name(
                Some(
                    app.session.as_ref().unwrap().annotations[&fixture::STUB]
                        .label
                        .as_str()
                ),
                &import.raw,
                &import.display,
                import.ordinal
            ),
            "analyst_shared"
        );
    }

    fn tap(key: egui::Key, modifiers: egui::Modifiers) -> Vec<egui::Event> {
        let press = key_event(key, modifiers);
        let mut release = press.clone();
        if let egui::Event::Key { pressed, .. } = &mut release {
            *pressed = false;
        }
        vec![press, release]
    }

    fn find_modifiers() -> egui::Modifiers {
        egui::Modifiers {
            ctrl: !cfg!(target_os = "macos"),
            mac_cmd: cfg!(target_os = "macos"),
            command: true,
            ..Default::default()
        }
    }

    fn dialog_kind(app: &DesktopApp) -> Option<DialogKind> {
        app.search_dialog.as_ref().map(|dialog| dialog.kind)
    }

    #[test]
    fn search_shortcuts_respect_guards_escape_and_leave_other_bindings_intact() {
        let context = egui::Context::default();
        let mut app = keyboard_app();
        keyboard_frame(&context, &mut app, vec![]);
        keyboard_frame(&context, &mut app, tap(egui::Key::S, egui::Modifiers::NONE));
        assert_eq!(dialog_kind(&app), Some(DialogKind::Memory));
        // The open search modal blocks every other shortcut.
        keyboard_frame(&context, &mut app, vec![]);
        for key in [egui::Key::F1, egui::Key::G, egui::Key::L, egui::Key::X] {
            keyboard_frame(&context, &mut app, tap(key, egui::Modifiers::NONE));
        }
        assert!(app.help_dialog.is_none() && app.browser_dialog.is_none());
        assert_eq!(app.tab, Tab::Listing);
        // Escape closes only the search modal.
        keyboard_frame(
            &context,
            &mut app,
            tap(egui::Key::Escape, egui::Modifiers::NONE),
        );
        assert_eq!(dialog_kind(&app), None);
        assert_eq!((app.tab, app.selected), (Tab::Listing, Some(0x1000)));
        assert!(app.searches.current.is_none());
        keyboard_frame(&context, &mut app, vec![]);
        keyboard_frame(&context, &mut app, vec![]);

        keyboard_frame(&context, &mut app, tap(egui::Key::F, find_modifiers()));
        assert_eq!(dialog_kind(&app), Some(DialogKind::Text));
        keyboard_frame(&context, &mut app, vec![]);
        keyboard_frame(
            &context,
            &mut app,
            tap(egui::Key::Escape, egui::Modifiers::NONE),
        );
        assert_eq!(dialog_kind(&app), None);
        keyboard_frame(&context, &mut app, vec![]);
        keyboard_frame(&context, &mut app, vec![]);

        // Text focus, file jobs, repeats and extra modifiers never open search.
        let filter = egui::Id::unique("function-filter");
        context.memory_mut(|memory| memory.request_focus(filter));
        keyboard_frame(&context, &mut app, vec![]);
        keyboard_frame(&context, &mut app, tap(egui::Key::S, egui::Modifiers::NONE));
        context.memory_mut(|memory| memory.surrender_focus(filter));
        let (_sender, receiver) = mpsc::sync_channel(1);
        app.file_job = Some(receiver);
        keyboard_frame(&context, &mut app, tap(egui::Key::F, find_modifiers()));
        // Hold S across the end of the file job: its repeat must not open.
        keyboard_frame(
            &context,
            &mut app,
            vec![key_event(egui::Key::S, egui::Modifiers::NONE)],
        );
        app.file_job = None;
        let mut repeat = key_event(egui::Key::S, egui::Modifiers::NONE);
        if let egui::Event::Key { repeat, .. } = &mut repeat {
            *repeat = true;
        }
        keyboard_frame(&context, &mut app, vec![repeat]);
        let release = tap(egui::Key::S, egui::Modifiers::NONE).pop().unwrap();
        keyboard_frame(&context, &mut app, vec![release]);
        keyboard_frame(
            &context,
            &mut app,
            tap(egui::Key::S, egui::Modifiers::SHIFT),
        );
        keyboard_frame(&context, &mut app, tap(egui::Key::F, egui::Modifiers::NONE));
        assert_eq!(dialog_kind(&app), None);

        // X still belongs to the selection, and Help lists both search keys.
        keyboard_frame(&context, &mut app, tap(egui::Key::X, egui::Modifiers::NONE));
        assert_eq!(app.tab, Tab::References);
        assert!(app.commands.help().contains(&("S".into(), "Search memory")));
        assert!(
            app.commands.help().contains(&(
                if cfg!(target_os = "macos") {
                    "Cmd+F"
                } else {
                    "Ctrl+F"
                }
                .into(),
                "Search program text"
            ))
        );
    }

    #[test]
    fn search_dialog_submits_only_valid_queries_and_opens_the_search_tab() {
        let context = egui::Context::default();
        let mut app = keyboard_app();
        keyboard_frame(&context, &mut app, vec![]);
        keyboard_frame(&context, &mut app, tap(egui::Key::S, egui::Modifiers::NONE));
        keyboard_frame(&context, &mut app, vec![]);
        // A nibble wildcard is invalid hex: Enter keeps the dialog open.
        keyboard_frame(&context, &mut app, vec![egui::Event::Text("4?".into())]);
        keyboard_frame(
            &context,
            &mut app,
            tap(egui::Key::Enter, egui::Modifiers::NONE),
        );
        assert_eq!(dialog_kind(&app), Some(DialogKind::Memory));
        assert!(app.searches.current.is_none());
        app.search_form.memory_query = "D9 6E A5 ?? B7 C8".into();
        keyboard_frame(
            &context,
            &mut app,
            tap(egui::Key::Enter, egui::Modifiers::NONE),
        );
        assert_eq!(dialog_kind(&app), None);
        assert_eq!(app.tab, Tab::Search);
        let Some(SearchView {
            kind: SearchKind::Memory(memory),
            ..
        }) = &app.searches.current
        else {
            panic!("memory search");
        };
        assert_eq!(memory.pattern, "D9 6E A5 ?? B7 C8");
        assert_eq!(memory.state(), SearchState::Searching);
    }

    /// Answers each page the displayed memory search asks for by scanning
    /// `image` with the production scanner, as the worker would.
    fn deliver_memory_pages(app: &mut DesktopApp, image: &[u8], context: &egui::Context) {
        let info = app.info.clone().unwrap();
        let domain = crate::search::SearchDomain::new(&info.sections, info.file_len).unwrap();
        loop {
            let epoch = app.worker_epoch;
            let Some((_, memory)) = app.searches.memory_page() else {
                break;
            };
            let Some(request) = memory
                .session
                .as_mut()
                .unwrap()
                .next_request(epoch)
                .unwrap()
            else {
                break;
            };
            let page = memory_page(&domain, &request, image);
            let pending = search_pending(app, request);
            app.receive(pending, Response::MemorySearch(page), context);
        }
    }

    fn memory_page(
        domain: &crate::search::SearchDomain,
        request: &Request,
        image: &[u8],
    ) -> crate::search::MemorySearchPage {
        let Request::SearchMemory { spec, .. } = request else {
            panic!("memory search request");
        };
        domain
            .scan(
                image,
                &spec.compile().unwrap(),
                &domain.request_context(request).unwrap(),
            )
            .unwrap()
    }

    fn search_pending(app: &DesktopApp, request: Request) -> Pending {
        Pending {
            id: 7,
            request,
            started: Instant::now(),
            selection: app.selection_generation,
            revision: app.revision,
            byte_origin: (app.selected, app.tab),
            bytes: None,
            result: None,
        }
    }

    fn ascii(text: &str) -> crate::search::MemorySearchSpec {
        crate::search::MemorySearchSpec {
            pattern: crate::search::MemoryPattern::Ascii { text: text.into() },
            match_case: false,
        }
    }

    fn memory_addresses(app: &DesktopApp) -> Vec<u64> {
        match &app.searches.current {
            Some(SearchView {
                kind: SearchKind::Memory(memory),
                ..
            }) => memory.hits().iter().map(|hit| hit.address).collect(),
            _ => Vec::new(),
        }
    }

    fn search_state(app: &DesktopApp) -> Option<SearchState> {
        app.searches.current.as_ref().map(SearchView::state)
    }

    /// hex_app's image: `.text` file bytes 0..0x2200, `.data` 0x2200..0x2220.
    fn marked_image() -> Vec<u8> {
        let mut image = vec![0; 0x2220];
        for (va, text) in [
            (0x1004u64, b"SRCH"),
            (0x1011, b"srch"),
            (0x1ffe, b"sRcH"),
            (0x8004, b"SRCH"),
        ] {
            let offset = if va >= 0x8000 {
                va - 0x8000 + 0x2200
            } else {
                va - 0x1000
            } as usize;
            image[offset..offset + 4].copy_from_slice(text);
        }
        image
    }

    #[test]
    fn memory_hits_open_code_only_with_an_owner_and_exact_hex_spans_across_pages() {
        let context = egui::Context::default();
        let mut app = hex_app();
        let (selected, history) = (app.selected, app.history.clone());
        app.start_memory_search(ascii("srch"), MemoryMode::Ascii, &context);
        assert_eq!(app.tab, Tab::Search);
        // The analyst moves on; completion never switches tabs or selection,
        // and annotation edits do not stale raw byte matches.
        app.tab = Tab::Strings;
        app.edit_annotation(
            0x1040,
            Annotation {
                label: "renamed".into(),
                ..Default::default()
            },
        );
        deliver_memory_pages(&mut app, &marked_image(), &context);
        assert_eq!(search_state(&app), Some(SearchState::Complete));
        assert_eq!(memory_addresses(&app), [0x1004, 0x1011, 0x1ffe, 0x8004]);
        assert_eq!((app.tab, app.selected), (Tab::Strings, selected));
        assert_eq!(app.history, history);

        // An exact PC of the displayed CFG opens through code navigation.
        app.open_search_result(0, &context);
        assert_eq!((app.tab, app.selected), (Tab::Listing, Some(0x1004)));
        assert_eq!(app.view().map(|view| view.address), Some(0x1000));
        assert_eq!(
            app.history.last(),
            Some(&crate::linkage_ui::Place::Code(0x1004))
        );
        // Inside the function's bytes but not an observed instruction: Hex.
        app.open_search_result(1, &context);
        assert_eq!(app.tab, Tab::Hex);
        assert_eq!(app.data_location, Some((0x1011, 4)));
        assert_eq!(app.view().map(|view| view.address), Some(0x1000));
        let pending = deferred_bytes(&mut app);
        let response = byte_payload(&pending, 0x11);
        app.receive(pending, response, &context);
        assert_eq!(app.hex.focused_span(), Some((0x1011, 4)));

        // A span crossing the 0x2000 page keeps its whole exact selection.
        app.open_search_result(2, &context);
        let pending = deferred_bytes(&mut app);
        assert!(matches!(
            pending.request,
            Request::Bytes {
                address: 0x1ffe,
                ..
            }
        ));
        let response = byte_payload(&pending, 0x22);
        app.receive(pending, response, &context);
        assert_eq!(app.hex.selected_bytes(), Some((0x1ffe, vec![0x22; 4])));

        // Back and Forward revisit exact data places.
        app.history_step(false, &context);
        assert_eq!(app.data_location, Some((0x1011, 4)));
        let pending = deferred_bytes(&mut app);
        let response = byte_payload(&pending, 0x11);
        app.receive(pending, response, &context);
        app.history_step(true, &context);
        assert_eq!(app.data_location, Some((0x1ffe, 4)));
        let pending = deferred_bytes(&mut app);
        assert!(matches!(
            pending.request,
            Request::Bytes {
                address: 0x1ffe,
                ..
            }
        ));
        let response = byte_payload(&pending, 0x33);
        app.receive(pending, response, &context);
        assert_eq!(app.hex.selected_bytes(), Some((0x1ffe, vec![0x33; 4])));
        app.history_step(false, &context);
        app.history_step(false, &context);
        assert_eq!(
            app.history[app.history_index],
            crate::linkage_ui::Place::Code(0x1004)
        );
        assert_eq!(app.selected, Some(0x1004));

        // Data outside code also opens in Hex; it never becomes a function.
        let functions = app.info.as_ref().unwrap().functions.clone();
        app.open_search_result(3, &context);
        assert_eq!(app.data_location, Some((0x8004, 4)));
        assert_eq!(app.info.as_ref().unwrap().functions, functions);
    }

    #[test]
    fn interleaved_memory_poll_respects_the_frame_deadline_and_worker_epoch() {
        let context = egui::Context::default();
        let mut app = hex_app();
        app.pending = None;
        let image = marked_image();
        let info = app.info.as_ref().unwrap();
        let domain = crate::search::SearchDomain::new(&info.sections, info.file_len).unwrap();
        app.start_memory_search(ascii("srch"), MemoryMode::Ascii, &context);
        let epoch = app.worker_epoch;
        let request = app
            .searches
            .memory_page()
            .unwrap()
            .1
            .session
            .as_mut()
            .unwrap()
            .next_request(epoch)
            .unwrap()
            .unwrap();
        let page = memory_page(&domain, &request, &image);
        let pending = search_pending(&app, request);
        let reply = WorkerResponse {
            id: pending.id,
            response: Response::MemorySearch(page),
        };
        app.pending = Some(pending);
        let (client, requests) = WorkerClient::with_queued_events(vec![(
            Instant::now(),
            WorkerEvent::Reply(Box::new(reply)),
        )]);
        app.client = Some(client);
        app.advance_ready_search(&context, Instant::now());
        assert!(app.pending.is_some());
        let deadline = Instant::now() + Duration::from_secs(1);
        app.worker_epoch = epoch.wrapping_add(1);
        app.advance_ready_search(&context, deadline);
        assert!(app.pending.is_some());
        assert!(memory_addresses(&app).is_empty());
        app.worker_epoch = epoch;
        app.advance_ready_search(&context, deadline);
        assert!(app.pending.is_none());
        assert!(!memory_addresses(&app).is_empty());
        assert!(requests.try_recv().is_err());
    }

    #[test]
    fn memory_pages_bind_to_search_epoch_and_cancel_requery_or_close_clear_them() {
        let context = egui::Context::default();
        let mut app = hex_app();
        app.pending = None;
        let image = marked_image();
        let info = app.info.clone().unwrap();
        let domain = crate::search::SearchDomain::new(&info.sections, info.file_len).unwrap();
        let next = |app: &mut DesktopApp| {
            let epoch = app.worker_epoch;
            let (_, memory) = app.searches.memory_page().unwrap();
            memory
                .session
                .as_mut()
                .unwrap()
                .next_request(epoch)
                .unwrap()
                .unwrap()
        };

        // Cancel invalidates at once; its late page is dropped.
        app.start_memory_search(ascii("srch"), MemoryMode::Ascii, &context);
        let request = next(&mut app);
        app.pending = Some(search_pending(&app, request.clone()));
        app.cancel_search();
        assert_eq!(search_state(&app), Some(SearchState::Canceled));
        // The bounded page finishes on the same worker instead of a reopen.
        let pending = app.pending.take().expect("in-flight page kept");
        assert!(app.opening.is_none(), "cancel must not reopen the binary");
        let late = memory_page(&domain, &request, &image);
        app.receive(pending, Response::MemorySearch(late), &context);
        assert_eq!(search_state(&app), Some(SearchState::Canceled));
        assert!(memory_addresses(&app).is_empty());

        // A requery's identity differs: the previous query's page is dropped,
        // as is a page from an earlier worker epoch.
        app.start_memory_search(ascii("srch"), MemoryMode::Ascii, &context);
        let old = next(&mut app);
        app.start_memory_search(ascii("srch"), MemoryMode::Ascii, &context);
        let page = memory_page(&domain, &old, &image);
        app.receive(
            search_pending(&app, old),
            Response::MemorySearch(page),
            &context,
        );
        assert_eq!(search_state(&app), Some(SearchState::Searching));
        assert!(memory_addresses(&app).is_empty());
        let request = next(&mut app);
        let page = memory_page(&domain, &request, &image);
        app.worker_epoch += 1;
        app.receive(
            search_pending(&app, request),
            Response::MemorySearch(page),
            &context,
        );
        assert!(memory_addresses(&app).is_empty());

        // A worker replaced with a page in flight resumes from the committed
        // cursor only after the replacement verified the same image.
        app.start_memory_search(ascii("srch"), MemoryMode::Ascii, &context);
        let lost = next(&mut app);
        app.pending = Some(search_pending(&app, lost));
        app.stop_worker_inner();
        assert!(
            app.searches.memory_page().is_none(),
            "waits for verification"
        );
        let Some(SearchView {
            kind: SearchKind::Memory(memory),
            ..
        }) = &mut app.searches.current
        else {
            panic!("memory search");
        };
        assert!(memory.interrupted);
        memory.session.as_mut().unwrap().abandon_page();
        memory.interrupted = false;
        app.worker_epoch += 1;
        deliver_memory_pages(&mut app, &image, &context);
        assert_eq!(memory_addresses(&app), [0x1004, 0x1011, 0x1ffe, 0x8004]);

        // A malformed current page stops the worker and keeps committed hits.
        app.start_memory_search(ascii("srch"), MemoryMode::Ascii, &context);
        let request = next(&mut app);
        let mut page = memory_page(&domain, &request, &image);
        page.hits[0].length += 1;
        app.receive(
            search_pending(&app, request),
            Response::MemorySearch(page),
            &context,
        );
        assert_eq!(search_state(&app), Some(SearchState::Unavailable));
        assert!(app.status.contains("memory search"), "{}", app.status);

        // A protocol error ends only this search, without retrying.
        app.start_memory_search(ascii("srch"), MemoryMode::Ascii, &context);
        let request = next(&mut app);
        app.receive(
            search_pending(&app, request),
            Response::Error {
                message: "no".into(),
            },
            &context,
        );
        assert_eq!(search_state(&app), Some(SearchState::Unavailable));
        assert!(app.searches.memory_page().is_none());

        // Close/new binary/project reopen drop results, dialog and the tab.
        app.tab = Tab::Search;
        app.search_dialog = Some(SearchDialog::new(DialogKind::Text, app.generation));
        app.search_form.text_query = "srch".into();
        app.clear_binary();
        assert!(app.searches.current.is_none() && app.search_dialog.is_none());
        assert!(app.search_form.text_query.is_empty());
        assert_ne!(app.tab, Tab::Search);
    }

    fn wait_for_text(app: &mut DesktopApp, context: &egui::Context) {
        for _ in 0..5000 {
            app.pump_text_search(context);
            if search_state(app) != Some(SearchState::Searching) {
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("text search did not finish");
    }

    fn text_hits(app: &DesktopApp) -> Vec<(crate::search_text::TextSourceKey, Option<u64>)> {
        match &app.searches.current {
            Some(SearchView {
                kind: SearchKind::Text(text),
                ..
            }) => text
                .hits()
                .iter()
                .map(|hit| (hit.key, hit.address))
                .collect(),
            _ => Vec::new(),
        }
    }

    fn text_app() -> DesktopApp {
        let mut app = keyboard_app();
        app.info.as_mut().unwrap().functions[1].name = "srch_fn".into();
        let session = app.session.as_mut().unwrap();
        session.annotations.insert(
            0x1000,
            Annotation {
                label: String::new(),
                comment: "see SRCH4ABA".into(),
                ..Default::default()
            },
        );
        session.annotations.insert(
            0x1010,
            Annotation {
                label: "srch_label".into(),
                ..Default::default()
            },
        );
        app.strings = vec![StringEntry {
            length: None,
            address: 0x1080,
            text: "a srch string".into(),
            encoding: "ascii".into(),
        }];
        app.strings_scanned = true;
        app.rebuild_filter();
        app
    }

    #[test]
    fn text_search_finds_loaded_sources_and_goes_stale_only_when_they_change() {
        use crate::search_text::{TextSearchSpec, TextSourceKey, TextSources};
        let context = egui::Context::default();
        let mut app = text_app();
        let spec = |sources| TextSearchSpec {
            query: "SRCH".into(),
            match_case: false,
            sources,
        };
        app.start_text_search(spec(TextSources::ALL));
        app.tab = Tab::Listing;
        wait_for_text(&mut app, &context);
        assert_eq!(
            text_hits(&app),
            [
                (TextSourceKey::Comment(0x1000), Some(0x1000)),
                (TextSourceKey::Label(0x1010), Some(0x1010)),
                (TextSourceKey::Name(0x1040), Some(0x1040)),
                (TextSourceKey::String(0), Some(0x1080)),
            ]
        );
        // The import/export table was never adopted: Partial, not Complete.
        assert_eq!(search_state(&app), Some(SearchState::Partial));
        assert_eq!((app.tab, app.selected), (Tab::Listing, Some(0x1000)));

        // Selection alone never stales text results.
        app.select_instruction(0x1040);
        app.pump_text_search(&context);
        assert_eq!(search_state(&app), Some(SearchState::Partial));

        // Labels and comments alone are complete loaded sources.
        app.start_text_search(spec(TextSources(
            TextSources::LABELS.0 | TextSources::COMMENTS.0,
        )));
        wait_for_text(&mut app, &context);
        assert_eq!(search_state(&app), Some(SearchState::Complete));
        assert_eq!(text_hits(&app).len(), 2);

        // Exact destinations: a label at a non-entry code byte opens Hex, a
        // known entry opens code, a string preview start opens Hex.
        app.start_text_search(spec(TextSources::ALL));
        wait_for_text(&mut app, &context);
        app.open_search_result(1, &context);
        assert_eq!((app.tab, app.data_location), (Tab::Hex, Some((0x1010, 1))));
        app.open_search_result(2, &context);
        assert_eq!(app.selected, Some(0x1040));
        assert_eq!(app.data_location, None);
        app.open_search_result(3, &context);
        assert_eq!(app.data_location, Some((0x1080, 1)));
        app.pump_text_search(&context);
        assert_eq!(search_state(&app), Some(SearchState::Partial));

        // Source edits make results stale; they are never silently refreshed.
        app.edit_annotation(
            0x1020,
            Annotation {
                comment: "srch".into(),
                ..Default::default()
            },
        );
        app.pump_text_search(&context);
        assert_eq!(search_state(&app), Some(SearchState::Stale));
        assert_eq!(text_hits(&app).len(), 4);
        app.undo(&context);
        app.pump_text_search(&context);
        assert_eq!(search_state(&app), Some(SearchState::Stale));
        for change in 0..3 {
            app.start_text_search(spec(TextSources::ALL));
            wait_for_text(&mut app, &context);
            match change {
                0 => app.rebuild_filter(),
                1 => {
                    app.source_epochs.bump_strings();
                }
                _ => app.fail_linkage(),
            }
            app.pump_text_search(&context);
            assert_eq!(search_state(&app), Some(SearchState::Stale), "{change}");
        }

        // A change during capture or matching stops it as Stale; Cancel keeps
        // whatever was committed and a newer query replaces an older job.
        app.start_text_search(spec(TextSources::ALL));
        app.pump_text_search(&context);
        app.symbol_revision += 1;
        app.pump_text_search(&context);
        assert_eq!(search_state(&app), Some(SearchState::Stale));
        app.start_text_search(spec(TextSources::ALL));
        app.pump_text_search(&context);
        app.cancel_search();
        assert_eq!(search_state(&app), Some(SearchState::Canceled));
        app.start_text_search(spec(TextSources::STRINGS));
        wait_for_text(&mut app, &context);
        assert_eq!(text_hits(&app), [(TextSourceKey::String(0), Some(0x1080))]);
    }

    #[test]
    fn text_search_shares_adopted_linkage_and_opens_declared_places() {
        use crate::search_text::{TextSearchSpec, TextSourceKey, TextSources};
        let context = egui::Context::default();
        let (mut app, table) = linkage_app(&"a".repeat(64));
        app.client = None;
        adopt_linkage(&mut app, &table);
        let linkage = app.linkage.prepared().unwrap().shared_linkage();
        let export = linkage
            .exports
            .iter()
            .find(|export| export.target.code() && export.raw.is_some())
            .expect("fixture code export");
        let (id, name) = (export.id, export.raw.clone().unwrap());
        app.start_text_search(TextSearchSpec {
            query: name.clone(),
            match_case: true,
            sources: TextSources::EXPORTS,
        });
        wait_for_text(&mut app, &context);
        // The fixture table records a gap, so its names are a partial source.
        assert_eq!(search_state(&app), Some(SearchState::Partial));
        let index = text_hits(&app)
            .iter()
            .position(|(key, _)| *key == TextSourceKey::Export(id))
            .expect("export hit");
        let place =
            crate::linkage_ui::destination(&linkage, crate::linkage_ui::LinkageItem::Export(id), 8)
                .unwrap();
        app.open_search_result(index, &context);
        assert_eq!(app.history.last(), Some(&place));
        // A replaced table no longer resolves captured linkage identities.
        app.fail_linkage();
        app.pump_text_search(&context);
        assert_eq!(search_state(&app), Some(SearchState::Stale));
        let view = app.searches.current.as_ref().unwrap();
        assert!(app.search_target(view, index, true).is_none());
    }

    fn desktop_frame(
        context: &egui::Context,
        app: &mut DesktopApp,
        events: Vec<egui::Event>,
    ) -> egui::FullOutput {
        let time = context.input(|input| input.time) + 0.05;
        let mut output = context.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1280.0, 800.0),
                )),
                time: Some(time),
                focused: true,
                events,
                ..Default::default()
            },
            |ui| app.draw(ui),
        );
        output.textures_delta.clear();
        output
    }

    /// Each pointer or key event in its own frame, as a desktop delivers them.
    fn desktop_events(
        context: &egui::Context,
        app: &mut DesktopApp,
        events: impl IntoIterator<Item = egui::Event>,
    ) {
        for event in events {
            desktop_frame(context, app, vec![event]);
        }
        desktop_frame(context, app, vec![]);
    }

    #[test]
    fn opened_search_hits_leave_listing_clicks_keys_and_shortcuts_working_after_back() {
        let context = egui::Context::default();
        theme::install(&context);
        context.set_pixels_per_point(1.25);
        context.all_styles_mut(|style| style.animation_time = 0.0);
        let mut app = hex_app();
        app.pending = None;
        app.client = None;
        app.tab = Tab::Listing;
        app.select_instruction(0x1000);
        desktop_frame(&context, &mut app, vec![]);

        // S, choose ASCII, type into the field, then Return.
        desktop_events(&context, &mut app, tap(egui::Key::S, egui::Modifiers::NONE));
        assert!(app.search_dialog.is_some());
        let output = desktop_frame(&context, &mut app, vec![]);
        let ascii = text_position(&output, "ASCII", 1);
        let hex = text_position(&output, "Hex", 1);
        let click = |app: &mut DesktopApp, point| {
            desktop_events(&context, app, pointer_events(point));
        };
        click(&mut app, ascii);
        assert_eq!(app.search_form.memory_mode, MemoryMode::Ascii);
        click(&mut app, egui::pos2(hex.x + 40.0, hex.y + 28.0));
        for ch in "srch".chars() {
            let key = egui::Key::from_name(&ch.to_string()).unwrap();
            let mut events = tap(key, egui::Modifiers::NONE);
            events.insert(1, egui::Event::Text(ch.into()));
            desktop_events(&context, &mut app, events);
        }
        assert_eq!(app.search_form.memory_query, "srch");
        desktop_events(
            &context,
            &mut app,
            tap(egui::Key::Enter, egui::Modifiers::NONE),
        );
        assert!(app.search_dialog.is_none());
        deliver_memory_pages(&mut app, &marked_image(), &context);
        assert_eq!(app.tab, Tab::Search);

        let no_focus = |context: &egui::Context| context.memory(|memory| memory.focused());
        let listing_click_and_keys = |app: &mut DesktopApp| {
            assert_eq!((app.tab, app.selected), (Tab::Listing, Some(0x1000)));
            assert_eq!(no_focus(&context), None);
            assert!(!app.navigation_shortcuts_blocked(&context));
            desktop_events(&context, app, tap(egui::Key::Space, egui::Modifiers::NONE));
            assert_eq!(app.tab, Tab::Graph);
            desktop_events(&context, app, tap(egui::Key::Space, egui::Modifiers::NONE));
            assert_eq!(app.tab, Tab::Listing);
            let output = desktop_frame(&context, app, vec![]);
            let row = text_position(&output, "00001004", 3);
            click(app, row);
            assert_eq!(app.selected, Some(0x1004));
            desktop_events(
                &context,
                app,
                tap(egui::Key::ArrowDown, egui::Modifiers::NONE),
            );
            assert_eq!(app.selected, Some(0x1008));
            app.select_instruction(0x1000);
        };

        // Double-click, then Enter on the selected row, then the context menu.
        let output = desktop_frame(&context, &mut app, vec![]);
        let row = text_position(&output, "00001011", 3);
        let [moved, press, release] = <[egui::Event; 3]>::try_from(pointer_events(row)).unwrap();
        for open in 0..3 {
            app.tab = Tab::Search;
            desktop_frame(&context, &mut app, vec![]);
            match open {
                0 => desktop_events(
                    &context,
                    &mut app,
                    [
                        moved.clone(),
                        press.clone(),
                        release.clone(),
                        press.clone(),
                        release.clone(),
                    ],
                ),
                1 => {
                    assert_eq!(app.searches.table.selected, Some(1));
                    desktop_events(
                        &context,
                        &mut app,
                        tap(egui::Key::Enter, egui::Modifiers::NONE),
                    );
                }
                _ => {
                    desktop_events(&context, &mut app, secondary_events(row));
                    let output = desktop_frame(&context, &mut app, vec![]);
                    // The menu item, not the toolbar's "Open…".
                    let open = output
                        .shapes
                        .iter()
                        .rev()
                        .find_map(|shape| match &shape.shape {
                            egui::epaint::Shape::Text(text) if text.galley.text() == "Open" => {
                                Some(text.pos + text.galley.rect.center().to_vec2())
                            }
                            _ => None,
                        })
                        .expect("context menu Open");
                    click(&mut app, open);
                }
            }
            assert_eq!(
                (app.tab, app.data_location),
                (Tab::Hex, Some((0x1011, 4))),
                "open {open}"
            );
            desktop_events(
                &context,
                &mut app,
                tap(egui::Key::ArrowLeft, egui::Modifiers::ALT),
            );
            listing_click_and_keys(&mut app);
            // Forward returns to the exact span, and Back again restores input.
            desktop_events(
                &context,
                &mut app,
                tap(egui::Key::ArrowRight, egui::Modifiers::ALT),
            );
            assert_eq!((app.tab, app.data_location), (Tab::Hex, Some((0x1011, 4))));
            desktop_events(
                &context,
                &mut app,
                tap(egui::Key::ArrowLeft, egui::Modifiers::ALT),
            );
            listing_click_and_keys(&mut app);
        }
        // Search shortcuts still open their dialogs.
        desktop_events(
            &context,
            &mut app,
            tap(egui::Key::F, egui::Modifiers::COMMAND),
        );
        assert!(app.search_dialog.is_some());
    }

    fn search_frame(
        context: &egui::Context,
        app: &mut DesktopApp,
        width: f32,
        events: Vec<egui::Event>,
    ) -> egui::FullOutput {
        let time = context.input(|input| input.time) + 0.05;
        let mut output = context.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1000.0, 600.0),
                )),
                time: Some(time),
                events,
                ..Default::default()
            },
            |root| {
                egui::Panel::left("search-test")
                    .exact_size(width)
                    .frame(egui::Frame::NONE)
                    .show(root, |ui| app.search_panel(ui));
            },
        );
        output.textures_delta.clear();
        output
    }

    fn texts(output: &egui::FullOutput) -> Vec<(&egui::epaint::TextShape, egui::Rect)> {
        output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::epaint::Shape::Text(text) => Some((text, shape.clip_rect)),
                _ => None,
            })
            .collect()
    }

    fn scrollbars(output: &egui::FullOutput) -> Vec<egui::Rect> {
        output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::epaint::Shape::Rect(rect)
                    if rect.rect.width().min(rect.rect.height()) < 20.0
                        && rect.rect.width().max(rect.rect.height()) > 60.0 =>
                {
                    Some(rect.rect)
                }
                _ => None,
            })
            .collect()
    }

    #[test]
    fn search_results_fit_narrow_and_wide_panes_at_fractional_scale() {
        use crate::search_text::{TextSearchSpec, TextSources};
        for (memory, rows) in [(true, 3usize), (true, 4000), (false, 4)] {
            for width in [150.0, 230.0, 431.0, 760.0] {
                let context = egui::Context::default();
                theme::install(&context);
                context.set_pixels_per_point(1.25);
                context.all_styles_mut(|style| style.animation_time = 0.0);
                let mut app = if memory { hex_app() } else { text_app() };
                if memory {
                    app.pending = None;
                    let mut image = marked_image();
                    if rows > 4 {
                        image[..rows].fill(b'A');
                    } else {
                        image[4..8].fill(0);
                    }
                    let query = if rows > 4 { "A" } else { "srch" };
                    app.start_memory_search(ascii(query), MemoryMode::Ascii, &context);
                    deliver_memory_pages(&mut app, &image, &context);
                } else {
                    app.start_text_search(TextSearchSpec {
                        query: "srch".into(),
                        match_case: false,
                        sources: TextSources::ALL,
                    });
                    wait_for_text(&mut app, &context);
                }
                assert_eq!(app.searches.current.as_ref().unwrap().count(), rows);
                search_frame(&context, &mut app, width, vec![]);
                let output = search_frame(&context, &mut app, width, vec![]);
                let again = search_frame(&context, &mut app, width, vec![]);
                assert_eq!(
                    scrollbars(&output),
                    scrollbars(&again),
                    "{width}: no scrollbar flicker"
                );
                let shapes = texts(&output);
                let mut headings: Vec<_> = shapes
                    .iter()
                    .filter(|(text, _)| {
                        ["Address", "Section", "Match", "Kind", "Text"]
                            .contains(&text.galley.text())
                    })
                    .map(|(text, _)| text.galley.rect.translate(text.pos.to_vec2()))
                    // The column strip lies below the query/state header.
                    .filter(|rect| rect.top() > theme::ROW_HEIGHT + 4.0)
                    .collect();
                headings.sort_by(|a, b| a.left().total_cmp(&b.left()));
                assert!(headings.len() >= 2, "{width}: {headings:?}");
                for pair in headings.windows(2) {
                    assert!(pair[0].right() + 2.0 < pair[1].left(), "{width}: {pair:?}");
                }
                // Every cell is one clipped line; addresses are monospace and
                // names, kinds, sections and text use the body font.
                let mut proportional = 0;
                for (text, clip) in &shapes {
                    let galley_text = text.galley.text();
                    if galley_text.is_empty() {
                        continue;
                    }
                    assert_eq!(text.galley.rows.len(), 1, "{width}: {galley_text}");
                    assert!(
                        clip.right() <= width + 0.5,
                        "{width}: {galley_text} {clip:?}"
                    );
                    let family = &text.galley.job.sections[0].format.font_id.family;
                    if galley_text.chars().all(|c| c.is_ascii_hexdigit()) && galley_text.len() == 8
                    {
                        assert_eq!(*family, egui::FontFamily::Monospace, "{galley_text}");
                    }
                    if ["String", "Label", ".text", "Name", "Comment"].contains(&galley_text)
                        || galley_text.to_lowercase().contains("srch")
                        || (rows > 4 && galley_text == "A")
                    {
                        assert_eq!(*family, egui::FontFamily::Proportional, "{galley_text}");
                        proportional += 1;
                    }
                }
                assert!(proportional > 0, "{width}");
                // Rows keep the shared fixed pitch and stable hit targets.
                let rows_y: Vec<f32> = shapes
                    .iter()
                    .filter(|(text, _)| {
                        text.galley.text().chars().all(|c| c.is_ascii_hexdigit())
                            && text.galley.text().len() == 8
                    })
                    .map(|(text, _)| text.galley.rect.translate(text.pos.to_vec2()).center().y)
                    .collect();
                assert!(!rows_y.is_empty(), "{width}");
                for pair in rows_y.windows(2) {
                    assert!(
                        ((pair[1] - pair[0]) - theme::ROW_HEIGHT).abs() < 0.5,
                        "{width}: {rows_y:?}"
                    );
                }
                // A single click selects locally; it never navigates.
                if let Some(first) = rows_y.first() {
                    let (tab, selected) = (app.tab, app.selected);
                    let point = egui::pos2(width * 0.5, *first);
                    search_frame(&context, &mut app, width, pointer_events(point));
                    search_frame(&context, &mut app, width, vec![]);
                    assert_eq!(app.searches.table.selected, Some(0), "{width}");
                    assert_eq!((app.tab, app.selected), (tab, selected));
                    let output = search_frame(&context, &mut app, width, vec![]);
                    assert!(selection_fill_at(&output, point), "{width}");
                }
            }
        }
    }

    #[test]
    fn graph_selection_sync_after_preview_boundary() {
        let context = egui::Context::default();
        theme::install(&context);
        let mut app = keyboard_app();
        app.tab = Tab::Graph;
        let pc = |row: u64| 0x1000 + row * 4;
        show_view(
            &mut app,
            FunctionView {
                address: 0x1000,
                blocks: vec![BasicBlock {
                    address: 0x1000,
                    instructions: (0..40)
                        .map(|row| Instruction {
                            address: pc(row),
                            bytes: vec![0x90],
                            mnemonic: "mov".into(),
                            operands: format!("r{row}, 1"),
                        })
                        .collect(),
                }],
                edges: vec![],
                calls: vec![],
                warnings: vec![],
            },
        );
        let source = "int entry() {\n  a = 1;\n  return b + c;\n}\n";
        let late = source.find("a = 1").unwrap();
        let shared = source.find("return").unwrap();
        show_code(
            &mut app,
            source,
            vec![
                CodeMapping {
                    start: late,
                    end: late + 6,
                    addresses: vec![pc(30)],
                },
                CodeMapping {
                    start: shared,
                    end: shared + 13,
                    addresses: vec![pc(9), pc(10)],
                },
            ],
            SemanticInfo::default(),
        );
        let draw = |app: &mut DesktopApp, events| {
            let time = context.input(|input| input.time) + 0.5;
            let mut output = context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1000.0, 700.0),
                    )),
                    time: Some(time),
                    events,
                    ..Default::default()
                },
                |ui| app.main_panel(ui),
            );
            output.textures_delta.clear();
            output
        };
        let row = |output: &egui::FullOutput, address: u64| {
            output.shapes.iter().find_map(|shape| match &shape.shape {
                egui::epaint::Shape::Text(text)
                    if text.galley.text().starts_with(&format!("{address:08x}  ")) =>
                {
                    Some(text.clone())
                }
                _ => None,
            })
        };
        let highlights = |output: &egui::FullOutput| {
            output
                .shapes
                .iter()
                .filter(|shape| {
                    matches!(&shape.shape,
                    egui::epaint::Shape::Rect(rect) if rect.fill == theme::CURRENT_LINE)
                })
                .count()
        };
        draw(&mut app, vec![]);
        // Row 9 was past the old eight-row preview.
        let output = draw(&mut app, vec![]);
        let text = row(&output, pc(9)).expect("row 9 is painted");
        draw(&mut app, pointer_events(text.pos + egui::vec2(30.0, 4.0)));
        assert_eq!(app.selected, Some(pc(9)));
        assert_eq!(
            app.semantic.ranges.as_slice(),
            std::slice::from_ref(&(shared..shared + 13))
        );
        // A shared expression relates both of its rows; overlays keep the
        // instruction text colors.
        app.select_decompiled_byte(shared + 1);
        assert_eq!(
            app.semantic.addresses,
            std::collections::BTreeSet::from([pc(9), pc(10)])
        );
        let output = draw(&mut app, vec![]);
        assert_eq!(highlights(&output), 2);
        for address in [pc(9), pc(10)] {
            let text = row(&output, address).unwrap();
            assert!(
                text.galley
                    .job
                    .sections
                    .iter()
                    .all(|section| section.format.color == theme::TEXT)
            );
        }
        // Reverse selection reveals the exact late instruction.
        app.select_decompiled_byte(late + 1);
        assert_eq!(app.selected, Some(pc(30)));
        let output = draw(&mut app, vec![]);
        let text = row(&output, pc(30)).expect("late row revealed");
        assert_eq!(highlights(&output), 1);
        // An unmapped row clears the previous source ranges.
        let below = row(&output, pc(31)).expect("neighbouring row visible");
        assert!(below.pos.y > text.pos.y);
        draw(&mut app, pointer_events(below.pos + egui::vec2(30.0, 4.0)));
        assert_eq!(app.selected, Some(pc(31)));
        assert!(app.semantic.ranges.is_empty());
        assert_eq!(
            app.semantic.addresses,
            std::collections::BTreeSet::from([pc(31)])
        );
    }
    #[test]
    fn debug_actions_respect_file_open_and_signature_guards() {
        let context = egui::Context::default();
        for guard in 0..4 {
            let mut app = keyboard_app();
            let revision = app.revision;
            let (_tx, rx) = mpsc::sync_channel(1);
            match guard {
                0 => app.file_job = Some(rx),
                1 => {
                    app.opening = Some(Opening {
                        inspected: None,
                        path: PathBuf::from("pending"),
                        preserve: false,
                        follow: None,
                        revision,
                        follow_origin: app.request_origin(),
                    })
                }
                2 => {
                    app.signature_replay = Some(SignatureReplay {
                        types: None,
                        signatures: vec![],
                        context: String::new(),
                        generation: app.generation,
                        revision,
                        epoch: 0,
                        sent: false,
                    })
                }
                _ => {
                    app.signature_change = Some(SignatureChange {
                        function: 0x1000,
                        before: None,
                        signatures: vec![],
                        generation: app.generation,
                        revision,
                        selection: 0,
                        epoch: 0,
                        undone: None,
                    })
                }
            }
            assert!(!app.debug_actions_enabled());
            app.set_debug_info(false, &context);
            app.choose_debug_info(&context);
            assert!(app.use_debug_info);
            assert_eq!(app.revision, revision);
            assert!(app.debug_path.is_none());
        }
    }

    #[test]
    fn replacement_debug_state_retires_only_stale_displayed_code() {
        use crate::debug_info::{DebugFormat, DebugStatus, DebugSummary};

        let mut app = semantic_app();
        let mut fresh = app.info.clone().unwrap();
        let debug = DebugSummary {
            state: "debug-v1".into(),
            functions: 1,
            format: DebugFormat::Dwarf,
            status: DebugStatus::Applied,
            source: None,
            names: Vec::new(),
        };
        app.debug_state = debug.state.clone();
        let code = app.code.clone().unwrap();
        app.record_debug_open_outcome(&mut fresh, true, true, Some(debug.clone()));
        assert!(Arc::ptr_eq(&code, app.code.as_ref().unwrap()));
        assert!(!app.semantic.mappings.is_empty());

        app.record_debug_open_outcome(&mut fresh, false, true, None);
        assert!(app.debug_state.is_empty());
        assert!(app.code.is_none() && app.semantic.mappings.is_empty());
        assert_eq!(app.view().unwrap().address, 0x1000);

        app.auto_decompile = false;
        app.pending_type_refresh = Some(0x1000);
        app.record_debug_open_outcome(&mut fresh, true, true, Some(debug));
        assert_eq!(app.debug_state, "debug-v1");
        assert_eq!(app.pending_type_refresh, Some(0x1000));
    }

    #[test]
    fn debug_toggle_discards_late_pseudocode_and_chooser_results() {
        let mut app = keyboard_app();
        let context = egui::Context::default();
        app.results.open(&"a".repeat(64), &[]);
        app.results.set_debug_state("debug-v1");
        let stale = app.results.binding(0x1000, String::new());
        app.set_debug_info(false, &context);
        assert!(!app.use_debug_info);
        let pending = Pending {
            id: 1,
            request: Request::Decompile { address: 0x1000 },
            started: Instant::now(),
            selection: app.selection_generation,
            revision: app.revision,
            byte_origin: (app.selected, app.tab),
            bytes: None,
            result: stale,
        };
        app.receive(
            pending,
            Response::Decompiled {
                address: 0x1000,
                text: "late debug result".into(),
                mappings: vec![],
                semantics: Default::default(),
            },
            &context,
        );
        assert!(app.decompiled().is_empty());
        let (tx, rx) = mpsc::sync_channel(1);
        tx.send(FileEvent::DebugChosen {
            generation: app.generation.wrapping_sub(1),
            revision: app.revision,
            path: Some(PathBuf::from("untrusted")),
        })
        .unwrap();
        app.file_job = Some(rx);
        app.poll_files(&context);
        assert!(app.debug_path.is_none());
    }

    #[test]
    fn empty_and_project_launch_wait_for_the_native_ui() {
        for path in [None, Some(PathBuf::from("example.GRPROJ"))] {
            let (context, _) = DesktopApp::prepare_launch(path, Default::default());
            assert!(context.is_none());
        }
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn opening_during_first_paint_preserves_dispatch_time_and_rejects_stale_workers() {
        let directory = tempfile::tempdir().unwrap();
        let binary = directory.path().join("sample");
        #[cfg(target_os = "linux")]
        assert!(
            std::process::Command::new("gcc")
                .args(["-O0", "-g", "tests/fixtures/sample.c", "-o"])
                .arg(&binary)
                .status()
                .unwrap()
                .success()
        );
        #[cfg(windows)]
        std::fs::write(&binary, crate::analysis::tests::elf_fixture()).unwrap();
        let (context, mut app) = DesktopApp::preload_binary(binary.clone());
        assert!(
            app.initial_path.is_none(),
            "first paint must not open twice"
        );
        let stale = app.file_job.take().unwrap().recv_timeout(DEADLINE).unwrap();
        assert!(matches!(
            &stale,
            FileEvent::WorkerStarted { result: Ok(_), .. }
        ));
        app.start_open(binary, false, None, &context);
        let mut current = app.file_job.take().unwrap().recv_timeout(DEADLINE).unwrap();
        app.apply_file_event(stale, &context);
        assert!(app.client.is_none() && app.pending.is_none() && app.opening.is_some());

        // Without running a UI pass, the new worker must already be able
        // to return Open. Consume that reply here, then adopt it normally.
        let FileEvent::WorkerStarted {
            result: Ok(job), ..
        } = &mut current
        else {
            panic!("worker failed to start");
        };
        let (client, pending) = job.as_mut();
        let started = pending.started;
        let reply = loop {
            match client.poll() {
                Some(WorkerEvent::Reply(reply)) => break reply,
                Some(WorkerEvent::Failed(error)) => panic!("{error}"),
                None => {
                    assert!(started.elapsed() < DEADLINE, "Open waited for the UI");
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        };
        assert!(matches!(reply.response, Response::Opened { .. }));
        app.apply_file_event(current, &context);
        let pending = app.pending.as_ref().unwrap();
        assert_eq!((pending.id, pending.started), (reply.id, started));
        app.receive_worker_reply(*reply, &context);
        assert!(
            app.info.is_some() && app.opening.is_none(),
            "{}",
            app.status
        );

        // The first-open prompt can send the initial graph without waiting
        // for the next poll_worker, but only with a completed cache binding.
        let deadline = Instant::now() + DEADLINE;
        while app.pending.is_none() {
            context
                .run_ui(egui::RawInput::default(), |_| app.analyze_window(&context))
                .textures_delta
                .clear();
            assert!(Instant::now() < deadline, "initial graph was never sent");
        }
        let graph = app.pending.as_ref().unwrap();
        assert!(matches!(graph.request, Request::Graph { .. }));
        assert!(app.results.current(graph.result.as_ref()));
    }

    fn take_worker_start(app: &mut DesktopApp) -> FileEvent {
        let event = app
            .file_job
            .take()
            .expect("expected a worker startup job")
            .recv_timeout(DEADLINE)
            .expect("worker startup job did not return an event");
        let FileEvent::WorkerStarted { result: Ok(_), .. } = &event else {
            panic!(
                "worker startup failed: {:?}",
                match event {
                    FileEvent::WorkerStarted {
                        result: Err(error), ..
                    } => error,
                    _ => "unexpected file event".into(),
                }
            );
        };
        event
    }

    fn receive_worker_start(app: &mut DesktopApp, context: &egui::Context) {
        let event = take_worker_start(app);
        app.apply_file_event(event, context);
    }

    #[test]
    fn managed_scheduler_desktop_timeout_recovers_inference_only_without_a_skip() {
        // The recovery starts a real worker.
        test_worker().unwrap_or_else(|error| panic!("{error}"));
        let mut app = keyboard_app();
        let context = egui::Context::default();
        show_view(
            &mut app,
            FunctionView {
                address: 0x1000,
                blocks: Vec::new(),
                edges: Vec::new(),
                calls: Vec::new(),
                warnings: Vec::new(),
            },
        );
        app.binary_path = Some(std::env::current_exe().unwrap());
        app.debug_state = "debug-v5".into();
        app.use_debug_info = true;
        // A legacy saved skip of another function is carried unchanged.
        app.debug_skip = vec![0x2000];
        let revision = app.revision;
        app.pending = Some(Pending {
            id: 1,
            request: Request::Decompile { address: 0x1000 },
            started: Instant::now() - DEADLINE - Duration::from_millis(1),
            selection: app.selection_generation,
            revision: app.revision,
            byte_origin: (app.selected, app.tab),
            bytes: None,
            result: None,
        });
        app.poll_worker(&context);
        // Debug info stays on; a stop records no skip and dirties nothing.
        assert!(app.use_debug_info);
        assert_eq!(app.debug_skip, [0x2000]);
        assert!(app.recovery_waiting());
        assert!(
            app.analysis_cancellable(),
            "Cancel stays available while starting"
        );
        assert_eq!(app.revision, revision);
        assert_eq!(app.status, RECOVERY_STATUS);
        receive_worker_start(&mut app, &context);
        assert!(matches!(
            app.pending.as_ref().map(|p| &p.request),
            Some(Request::Open { debug, .. }) if debug.enabled && debug.skip == [0x2000]
        ));
        // Only one recovery is in flight at a time.
        assert!(!app.retry_debug_decompile(true, &context));
        // The recovery is the follow-up itself, bound to this replacement.
        let follow = app.opening.as_mut().unwrap().follow.take().unwrap();
        assert!(matches!(
            &follow.intent,
            ScheduledAction::Recover(retry) if retry.epoch == Some(app.worker_epoch)
                && retry.address == 0x1000 && !retry.refresh
        ));
        // Another function's Decompile is an ordinary request.
        app.pending = None;
        app.send_direct(Request::Decompile { address: 0x3000 });
        assert!(app.sent_intent.is_none());
        app.pending = None;
        let origin = app.request_origin();
        app.send_action(follow, origin);
        let id = app.pending.as_ref().unwrap().id;
        assert!(matches!(app.sent_intent, Some((sent, ScheduledAction::Recover(_))) if sent == id));
        assert_eq!(
            app.sent_decompiles
                .iter()
                .map(|sent| (sent.address, sent.inference_only, sent.refresh))
                .collect::<Vec<_>>(),
            [(0x3000, false, false), (0x1000, true, false)]
        );
        // The recovery failing too is the ordinary error: no second
        // recovery, and the saved skips and revision are unchanged.
        assert!(!app.retry_debug_decompile(true, &context));
        app.debug_retry_failed();
        assert!(app.sent_intent.is_none() && !app.recovery_waiting());
        assert_eq!(app.debug_skip, [0x2000]);
        assert_eq!(app.revision, revision);
        assert!(app.use_debug_info);
        app.client.take().unwrap().stop_and_wait().unwrap();
        app.stop_worker();
        app.opening = None;
        app.info = Some(crate::linkage_ui::fixture::info(&"a".repeat(64)));
        assert!(app.debug_actions_enabled());
        app.set_debug_info(true, &context);
        assert!(app.debug_skip.is_empty(), "re-enabling withdraws skips");
        receive_worker_start(&mut app, &context);
        app.client.take().unwrap().stop_and_wait().unwrap();
    }

    #[test]
    fn managed_scheduler_desktop_rejected_failures_never_start_a_recovery() {
        let mut app = keyboard_app();
        let context = egui::Context::default();
        show_view(
            &mut app,
            FunctionView {
                address: 0x1000,
                blocks: Vec::new(),
                edges: Vec::new(),
                calls: Vec::new(),
                warnings: Vec::new(),
            },
        );
        app.binary_path = Some(PathBuf::from("binary"));
        app.debug_state = "debug-v5".into();
        app.use_debug_info = true;
        app.pending = Some(Pending {
            id: 1,
            request: Request::Decompile { address: 0x1000 },
            started: Instant::now(),
            selection: app.selection_generation,
            revision: app.revision,
            byte_origin: (app.selected, app.tab),
            bytes: None,
            result: None,
        });
        // A rejected reply (not a stop) is never retried.
        assert!(!app.retry_debug_decompile(false, &context));
        // A function no longer shown is reported normally.
        app.selection_generation = app.selection_generation.wrapping_add(1);
        assert!(!app.retry_debug_decompile(true, &context));
        assert!(app.debug_skip.is_empty() && !app.recovery_waiting());
        assert!(app.pending.is_some(), "the current worker is kept");
    }

    /// A recovery renders inference-only only as the follow-up its own
    /// replacement worker dispatches, in its original context. Refresh,
    /// navigation (also to cached functions), data navigation and annotation
    /// edits retire it; Cancel stops it while its worker is still starting.
    #[cfg(target_os = "linux")]
    #[test]
    fn managed_scheduler_desktop_recovery_is_bound_through_reopen_and_dispatch() {
        let directory = tempfile::tempdir().unwrap();
        let binary = directory.path().join("sample");
        assert!(
            std::process::Command::new("gcc")
                .args(["-O0", "-g", "tests/fixtures/sample.c", "-o"])
                .arg(&binary)
                .status()
                .unwrap()
                .success()
        );
        test_worker().unwrap_or_else(|error| panic!("{error}"));
        let context = egui::Context::default();
        let mut app = DesktopApp::empty(None);
        let settle = |app: &mut DesktopApp| {
            let deadline = Instant::now() + Duration::from_secs(60);
            loop {
                // A settlement is applied only after its baseline's pass.
                context
                    .run_ui(egui::RawInput::default(), |_| {})
                    .textures_delta
                    .clear();
                app.poll_graph_preparation(&context);
                app.poll_worker(&context);
                if app.pending.is_none()
                    && app.opening.is_none()
                    && app.file_job.is_none()
                    && app.queue.is_empty()
                    && app.preparing_baseline.is_none()
                    && app.upgrade.is_none()
                    && app.signature_replay.is_none()
                    && !app.results.preparing()
                    && !app.graph_preparation.awaits(|_| true)
                {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "did not settle: {} {:?}",
                    app.status,
                    (
                        app.pending.as_ref().map(|p| request_task(&p.request)),
                        app.opening.is_some(),
                        app.file_job.is_some(),
                        app.queue.len(),
                        app.preparing_baseline.is_some(),
                        app.upgrade.is_some(),
                        app.signature_replay.is_some(),
                        app.results.preparing(),
                        app.graph_preparation.awaits(|_| true),
                    )
                );
                assert!(app.client.is_some(), "worker stopped: {}", app.status);
                std::thread::sleep(Duration::from_millis(2));
            }
        };
        app.start_open(binary, false, None, &context);
        receive_worker_start(&mut app, &context);
        settle(&mut app);
        app.analyze_prompt = None;
        assert!(app.use_debug_info && !app.debug_state.is_empty());
        let function = |app: &DesktopApp, name: &str| {
            app.info
                .as_ref()
                .unwrap()
                .functions
                .iter()
                .find(|f| f.name == name)
                .unwrap()
                .address
        };
        let main = function(&app, "main");
        let other = function(&app, "decode_xor");
        for address in [other, main] {
            app.navigate(address, true, &context);
            settle(&mut app);
        }
        // Main's Decompiles recorded at the physical send seam since `mark`:
        // `(inference_only, refresh)` of each wire Prepare, and how many were
        // adopted from the decision cache instead.
        let sends = |app: &DesktopApp, mark: usize| -> (Vec<(bool, bool)>, usize) {
            let main_sends = app.sent_decompiles[mark..]
                .iter()
                .filter(|sent| sent.address == main);
            (
                main_sends
                    .clone()
                    .filter(|sent| !sent.cached)
                    .map(|sent| (sent.inference_only, sent.refresh))
                    .collect(),
                main_sends.filter(|sent| sent.cached).count(),
            )
        };
        // Stops main's Decompile before a baseline (a missed deadline), which
        // starts the replacement worker with the recovery as its follow-up.
        // A Refresh stop uses the real sent Refresh; the other a stand-in
        // ordinary request.
        let stop = |app: &mut DesktopApp, refresh: Option<fn(&mut DesktopApp, &egui::Context)>| {
            assert_eq!(app.view().map(|v| v.address), Some(main));
            match refresh {
                Some(refresh) => {
                    refresh(app, &context);
                    // A full Refresh first sends its Graph; step to the Decompile.
                    let deadline = Instant::now() + Duration::from_secs(60);
                    while !app.pending.as_ref().is_some_and(
                        |p| matches!(p.request, Request::Decompile { address } if address == main),
                    ) {
                        assert!(Instant::now() < deadline, "no refresh: {}", app.status);
                        app.poll_graph_preparation(&context);
                        app.poll_worker(&context);
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    assert!(matches!(
                        app.sent_decompiles.last(),
                        Some(sent) if sent.address == main && sent.refresh && !sent.cached
                    ));
                    app.pending.as_mut().unwrap().started =
                        Instant::now() - DEADLINE - Duration::from_millis(1);
                }
                None => {
                    app.pending = Some(Pending {
                        id: u64::MAX,
                        request: Request::Decompile { address: main },
                        started: Instant::now() - DEADLINE - Duration::from_millis(1),
                        selection: app.selection_generation,
                        revision: app.revision,
                        byte_origin: (app.selected, app.tab),
                        bytes: None,
                        result: app.results.binding(main, app.local_override_state(main)),
                    });
                }
            }
            app.poll_worker(&context);
            assert_eq!(app.status, RECOVERY_STATUS);
            assert!(app.recovery_waiting() && app.analysis_cancellable());
            app.sent_decompiles.len()
        };
        let skips = app.debug_skip.clone();
        let decompiler_refresh: fn(&mut DesktopApp, &egui::Context) =
            |app, context| app.refresh_decompilation(context);
        let full_refresh: fn(&mut DesktopApp, &egui::Context) =
            |app, context| app.refresh_function(context);

        // Undisturbed, the replacement sends the recovery: exactly one
        // inference-only, non-refresh Prepare.
        let mark = stop(&mut app, None);
        receive_worker_start(&mut app, &context);
        settle(&mut app);
        assert_eq!(sends(&app, mark), (vec![(true, false)], 0));
        assert!(!app.recovery_waiting());

        // A stopped Refresh (decompiler-only, then full-function through the
        // Graph continuation) resends its refresh exactly once.
        for refresh in [decompiler_refresh, full_refresh] {
            let before = app.sent_decompiles.len();
            let mark = stop(&mut app, Some(refresh));
            assert_eq!(sends(&app, before).0.len(), 1, "the stopped Refresh");
            receive_worker_start(&mut app, &context);
            settle(&mut app);
            assert_eq!(sends(&app, mark), (vec![(true, true)], 0));
        }

        // A new Refresh while the replacement starts replaces the recovery:
        // one ordinary refresh Prepare.
        let mark = stop(&mut app, None);
        app.refresh_decompilation(&context);
        assert!(!app.recovery_waiting());
        receive_worker_start(&mut app, &context);
        settle(&mut app);
        assert_eq!(sends(&app, mark), (vec![(false, true)], 0));

        // Navigating away (to a cached function) and back retires it; a later
        // Refresh of the same function is ordinary.
        let mark = stop(&mut app, None);
        app.navigate(other, true, &context);
        app.navigate(main, true, &context);
        assert!(!app.recovery_waiting());
        receive_worker_start(&mut app, &context);
        settle(&mut app);
        assert!(
            sends(&app, mark)
                .0
                .iter()
                .all(|&(inference_only, _)| !inference_only)
        );
        let mark = app.sent_decompiles.len();
        app.refresh_decompilation(&context);
        settle(&mut app);
        assert_eq!(sends(&app, mark), (vec![(false, true)], 0));

        // Data navigation during startup drops the recovery before any Hex
        // read: no Prepare and no other Decompile of main through Open,
        // replay and the requested page; the displayed code is unchanged.
        let data = app
            .info
            .as_ref()
            .unwrap()
            .sections
            .iter()
            .find(|section| section.name == ".rodata")
            .unwrap()
            .address;
        let data_navigation = |app: &mut DesktopApp, mark: usize| {
            let code = app.code.clone();
            app.navigate_data(data, 1, &context);
            assert!(!app.recovery_waiting());
            if app.file_job.is_some() {
                receive_worker_start(app, &context);
            }
            settle(app);
            assert_eq!(sends(app, mark), (Vec::new(), 0));
            assert_eq!(app.data_location, Some((data, 1)));
            assert_eq!(app.tab, Tab::Hex);
            assert!(!app.hex.is_loading());
            assert!(match (&code, &app.code) {
                (Some(before), Some(after)) => Arc::ptr_eq(before, after),
                (None, None) => true,
                _ => false,
            });
        };
        let mark = stop(&mut app, None);
        data_navigation(&mut app, mark);
        app.navigate(main, true, &context);
        settle(&mut app);

        // With a label on main the replacement acknowledges its Rename first;
        // data navigation while that acknowledgement is pending still drops
        // the recovery waiting behind it.
        app.edit_annotation(
            main,
            Annotation {
                label: "main_label".into(),
                ..Default::default()
            },
        );
        settle(&mut app);
        let mark = stop(&mut app, None);
        receive_worker_start(&mut app, &context);
        let deadline = Instant::now() + Duration::from_secs(60);
        while !app.pending.as_ref().is_some_and(
            |p| matches!(p.request, Request::Rename { address, .. } if address == main),
        ) {
            assert!(Instant::now() < deadline, "no label replay: {}", app.status);
            assert!(app.client.is_some(), "worker stopped: {}", app.status);
            app.poll_graph_preparation(&context);
            app.poll_worker(&context);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(
            app.recovery_waiting(),
            "the recovery waits behind its label"
        );
        data_navigation(&mut app, mark);
        app.navigate(main, true, &context);
        settle(&mut app);

        // An annotation edit while the label replay is pending changes the
        // context the recovery was started for: it never sends.
        let mark = stop(&mut app, None);
        receive_worker_start(&mut app, &context);
        while !app.pending.as_ref().is_some_and(
            |p| matches!(p.request, Request::Rename { address, .. } if address == main),
        ) {
            assert!(app.client.is_some(), "worker stopped: {}", app.status);
            app.poll_graph_preparation(&context);
            app.poll_worker(&context);
            std::thread::sleep(Duration::from_millis(1));
        }
        app.edit_annotation(
            main,
            Annotation {
                label: "main_label".into(),
                comment: "note".into(),
                ..Default::default()
            },
        );
        settle(&mut app);
        assert!(
            sends(&app, mark)
                .0
                .iter()
                .all(|&(inference_only, _)| !inference_only),
            "{:?}",
            sends(&app, mark)
        );

        // A second stop, of the recovery itself, is terminal: the ordinary
        // error, no third worker.
        let mark = stop(&mut app, None);
        receive_worker_start(&mut app, &context);
        let deadline = Instant::now() + Duration::from_secs(60);
        while sends(&app, mark).0.is_empty() {
            assert!(Instant::now() < deadline, "no recovery: {}", app.status);
            app.poll_graph_preparation(&context);
            app.poll_worker(&context);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(sends(&app, mark), (vec![(true, false)], 0));
        app.pending.as_mut().unwrap().started =
            Instant::now() - DEADLINE - Duration::from_millis(1);
        app.poll_worker(&context);
        assert_ne!(app.status, RECOVERY_STATUS);
        assert!(app.opening.is_none() && app.file_job.is_none() && !app.recovery_waiting());

        // Cancel during the recovery of a Refresh: no send, a late startup
        // cannot revive it, and the next forced ordinary miss of the same
        // function is a plain Prepare.
        app.navigate(main, true, &context);
        if app.file_job.is_some() {
            receive_worker_start(&mut app, &context);
        }
        settle(&mut app);
        let mark = stop(&mut app, Some(decompiler_refresh));
        assert!(app.pending.is_none() && app.file_job.is_some());
        // Hold a successful startup until after Cancel. Cancelling before
        // launch can legitimately prevent the process from starting at all.
        let late = take_worker_start(&mut app);
        app.cancel_analysis();
        assert!(!app.recovery_waiting() && app.opening.is_none());
        app.apply_file_event(late, &context);
        assert!(app.client.is_none() && app.pending.is_none());
        assert!(!app.analysis_cancellable());
        assert_eq!(sends(&app, mark), (Vec::new(), 0));
        app.results
            .refresh_decompilation(main, crate::function_results::Invalidation::Refresh);
        app.request(Request::Decompile { address: main }, &context);
        receive_worker_start(&mut app, &context);
        settle(&mut app);
        assert_eq!(sends(&app, mark), (vec![(false, false)], 0));
        // No outcome records a skip.
        assert_eq!(app.debug_skip, skips);
    }

    #[test]
    fn file_requests_during_a_file_job_report_busy_instead_of_vanishing() {
        let mut app = keyboard_app();
        let context = egui::Context::default();
        let (_sender, receiver) = mpsc::sync_channel(1);
        app.file_job = Some(receiver);
        app.open_project(PathBuf::from("pending.grproj"), &context);
        assert_eq!(app.status, FILE_BUSY);
        assert!(app.opening.is_none() && app.file_job.is_some());
        // A debug retry that could not start its replacement worker must not
        // stop the current one or record a skip; the failure is reported.
        show_view(
            &mut app,
            FunctionView {
                address: 0x1000,
                blocks: Vec::new(),
                edges: Vec::new(),
                calls: Vec::new(),
                warnings: Vec::new(),
            },
        );
        app.binary_path = Some(PathBuf::from("binary"));
        app.debug_state = "debug-v5".into();
        app.use_debug_info = true;
        app.pending = Some(Pending {
            id: 1,
            request: Request::Decompile { address: 0x1000 },
            started: Instant::now(),
            selection: app.selection_generation,
            revision: app.revision,
            byte_origin: (app.selected, app.tab),
            bytes: None,
            result: None,
        });
        assert!(!app.retry_debug_decompile(true, &context));
        assert!(app.debug_skip.is_empty() && !app.recovery_waiting());
    }

    #[test]
    fn open_failure_retries_once_with_debug_disabled() {
        // The retry starts a real worker.
        test_worker().unwrap_or_else(|error| panic!("{error}"));
        let mut app = keyboard_app();
        let context = egui::Context::default();
        let origin = app.request_origin();
        app.opening = Some(Opening {
            inspected: None,
            path: std::env::current_exe().unwrap(),
            preserve: false,
            follow: None,
            revision: app.revision,
            follow_origin: origin,
        });
        app.pending = Some(Pending {
            id: 1,
            request: Request::Open {
                loader: Default::default(),
                path: "fixture".into(),
                debug: Default::default(),
            },
            started: Instant::now(),
            selection: app.selection_generation,
            revision: app.revision,
            byte_origin: (app.selected, app.tab),
            bytes: None,
            result: None,
        });
        assert!(app.retry_debug_open(&context));
        assert!(!app.use_debug_info);
        receive_worker_start(&mut app, &context);
        assert!(
            matches!(app.pending.as_ref().map(|p| &p.request),Some(Request::Open {debug,..}) if !debug.enabled)
        );
        assert!(!app.retry_debug_open(&context));
        app.client.take().unwrap().stop_and_wait().unwrap();
        let mut fresh = app.info.as_ref().unwrap().clone();
        fresh.warnings.clear();
        app.record_debug_open_outcome(&mut fresh, false, true, None);
        assert!(crate::debug_info::has_open_fallback(&fresh));
        app.info = Some(fresh.clone());
        app.status = "Decompiled".into();
        assert!(
            app.status_notes()
                .any(|note| note == crate::debug_info::OPEN_FALLBACK_WARNING)
        );
        fresh.warnings.clear();
        app.record_debug_open_outcome(&mut fresh, false, true, None);
        assert!(crate::debug_info::has_open_fallback(&fresh));
        app.record_debug_open_outcome(&mut fresh, true, true, None);
        assert!(!crate::debug_info::has_open_fallback(&fresh));
        // A fallback Open that fails too restores the previous setting.
        app.debug_open_restore = Some(true);
        app.use_debug_info = false;
        app.debug_retry_failed();
        assert!(app.use_debug_info && !app.debug_fallback_pending);
    }
}
