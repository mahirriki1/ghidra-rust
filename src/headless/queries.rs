//! Read-only program queries of API v1: the `hello` handshake, paged
//! functions and symbol names, reference evidence, memory and program-text
//! search, Program-listing rows and the candidate data at an address.
//!
//! Every query reads the controller's verified state or bounded worker
//! replies validated exactly as the desktop validates them, and returns at
//! most [`MAX_PAGE_RECORDS`] records per reply. Nothing here writes the
//! session, the project or the image. Host-authorized debug imports are
//! implemented by the controller in `debug`.
use std::hash::{BuildHasher, Hash, Hasher, RandomState};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Deserializer, Serialize};

use super::{API_VERSION, Analyzer, Error, ErrorCode, Origin, Output};
use crate::call_analysis::CallIndex;
use crate::linkage::{Linkage, LinkageFetch};
use crate::listing_evidence::{EvidenceKind, ListingEvidence};
use crate::model::*;
use crate::program_listing::{BodySource, Expansions, Position, ProgramRows, Rank, Row};
use crate::result_store::{Retained, TransientReservation};
use crate::search::{MemoryPattern, MemorySearchSession, MemorySearchSpec, SearchState};
use crate::search_text::{
    SourceStatus, TextBinding, TextProvenance, TextSearchResult, TextSearchSpec, TextSourceKey,
    TextSources,
};
use crate::symbol_names::{SymbolNameFetch, SymbolNames};

/// Records in one query reply: the page size of the worker's own
/// symbol-name and linkage tables.
pub const MAX_PAGE_RECORDS: usize = MAX_SYMBOL_NAME_PAGE_RECORDS;

/// Bytes in one continuation token.
pub const MAX_CONTINUATION_BYTES: usize = 64;

/// Commands available on all API versions, in documentation order.
pub const COMMANDS: &[&str] = &[
    "hello",
    "info",
    "annotations",
    "function",
    "discover",
    "strings",
    "crypto",
    "bytes",
    "linkage",
    "save_project",
    "functions",
    "symbols",
    "xrefs",
    "search_memory",
    "search_text",
    "listing",
    "data",
    "debug_info",
    "debug_types",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XrefDirection {
    /// Calls whose target, and data evidence that starts, at the address.
    To,
    /// Calls and data evidence decoded inside the function entered there.
    From,
}

/// An opaque continuation a previous page returned as `next`, bounded
/// while deserializing and parsed only against the query it continues.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Continuation(pub(super) String);

impl<'de> Deserialize<'de> for Continuation {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        crate::bounded::string::<_, MAX_CONTINUATION_BYTES>(deserializer).map(Self)
    }
}

/// What a continuation token is bound to, besides its session's keys. The
/// discriminant separates the query kinds; the page size is deliberately
/// unbound so a client may change `limit` between pages.
#[derive(Clone, Copy, Debug, Hash)]
enum Scope {
    DebugTypes {
        review: u64,
        import: bool,
    },
    Symbols {
        revision: u64,
    },
    Xrefs {
        revision: u64,
        address: u64,
        direction: XrefDirection,
    },
    Memory {
        run: u64,
    },
    Text {
        run: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TextSource {
    Names,
    Imports,
    Exports,
    Labels,
    Comments,
    Strings,
}

impl TextSource {
    fn bits(self) -> TextSources {
        match self {
            Self::Names => TextSources::NAMES,
            Self::Imports => TextSources::IMPORTS,
            Self::Exports => TextSources::EXPORTS,
            Self::Labels => TextSources::LABELS,
            Self::Comments => TextSources::COMMENTS,
            Self::Strings => TextSources::STRINGS,
        }
    }
}

/// Order of listing rows that share one address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListingRank {
    #[default]
    Section,
    Function,
    Body,
}

impl From<ListingRank> for Rank {
    fn from(value: ListingRank) -> Self {
        match value {
            ListingRank::Section => Self::Section,
            ListingRank::Function => Self::Function,
            ListingRank::Body => Self::Body,
        }
    }
}

impl From<Rank> for ListingRank {
    fn from(value: Rank) -> Self {
        match value {
            Rank::Section => Self::Section,
            Rank::Function => Self::Function,
            Rank::Body => Self::Body,
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
pub struct VersionRange {
    pub minimum: u16,
    pub maximum: u16,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
pub struct Limits {
    pub request_bytes: usize,
    pub reply_bytes: usize,
    pub page_records: usize,
    pub byte_read: usize,
    pub listing_bytes: usize,
    pub listing_functions: usize,
    pub search_results: usize,
    pub search_pattern_bytes: usize,
    pub continuation_bytes: usize,
    pub worker_timeout_ms: u64,
}

#[derive(Debug, Serialize)]
pub struct Hello {
    pub server: &'static str,
    pub version: &'static str,
    pub api_versions: VersionRange,
    pub commands: Vec<&'static str>,
    pub limits: Limits,
    /// Whether `save_project` has a host-selected destination.
    pub checkpoints: bool,
}

/// An inventory function and where its row came from: `saved` when a
/// reopened project supplied this exact address and name, which stays true
/// for the session because discovery is seeded from those rows.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct FunctionRow {
    pub address: u64,
    pub name: String,
    pub origin: Origin,
}

#[derive(Debug, Serialize)]
pub struct FunctionsPage {
    pub functions: Vec<FunctionRow>,
    /// The `start` of the following page; absent on the last page.
    pub next: Option<u64>,
    pub total: usize,
    pub truncated: bool,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SymbolKind {
    Function,
    Label,
    Export,
    Import,
}

#[derive(Debug, Serialize)]
pub struct SymbolRow {
    pub address: u64,
    pub kind: SymbolKind,
    pub name: String,
    /// The exact original symbol, when it differs from `name` or is the
    /// declared import/export spelling.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<String>,
    /// A worker-derived demangled name, for display only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
    /// For imports: the verified `stub` or loader-filled `slot`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<crate::linkage::LocationKind>,
    /// For functions: the origin of the inventory row.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
}

#[derive(Debug, Serialize)]
pub struct SymbolsPage {
    pub symbols: Vec<SymbolRow>,
    pub total: usize,
    /// The index of the first record.
    pub offset: usize,
    /// Send as `cursor` with the same inputs for the following page.
    pub next: Option<String>,
    /// The inventory, the symbol-name table or the linkage table omitted
    /// records at their bounds.
    pub truncated: bool,
}

/// Where committed reference evidence came from, if any.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Evidence {
    None,
    Saved,
    Computed,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum XrefRow {
    /// An explicit data slot has no function owner or instruction.
    Pointer { source: u64, target: u64 },
    Call {
        function: u64,
        instruction: u64,
        target: u64,
    },
    Read {
        function: u64,
        instruction: u64,
        target: u64,
        size: u32,
        provenance: DataProvenance,
    },
    Write {
        function: u64,
        instruction: u64,
        target: u64,
        size: u32,
        provenance: DataProvenance,
    },
    Address {
        function: u64,
        instruction: u64,
        target: u64,
        provenance: DataProvenance,
    },
}

#[derive(Debug, Serialize)]
pub struct XrefsPage {
    pub address: u64,
    pub direction: XrefDirection,
    pub evidence: Evidence,
    /// Some reference analysis was bounded or incomplete.
    pub partial: bool,
    pub total: usize,
    pub offset: usize,
    pub next: Option<String>,
    pub references: Vec<XrefRow>,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SearchEnd {
    Complete,
    Partial,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
pub struct MemoryHitRow {
    pub address: u64,
    pub length: u16,
    pub section: u16,
}

#[derive(Debug, Serialize)]
pub struct MemorySearchPage {
    pub state: SearchEnd,
    /// Image bytes examined, counting each mapped alias.
    pub scanned: u64,
    pub total: usize,
    pub offset: usize,
    pub next: Option<String>,
    pub hits: Vec<MemoryHitRow>,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SourceState {
    Available,
    Partial,
    Unavailable,
}

impl From<SourceStatus> for SourceState {
    fn from(value: SourceStatus) -> Self {
        match value {
            SourceStatus::Available => Self::Available,
            SourceStatus::Partial => Self::Partial,
            SourceStatus::Unavailable => Self::Unavailable,
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
pub struct SourceStates {
    pub names: SourceState,
    pub imports: SourceState,
    pub exports: SourceState,
    pub labels: SourceState,
    pub comments: SourceState,
    pub strings: SourceState,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
pub struct TextRange {
    pub start: usize,
    pub end: usize,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TextOrigin {
    Computed,
    Saved,
}

#[derive(Debug, Serialize)]
pub struct TextHitRow {
    pub source: TextSource,
    /// The import or export record ID, or the string index.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<u64>,
    /// Which spellings matched: `inventory`, `raw`, `display`, or `text`.
    pub variants: Vec<&'static str>,
    /// The one variant `range`, `snippet` and `origin` describe: the last
    /// matching one in inventory, raw, display order.
    pub field: &'static str,
    /// A UTF-8 byte range in `field`, never an image extent.
    pub range: TextRange,
    pub snippet: String,
    pub origin: TextOrigin,
    /// For comment hits, `end_of_line` (the session's `comment` key), pre, post or plate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment_kind: Option<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct TextSearchPage {
    pub state: SearchEnd,
    pub sources: SourceStates,
    pub total: usize,
    pub offset: usize,
    pub next: Option<String>,
    pub hits: Vec<TextHitRow>,
}

/// Where the following listing page starts, and the bytes that remain of
/// the original range, so every page reports the same `end`.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
pub struct ListingNext {
    pub address: u64,
    pub rank: ListingRank,
    pub length: usize,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DataEvidence {
    ImportSlot {
        import: u32,
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    Pointer {
        source: u64,
        entry: u64,
    },
    String {
        index: u32,
        encoding: String,
        text: String,
        /// `saved` until this session's `strings` command replaces them.
        origin: Origin,
    },
}

/// A project-defined object. A row may cover just one part of it, for
/// example when an annotation splits the object at an interior address.
/// The bounded type spelling avoids copying an entire definition onto
/// every row of a page.
#[derive(Debug, Serialize)]
pub struct DataDefinition {
    pub base: u64,
    pub size: u32,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<crate::listing_edits::data::Format>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub element: Option<ArrayElement>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pointer: Option<PointerAt>,
}

#[derive(Debug, Serialize)]
pub struct ArrayElement {
    pub address: u64,
    pub size: u32,
    pub indices: Vec<u32>,
}

#[derive(Debug, Serialize)]
pub struct PointerAt {
    pub source: u64,
    pub value: u64,
    pub mapped: bool,
}

impl DataDefinition {
    fn at(api: &Analyzer, address: u64) -> Option<Self> {
        let store = api.data.types.store();
        let (base, ty, size) = store.memory_at(address)?;
        let data = &api.replay_status.manual_data;
        let object = data.at(address);
        let element = if object.is_none() {
            let offset = (address - base) as u32;
            let mut indices = Vec::new();
            crate::program_listing::array_element(store, ty, size, offset, |i| indices.push(i)).map(
                |(_, stride)| ArrayElement {
                    address: base + u64::from(offset / stride * stride),
                    size: stride,
                    indices,
                },
            )
        } else {
            None
        };
        Some(Self {
            base,
            size,
            element,
            name: store.describe_type(ty),
            format: object.map(|(item, _)| item.format),
            preview: match object {
                Some((_, crate::listing_edits::data::Value::String(value))) => {
                    Some(value.text.clone())
                }
                _ => None,
            },
            pointer: data.pointer(address).map(|(source, value)| PointerAt {
                source,
                value,
                mapped: crate::listing_edits::data::mapped(&api.data.info.sections, value),
            }),
        })
    }
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ListingRow {
    Section {
        address: u64,
        section: usize,
        name: String,
    },
    Function {
        address: u64,
        name: String,
        origin: Origin,
    },
    Instruction {
        address: u64,
        end: u64,
        /// None for explicitly disassembled instructions without a function.
        function: Option<u64>,
        bytes: Vec<u8>,
        mnemonic: String,
        operands: String,
    },
    Undefined {
        address: u64,
        end: u64,
    },
    ZeroFill {
        address: u64,
        end: u64,
    },
    /// Bytes after an entry whose view this page did not load.
    Pending {
        address: u64,
        end: u64,
        function: u64,
    },
    Data {
        address: u64,
        end: u64,
        evidence: DataEvidence,
    },
    Typed {
        address: u64,
        end: u64,
        definition: DataDefinition,
    },
}

#[derive(Debug, Serialize)]
pub struct ListingPage {
    pub address: u64,
    pub end: u64,
    pub rows: Vec<ListingRow>,
    /// Send its fields as `address`, `rank` and `length` for the following
    /// page; absent once the range is complete.
    pub next: Option<ListingNext>,
    /// Reference evidence that split candidate data rows, if any.
    pub evidence: Evidence,
}

#[derive(Debug, Serialize)]
pub struct SectionRef {
    pub index: usize,
    pub name: String,
    pub executable: bool,
    pub file_backed: bool,
}

#[derive(Debug, Serialize)]
pub struct DataItem {
    pub start: u64,
    pub end: u64,
    pub evidence: DataEvidence,
    pub bytes: Vec<u8>,
    pub bytes_truncated: bool,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
pub struct ReferenceCounts {
    pub calls: usize,
    pub accesses: usize,
    pub addresses: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pointers: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct DataAt {
    pub address: u64,
    pub section: SectionRef,
    /// The analyst's definition covering the address, independently of
    /// any candidate identified by analysis.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub definition: Option<DataDefinition>,
    /// The candidate data span covering the address, if any.
    pub item: Option<DataItem>,
    /// The inventory function entered exactly here.
    pub function: Option<FunctionRow>,
    pub references: ReferenceCounts,
    pub evidence: Evidence,
}

/// A validated table and the store charge that admits it.
struct Adopted<T> {
    value: Arc<T>,
    _charge: TransientReservation,
}

/// One symbol-table record: an index into its owning table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SymbolKey {
    Function(u32),
    Label,
    Export(u32),
    Import(u32, crate::linkage::LocationKind),
}

struct SymbolIndex {
    revision: u64,
    keys: Vec<(u64, SymbolKey)>,
    truncated: bool,
    _charge: TransientReservation,
}

struct TextCache {
    run: u64,
    spec: TextSearchSpec,
    revision: u64,
    result: TextSearchResult,
}

/// The `(address, name hash)` rows a reopened project supplied and the
/// controller replayed, sorted; a collision only ever reports `saved`.
enum SavedFunctions {
    Keys {
        keys: Vec<(u64, u64)>,
        _charge: TransientReservation,
    },
    /// The store could not admit the keys: every row is `saved`.
    All,
}

/// Session caches and the revisions that invalidate them.
pub(super) struct Queries {
    /// Per-session keys of continuation MACs and saved-name hashes.
    keys: RandomState,
    /// The symbol-name table the current worker announced at open.
    symbol_summary: Option<SymbolNameSummary>,
    symbols: Option<Adopted<SymbolNames>>,
    linkage: Option<Adopted<Linkage>>,
    calls: Option<(u64, Adopted<CallIndex>)>,
    symbol_index: Option<SymbolIndex>,
    /// Bumped when the inventory or the symbol-name table changes.
    symbols_revision: u64,
    evidence_revision: u64,
    evidence_saved: bool,
    saved_functions: Option<SavedFunctions>,
    strings_scanned: bool,
    strings_live: bool,
    /// Text-search inputs: the inventory, strings and symbol table.
    source_revision: u64,
    /// Bumped for every first page of a memory or text search.
    runs: u64,
    listing_requests: u64,
    memory: Option<(u64, MemorySearchSession)>,
    text: Option<TextCache>,
}

impl Queries {
    pub fn new(symbol_summary: Option<SymbolNameSummary>) -> Self {
        Self {
            keys: RandomState::new(),
            symbol_summary,
            symbols: None,
            linkage: None,
            calls: None,
            symbol_index: None,
            symbols_revision: 1,
            evidence_revision: 1,
            evidence_saved: false,
            saved_functions: None,
            strings_scanned: false,
            strings_live: false,
            source_revision: 1,
            runs: 0,
            listing_requests: 0,
            memory: None,
            text: None,
        }
    }

    /// Records which retained results a reopened project supplied.
    pub fn opened(&mut self, data: &crate::project::ProjectData) {
        self.evidence_saved = data.discovery.is_some();
        self.strings_scanned = !data.strings.is_empty() || data.strings_truncated;
    }

    pub fn evidence_changed(&mut self) {
        self.evidence_revision = self.evidence_revision.wrapping_add(1);
        self.evidence_saved = false;
        self.calls = None;
    }

    pub(super) fn listing_edited(&mut self, retained: bool) {
        let saved = self.evidence_saved && retained;
        self.evidence_changed();
        self.evidence_saved = saved;
    }

    fn name_key(&self, address: u64, name: &str) -> (u64, u64) {
        (
            address,
            self.keys.hash_one(crate::model::inventory_spelling(name)),
        )
    }

    /// Keys of the rows a reopened project supplied, exactly as replayed.
    pub fn saved_keys<'a>(
        &self,
        functions: impl IntoIterator<Item = &'a FunctionInfo>,
    ) -> Vec<(u64, u64)> {
        let mut keys: Vec<_> = functions
            .into_iter()
            .map(|f| self.name_key(f.address, &f.name))
            .collect();
        keys.sort_unstable();
        keys.dedup();
        keys
    }

    /// Adopts the replayed keys under `charge`, or reports every row as
    /// `saved` when the store refused them.
    pub fn adopt_saved(&mut self, keys: Vec<(u64, u64)>, charge: Option<TransientReservation>) {
        self.saved_functions = Some(match charge {
            Some(_charge) => SavedFunctions::Keys { keys, _charge },
            None => SavedFunctions::All,
        });
    }

    pub fn function_origin(&self, function: &FunctionInfo) -> Origin {
        let saved = match &self.saved_functions {
            None => false,
            Some(SavedFunctions::All) => true,
            Some(SavedFunctions::Keys { keys, .. }) => keys
                .binary_search(&self.name_key(function.address, &function.name))
                .is_ok(),
        };
        if saved {
            Origin::Saved
        } else {
            Origin::Computed
        }
    }

    fn function_row(&self, function: &FunctionInfo) -> FunctionRow {
        FunctionRow {
            address: function.address,
            name: function.name.clone(),
            origin: self.function_origin(function),
        }
    }

    /// Seals `offset` for `scope`. The MAC detects stale and foreign
    /// tokens; it is not a security boundary (clients are user-chosen code)
    /// and every opened offset is still bounds-checked.
    fn seal(&self, scope: Scope, offset: usize) -> String {
        format!("{offset:x}-{:016x}", self.mac(scope, offset))
    }

    pub(super) fn debug_ticket(&self, review: u64, offset: usize, import: bool) -> String {
        self.seal(Scope::DebugTypes { review, import }, offset)
    }

    fn mac(&self, scope: Scope, offset: usize) -> u64 {
        let mut hasher = self.keys.build_hasher();
        scope.hash(&mut hasher);
        offset.hash(&mut hasher);
        hasher.finish()
    }

    /// The offset `token` was sealed with, if this session sealed it for
    /// exactly `scope`; absent tokens start at the first record.
    fn open(&self, token: Option<&Continuation>, scope: Scope) -> Result<usize, Error> {
        let Some(Continuation(token)) = token else {
            return Ok(0);
        };
        token
            .split_once('-')
            .and_then(|(offset, mac)| {
                let offset = usize::from_str_radix(offset, 16).ok()?;
                let mac = u64::from_str_radix(mac, 16).ok()?;
                (*token == format!("{offset:x}-{mac:016x}") && mac == self.mac(scope, offset))
                    .then_some(offset)
            })
            .ok_or_else(stale_cursor)
    }

    pub fn inventory_changed(&mut self) {
        self.symbols_changed();
        self.sources_changed();
    }

    fn symbols_changed(&mut self) {
        self.symbols_revision = self.symbols_revision.wrapping_add(1);
        self.symbol_index = None;
    }

    /// The `strings` command replaced the scanned strings.
    pub fn strings_rescanned(&mut self) {
        self.strings_scanned = true;
        self.strings_live = true;
        self.sources_changed();
    }

    /// A replacement worker announces its own table; a different one
    /// replaces the adopted copy.
    pub fn worker_opened(&mut self, summary: Option<SymbolNameSummary>) {
        if summary != self.symbol_summary {
            self.symbols = None;
            self.symbols_changed();
            self.sources_changed();
        }
        self.symbol_summary = summary;
    }

    fn sources_changed(&mut self) {
        self.source_revision = self.source_revision.wrapping_add(1);
        self.text = None;
    }

    /// A fresh id for a memory or text search's first page, so a
    /// continuation of an earlier run never revives.
    fn next_run(&mut self) -> u64 {
        self.runs = self.runs.wrapping_add(1);
        self.runs
    }

    fn next_listing_request(&mut self) -> u64 {
        self.listing_requests = self.listing_requests.wrapping_add(1);
        self.listing_requests
    }
}

fn stale_cursor() -> Error {
    invalid("The cursor does not continue this query; start again without a cursor")
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message)
}

fn worker_failed(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::WorkerFailed, message)
}

fn over_budget(what: &str) -> Error {
    Error::new(
        ErrorCode::ResponseTooLarge,
        format!("{what} exceeds the shared memory budget"),
    )
}

pub(super) fn page_limit(limit: Option<usize>) -> Result<usize, Error> {
    match limit {
        None => Ok(MAX_PAGE_RECORDS),
        Some(limit) if (1..=MAX_PAGE_RECORDS).contains(&limit) => Ok(limit),
        Some(_) => Err(invalid(format!(
            "A page limit is 1 to {MAX_PAGE_RECORDS} records"
        ))),
    }
}

/// Rejects an offset past the last record; an empty result has one page.
fn check_offset(offset: usize, total: usize) -> Result<(), Error> {
    if offset > total || (offset == total && offset != 0) {
        return Err(invalid("The cursor is past the end of this result"));
    }
    Ok(())
}

/// One page of an indexed result: the records, and the next offset.
fn page<T>(rows: &[T], offset: usize, limit: usize) -> Result<(&[T], Option<usize>), Error> {
    check_offset(offset, rows.len())?;
    let end = offset.saturating_add(limit).min(rows.len());
    Ok((&rows[offset..end], (end < rows.len()).then_some(end)))
}

fn variant(bit: u8) -> &'static str {
    use crate::search_text::{VARIANT_DISPLAY, VARIANT_INVENTORY, VARIANT_RAW};
    match bit {
        VARIANT_INVENTORY => "inventory",
        VARIANT_RAW => "raw",
        VARIANT_DISPLAY => "display",
        _ => "text",
    }
}

fn search_end(state: SearchState) -> Result<SearchEnd, Error> {
    match state {
        SearchState::Complete => Ok(SearchEnd::Complete),
        SearchState::Partial => Ok(SearchEnd::Partial),
        SearchState::Canceled => Err(Error::new(ErrorCode::Cancelled, "Analysis cancelled")),
        _ => Err(Error::new(
            ErrorCode::CommandFailed,
            "The search did not finish",
        )),
    }
}

fn variants(bits: u8) -> Vec<&'static str> {
    use crate::search_text::{VARIANT_DISPLAY, VARIANT_INVENTORY, VARIANT_RAW, VARIANT_TEXT};
    [
        (VARIANT_INVENTORY, "inventory"),
        (VARIANT_RAW, "raw"),
        (VARIANT_DISPLAY, "display"),
        (VARIANT_TEXT, "text"),
    ]
    .into_iter()
    .filter(|(bit, _)| bits & bit != 0)
    .map(|(_, name)| name)
    .collect()
}

impl Analyzer {
    pub(super) fn hello(&self, allow_listing: bool, allow_import: bool) -> Output {
        let mut commands = COMMANDS.to_vec();
        if allow_listing {
            commands.extend(["preview_data", "edit_listing"]);
        }
        if allow_import {
            commands.push("import_debug_types");
        }
        Output::Hello(Box::new(Hello {
            server: "ghidra-rust",
            version: env!("CARGO_PKG_VERSION"),
            api_versions: VersionRange {
                minimum: API_VERSION,
                maximum: self.maximum_api_version(),
            },
            commands,
            limits: Limits {
                request_bytes: super::protocol::MAX_REQUEST_BYTES,
                reply_bytes: MAX_REPLY_BYTES,
                page_records: MAX_PAGE_RECORDS,
                byte_read: MAX_BYTE_READ,
                listing_bytes: MAX_BYTE_READ,
                listing_functions: MAX_LISTING_FUNCTIONS,
                search_results: MAX_SEARCH_RESULTS,
                search_pattern_bytes: MAX_SEARCH_PATTERN_BYTES,
                continuation_bytes: MAX_CONTINUATION_BYTES,
                worker_timeout_ms: u64::try_from(self.options.worker_timeout.as_millis())
                    .unwrap_or(u64::MAX),
            },
            checkpoints: self.options.output_project.is_some(),
        }))
    }

    pub(super) fn functions(&mut self, start: u64, limit: Option<usize>) -> Result<Output, Error> {
        let limit = page_limit(limit)?;
        let functions = &self.data.info.functions;
        let from = functions.partition_point(|f| f.address < start);
        let end = from.saturating_add(limit).min(functions.len());
        Ok(Output::Functions(Box::new(FunctionsPage {
            functions: functions[from..end]
                .iter()
                .map(|f| self.queries.function_row(f))
                .collect(),
            next: functions.get(end).map(|f| f.address),
            total: functions.len(),
            truncated: self.data.info.functions_truncated,
        })))
    }

    pub(super) fn symbols(
        &mut self,
        cursor: Option<Continuation>,
        limit: Option<usize>,
    ) -> Result<Output, Error> {
        let limit = page_limit(limit)?;
        let scope = Scope::Symbols {
            revision: self.queries.symbols_revision,
        };
        let offset = self.queries.open(cursor.as_ref(), scope)?;
        let names = self.symbol_table()?;
        let linkage = self.linkage_table()?;
        if self
            .queries
            .symbol_index
            .as_ref()
            .is_none_or(|index| index.revision != self.queries.symbols_revision)
        {
            self.queries.symbol_index = None;
            let index = self.build_symbol_index(names.as_deref(), &linkage)?;
            self.queries.symbol_index = Some(index);
        }
        let index = self.queries.symbol_index.as_ref().expect("built index");
        let (keys, next) = page(&index.keys, offset, limit)?;
        let functions = &self.data.info.functions;
        let declared = |raw: &Option<String>, display: &Option<String>, ordinal: Option<u32>| {
            display
                .clone()
                .or_else(|| raw.clone())
                .or_else(|| ordinal.map(|ordinal| format!("Ordinal_{ordinal}")))
                .unwrap_or_default()
        };
        let symbols = keys
            .iter()
            .map(|&(address, key)| match key {
                SymbolKey::Function(i) => {
                    let original = names.as_ref().and_then(|names| names.get(address));
                    let function = functions.get(i as usize);
                    SymbolRow {
                        address,
                        kind: SymbolKind::Function,
                        name: function.map(|f| f.name.clone()).unwrap_or_default(),
                        raw: original.map(|n| n.raw.clone()),
                        display: original.and_then(|n| n.display.clone()),
                        location: None,
                        origin: function.map(|f| self.queries.function_origin(f)),
                    }
                }
                SymbolKey::Label => SymbolRow {
                    address,
                    kind: SymbolKind::Label,
                    name: self
                        .data
                        .session
                        .annotations
                        .get(&address)
                        .map(|note| note.label.clone())
                        .unwrap_or_default(),
                    raw: None,
                    display: None,
                    location: None,
                    origin: None,
                },
                SymbolKey::Export(i) => {
                    let export = &linkage.exports[i as usize];
                    SymbolRow {
                        address,
                        kind: SymbolKind::Export,
                        name: declared(&export.raw, &export.display, export.ordinal),
                        raw: export.raw.clone(),
                        display: export.display.clone(),
                        location: None,
                        origin: None,
                    }
                }
                SymbolKey::Import(i, location) => {
                    let import = &linkage.imports[i as usize];
                    SymbolRow {
                        address,
                        kind: SymbolKind::Import,
                        name: declared(&import.raw, &import.display, import.ordinal),
                        raw: import.raw.clone(),
                        display: import.display.clone(),
                        location: Some(location),
                        origin: None,
                    }
                }
            })
            .collect();
        Ok(Output::Symbols(Box::new(SymbolsPage {
            symbols,
            total: index.keys.len(),
            offset,
            next: next.map(|next| self.queries.seal(scope, next)),
            truncated: index.truncated,
        })))
    }

    /// Address-ordered keys over the inventory, labels, exports and every
    /// verified import location; names are read only for a requested page.
    fn build_symbol_index(
        &mut self,
        names: Option<&SymbolNames>,
        linkage: &Linkage,
    ) -> Result<SymbolIndex, Error> {
        let functions = &self.data.info.functions;
        let annotations = &self.data.session.annotations;
        let mut keys: Vec<(u64, SymbolKey)> = Vec::new();
        keys.extend(
            functions
                .iter()
                .enumerate()
                .map(|(i, f)| (f.address, SymbolKey::Function(i as u32))),
        );
        keys.extend(
            annotations
                .iter()
                .filter(|(_, note)| !note.label.is_empty())
                .map(|(&address, _)| (address, SymbolKey::Label)),
        );
        for (i, export) in linkage.exports.iter().enumerate() {
            if let Some(address) = export.target.address() {
                keys.push((address, SymbolKey::Export(i as u32)));
            }
        }
        for (i, import) in linkage.imports.iter().enumerate() {
            for (location, address) in crate::linkage::import_locations(linkage, import) {
                keys.push((address, SymbolKey::Import(i as u32, location)));
            }
        }
        keys.sort_unstable();
        keys.dedup();
        let bytes = keys
            .capacity()
            .checked_mul(size_of::<(u64, SymbolKey)>())
            .ok_or_else(|| over_budget("The symbol table"))?;
        let charge = self
            .results
            .reserve_transient(bytes, &[])
            .ok_or_else(|| over_budget("The symbol table"))?;
        Ok(SymbolIndex {
            revision: self.queries.symbols_revision,
            keys,
            truncated: self.data.info.functions_truncated
                || names.is_some_and(SymbolNames::truncated)
                || linkage.partial(),
            _charge: charge,
        })
    }

    /// The worker's symbol-name table, fetched once and charged to the
    /// result store, or `None` when the worker derived none.
    fn symbol_table(&mut self) -> Result<Option<Arc<SymbolNames>>, Error> {
        if let Some(adopted) = &self.queries.symbols {
            return Ok(Some(Arc::clone(&adopted.value)));
        }
        let Some(summary) = self.queries.symbol_summary.clone() else {
            return Ok(None);
        };
        let mut fetch = SymbolNameFetch::new(summary).map_err(worker_failed)?;
        while let Some(cursor) = fetch.cursor() {
            let Response::SymbolNames { page } = self.request(Request::SymbolNames { cursor })?
            else {
                return self.unexpected();
            };
            if let Err(error) = fetch.accept(page, &self.data.info) {
                self.stop();
                return Err(worker_failed(error));
            }
        }
        let table = fetch
            .finish()
            .ok_or_else(|| worker_failed("Incomplete symbol-name table"))?;
        let charge = self
            .results
            .reserve_transient(table.retained_bytes(), &[])
            .ok_or_else(|| over_budget("The symbol-name table"))?;
        let value = Arc::new(table);
        self.queries.symbols = Some(Adopted {
            value: Arc::clone(&value),
            _charge: charge,
        });
        Ok(Some(value))
    }

    /// The complete import/export table, fetched once with its own
    /// accumulation (independent of a client's `linkage` paging).
    fn linkage_table(&mut self) -> Result<Arc<Linkage>, Error> {
        if let Some(adopted) = &self.queries.linkage {
            return Ok(Arc::clone(&adopted.value));
        }
        let mut fetch: Option<LinkageFetch> = None;
        let (mut cursor, mut digest) = (0, None);
        loop {
            let Response::Linkage { summary, page } = self.request(Request::Linkage {
                cursor,
                digest: digest.clone(),
            })?
            else {
                return self.unexpected();
            };
            if fetch.is_none() {
                fetch = Some(
                    LinkageFetch::new(summary.clone(), &self.data.info.sha256)
                        .map_err(worker_failed)?,
                );
            }
            let accumulated = fetch.as_mut().expect("initialized fetch");
            if accumulated.summary() != &summary
                || page.cursor != cursor
                || page.digest != summary.digest
            {
                return self.unexpected();
            }
            if summary.records() == 0 {
                if !page.entries.is_empty() || page.next.is_some() {
                    return self.unexpected();
                }
                break;
            }
            accumulated
                .accept(page, &self.data.info)
                .map_err(worker_failed)?;
            match accumulated.cursor() {
                Some(next) => {
                    cursor = next;
                    digest = Some(summary.digest);
                }
                None => break,
            }
        }
        let table = fetch
            .and_then(LinkageFetch::finish)
            .ok_or_else(|| worker_failed("Incomplete linkage table"))?;
        let charge = self
            .results
            .reserve_transient(table.retained_bytes(), &[])
            .ok_or_else(|| over_budget("The linkage table"))?;
        let value = Arc::new(table);
        self.queries.linkage = Some(Adopted {
            value: Arc::clone(&value),
            _charge: charge,
        });
        Ok(value)
    }

    /// The index over committed reference evidence, rebuilt once per
    /// evidence revision.
    fn call_index(&mut self) -> Result<Option<Arc<CallIndex>>, Error> {
        let Some(snapshot) = self.data.discovery.clone() else {
            return Ok(None);
        };
        let revision = self.queries.evidence_revision;
        if let Some((built, adopted)) = &self.queries.calls
            && *built == revision
        {
            return Ok(Some(Arc::clone(&adopted.value)));
        }
        self.queries.calls = None;
        let index = CallIndex::from_snapshot(snapshot);
        let bytes = index
            .retained_bytes()
            .ok_or_else(|| over_budget("The reference index"))?;
        let charge = self
            .results
            .reserve_transient(bytes, &[])
            .ok_or_else(|| over_budget("The reference index"))?;
        let value = Arc::new(index);
        self.queries.calls = Some((
            revision,
            Adopted {
                value: Arc::clone(&value),
                _charge: charge,
            },
        ));
        Ok(Some(value))
    }

    fn evidence(&self) -> Evidence {
        match (&self.data.discovery, self.queries.evidence_saved) {
            (None, _) => Evidence::None,
            (Some(_), true) => Evidence::Saved,
            (Some(_), false) => Evidence::Computed,
        }
    }

    pub(super) fn xrefs(
        &mut self,
        address: u64,
        direction: XrefDirection,
        cursor: Option<Continuation>,
        limit: Option<usize>,
    ) -> Result<Output, Error> {
        let limit = page_limit(limit)?;
        let scope = Scope::Xrefs {
            revision: self.queries.evidence_revision,
            address,
            direction,
        };
        let offset = self.queries.open(cursor.as_ref(), scope)?;
        let index = self.call_index()?;
        let mut references = Vec::new();
        let (mut partial, mut total) = (false, 0);
        if let Some(index) = &index {
            let report = &index.report;
            partial = report.partial
                || report.data.as_ref().is_none_or(|data| data.partial)
                || report.addresses.as_ref().is_none_or(|a| a.partial);
            let rows = match direction {
                XrefDirection::To => crate::xrefs::DataScope::StartingAt(address),
                XrefDirection::From => crate::xrefs::DataScope::From(address),
            };
            let (items, count) = crate::xrefs::page(index, rows, offset, limit);
            total = count;
            for item in items {
                references.push(match item {
                    crate::xrefs::XrefItem::Call(i) => {
                        let call = &report.references[i];
                        XrefRow::Call {
                            function: call.caller,
                            instruction: call.address,
                            target: call.target,
                        }
                    }
                    crate::xrefs::XrefItem::Data(crate::xrefs::DataRow::Access(i)) => {
                        let r = &report.data.as_ref().expect("access row").references[i];
                        let (function, instruction, target) = (r.function, r.address, r.target);
                        let (size, provenance) = (r.size, r.provenance);
                        match r.access {
                            DataAccess::Read => XrefRow::Read {
                                function,
                                instruction,
                                target,
                                size,
                                provenance,
                            },
                            DataAccess::Write => XrefRow::Write {
                                function,
                                instruction,
                                target,
                                size,
                                provenance,
                            },
                        }
                    }
                    crate::xrefs::XrefItem::Data(crate::xrefs::DataRow::Address(i)) => {
                        let r = &report.addresses.as_ref().expect("address row").references[i];
                        XrefRow::Address {
                            function: r.function,
                            instruction: r.address,
                            target: r.target,
                            provenance: r.provenance,
                        }
                    }
                });
            }
        }
        // Preserve the existing call / access ordering. The pointer suffix
        // can be paged even when discovery has never run.
        let values = &self.replay_status.manual_data;
        let outgoing = values
            .pointer(address)
            .filter(|&(slot, target)| {
                slot == address
                    && crate::listing_edits::data::mapped(&self.data.info.sections, target)
            })
            .map(|(slot, target)| (target, slot));
        let slots = match direction {
            XrefDirection::To => values.incoming(address),
            XrefDirection::From => outgoing.as_slice(),
        };
        let skip = offset.saturating_sub(total);
        total += slots.len();
        check_offset(offset, total)?;
        references.extend(
            slots
                .iter()
                .skip(skip)
                .take(limit - references.len())
                .map(|&(target, source)| XrefRow::Pointer { source, target }),
        );
        let end = offset + references.len();
        Ok(Output::Xrefs(Box::new(XrefsPage {
            address,
            direction,
            evidence: self.evidence(),
            partial,
            total,
            offset,
            next: (end < total).then(|| self.queries.seal(scope, end)),
            references,
        })))
    }

    pub(super) fn search_memory(
        &mut self,
        pattern: MemoryPattern,
        match_case: bool,
        cursor: Option<Continuation>,
        limit: Option<usize>,
    ) -> Result<Output, Error> {
        let limit = page_limit(limit)?;
        let spec = MemorySearchSpec {
            pattern,
            match_case,
        };
        spec.compile().map_err(invalid)?;
        let offset = if let Some(token) = &cursor {
            let Some((run, session)) = &self.queries.memory else {
                return Err(stale_cursor());
            };
            let offset = self
                .queries
                .open(Some(token), Scope::Memory { run: *run })?;
            if session.spec() != &spec {
                return Err(invalid(
                    "Continue a memory search with its exact pattern; start again without a cursor",
                ));
            }
            offset
        } else {
            self.queries.memory = None;
            let reservation = self
                .results
                .reserve_transient(crate::search::MEMORY_SEARCH_RESERVATION_BYTES, &[])
                .ok_or_else(|| over_budget("The memory search"))?;
            let run = self.queries.next_run();
            let mut session = MemorySearchSession::new(
                &self.data.info,
                self.worker_epoch,
                run,
                spec,
                reservation,
            )
            .map_err(invalid)?;
            loop {
                let request = match session.next_request(self.worker_epoch) {
                    Ok(Some(request)) => request,
                    Ok(None) => break,
                    Err(error) => return Err(Error::new(ErrorCode::CommandFailed, error)),
                };
                let Response::MemorySearch(page) = self.request(request)? else {
                    return self.unexpected();
                };
                if let Err(error) = session.accept(page) {
                    self.stop();
                    return Err(worker_failed(error));
                }
            }
            self.queries.memory = Some((run, session));
            0
        };
        let (run, session) = self.queries.memory.as_ref().expect("cached search");
        let (hits, next) = page(session.hits(), offset, limit)?;
        Ok(Output::MemorySearch(Box::new(MemorySearchPage {
            state: search_end(session.state())?,
            scanned: session.scanned(),
            total: session.hits().len(),
            offset,
            next: next.map(|next| self.queries.seal(Scope::Memory { run: *run }, next)),
            hits: hits
                .iter()
                .map(|hit| MemoryHitRow {
                    address: hit.address,
                    length: hit.length,
                    section: hit.section_index,
                })
                .collect(),
        })))
    }

    pub(super) fn search_text(
        &mut self,
        query: String,
        match_case: bool,
        sources: Option<Vec<TextSource>>,
        cursor: Option<Continuation>,
        limit: Option<usize>,
    ) -> Result<Output, Error> {
        let limit = page_limit(limit)?;
        let sources = match sources {
            None => TextSources::ALL,
            Some(list) => TextSources(list.iter().fold(0, |bits, s| bits | s.bits().0)),
        };
        let spec = TextSearchSpec {
            query,
            match_case,
            sources,
        };
        spec.validate().map_err(invalid)?;
        let offset = if let Some(token) = &cursor {
            let Some(cache) = &self.queries.text else {
                return Err(stale_cursor());
            };
            let offset = self
                .queries
                .open(Some(token), Scope::Text { run: cache.run })?;
            if cache.spec != spec || cache.revision != self.queries.source_revision {
                return Err(invalid(
                    "Search sources or the query changed; start again without a cursor",
                ));
            }
            offset
        } else {
            self.queries.text = None;
            let run = self.queries.next_run();
            let result = self.run_text_search(&spec, run)?;
            self.queries.text = Some(TextCache {
                run,
                spec,
                revision: self.queries.source_revision,
                result,
            });
            0
        };
        let cache = self.queries.text.as_ref().expect("cached search");
        let result = &cache.result;
        let (hits, next) = page(&result.hits, offset, limit)?;
        let status = result.sources.map(SourceState::from);
        Ok(Output::TextSearch(Box::new(TextSearchPage {
            state: search_end(result.state)?,
            sources: SourceStates {
                names: status[0],
                imports: status[1],
                exports: status[2],
                labels: status[3],
                comments: status[4],
                strings: status[5],
            },
            total: result.hits.len(),
            offset,
            next: next.map(|next| self.queries.seal(Scope::Text { run: cache.run }, next)),
            hits: hits
                .iter()
                .map(|hit| {
                    let (source, record) = match hit.key {
                        TextSourceKey::Name(_) => (TextSource::Names, None),
                        TextSourceKey::Import(id) => (TextSource::Imports, Some(u64::from(id))),
                        TextSourceKey::Export(id) => (TextSource::Exports, Some(u64::from(id))),
                        TextSourceKey::Label(_) => (TextSource::Labels, None),
                        TextSourceKey::Comment(_)
                        | TextSourceKey::PreComment(_)
                        | TextSourceKey::PostComment(_)
                        | TextSourceKey::PlateComment(_)
                        | TextSourceKey::FunctionNote(_) => (TextSource::Comments, None),
                        TextSourceKey::String(index) => (TextSource::Strings, Some(index as u64)),
                    };
                    let comment_kind = match hit.key {
                        TextSourceKey::Comment(_) => Some("end_of_line"),
                        TextSourceKey::PreComment(_) => Some("pre"),
                        TextSourceKey::PostComment(_) => Some("post"),
                        TextSourceKey::PlateComment(_) => Some("plate"),
                        TextSourceKey::FunctionNote(_) => Some("function"),
                        _ => None,
                    };
                    TextHitRow {
                        source,
                        record,
                        address: hit.address,
                        variants: variants(hit.matched_variants),
                        field: variant(hit.field),
                        range: TextRange {
                            start: hit.text_range.start,
                            end: hit.text_range.end,
                        },
                        snippet: hit.snippet.clone(),
                        origin: match hit.provenance {
                            TextProvenance::Live => TextOrigin::Computed,
                            TextProvenance::Saved => TextOrigin::Saved,
                        },
                        comment_kind,
                    }
                })
                .collect(),
        })))
    }

    /// Captures the enabled sources into a charged corpus and runs the
    /// desktop's matcher to completion, as one bounded job.
    fn run_text_search(
        &mut self,
        spec: &TextSearchSpec,
        run: u64,
    ) -> Result<TextSearchResult, Error> {
        use crate::search_jobs::{Capture, CaptureInput};
        let symbols = if spec.sources.contains(TextSources::NAMES) {
            self.symbol_table()?
        } else {
            None
        };
        let linkage = if spec.sources.contains(TextSources::IMPORTS)
            || spec.sources.contains(TextSources::EXPORTS)
        {
            Some(self.linkage_table()?)
        } else {
            None
        };
        let lease = self
            .results
            .reserve_transient(crate::search_text::TEXT_CORPUS_BASE_BYTES, &[])
            .ok_or_else(|| over_budget("The text search"))?;
        let mut capture = Capture::new(lease, spec.sources).map_err(invalid)?;
        let provenance = |saved| {
            if saved {
                TextProvenance::Saved
            } else {
                TextProvenance::Live
            }
        };
        let queries = &self.queries;
        let names = |f: &FunctionInfo| match queries.function_origin(f) {
            Origin::Saved => TextProvenance::Saved,
            Origin::Computed => TextProvenance::Live,
        };
        let input = CaptureInput {
            functions: &self.data.info.functions,
            names: &names,
            annotations: Some(&self.data.session.annotations),
            strings: &self.data.strings,
            strings_provenance: provenance(!self.queries.strings_live),
        };
        let results = &mut self.results;
        let mut admit = |reservation: &TransientReservation, bytes| {
            results.grow_transient(reservation, bytes, &[])
        };
        while !capture.step(&input, Duration::from_millis(50), &mut admit) {
            if self.options.cancellation.is_cancelled() {
                return Err(Error::new(ErrorCode::Cancelled, "Analysis cancelled"));
            }
        }
        let names = if self.data.info.functions_truncated
            || (symbols.is_none() && self.queries.symbol_summary.is_some())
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
        let strings = if !self.queries.strings_scanned {
            SourceStatus::Unavailable
        } else if self.data.strings_truncated {
            SourceStatus::Partial
        } else {
            SourceStatus::Available
        };
        let notes = SourceStatus::Available;
        let binding = TextBinding {
            binary_sha256: self.data.info.sha256.clone(),
            generation: self.worker_epoch,
            search_id: run,
            annotation_revision: 0,
            inventory_revision: self.queries.source_revision,
            symbol_revision: 0,
            linkage_revision: 0,
            strings_revision: 0,
            symbol_digest: symbols.as_ref().map(|s| s.digest().to_owned()),
            linkage_digest: linkage.as_ref().map(|l| l.digest.clone()),
        };
        let corpus = capture.into_builder().finish(
            symbols,
            linkage,
            [names, declared, declared, notes, notes, strings],
        );
        let reservation = self
            .results
            .reserve_transient(crate::search_text::TEXT_JOB_RESERVATION_BYTES, &[])
            .ok_or_else(|| over_budget("The text search"))?;
        let mut job =
            crate::search_text::TextJob::start(corpus, spec.clone(), binding.clone(), reservation)
                .map_err(|e| Error::new(ErrorCode::CommandFailed, e))?;
        let deadline = Instant::now() + self.options.worker_timeout;
        loop {
            if self.options.cancellation.is_cancelled() {
                job.cancel();
                return Err(Error::new(ErrorCode::Cancelled, "Analysis cancelled"));
            }
            match job.try_finish() {
                Ok(Some(result)) if result.binding == binding && &result.spec == spec => {
                    return Ok(result);
                }
                Ok(Some(_)) | Err(_) => {
                    return Err(Error::new(ErrorCode::CommandFailed, "Text search failed"));
                }
                Ok(None) if Instant::now() >= deadline => {
                    job.cancel();
                    return Err(Error::new(
                        ErrorCode::CommandFailed,
                        "Text search exceeded its deadline",
                    ));
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(2)),
            }
        }
    }

    /// Candidate data spans and split marks from every adopted source, as
    /// the desktop's Program listing builds them.
    fn listing_evidence(&mut self) -> Result<ListingEvidence, Error> {
        let linkage = self.linkage_table()?;
        let calls = self.call_index()?;
        let admissions: Vec<FunctionAdmission> = self
            .discovery
            .as_ref()
            .map(|state| {
                state
                    .pointer_recovery
                    .admissions
                    .values()
                    .copied()
                    .collect()
            })
            .unwrap_or_default();
        ListingEvidence::build(
            &self.data.info,
            Some(&linkage),
            admissions,
            &self.data.strings,
            calls.as_deref(),
            Some(&self.data.session),
        )
        .map_err(|e| Error::new(ErrorCode::CommandFailed, e))
    }

    fn data_evidence(&self, kind: EvidenceKind) -> DataEvidence {
        match kind {
            EvidenceKind::ImportSlot(id) => DataEvidence::ImportSlot {
                import: id,
                name: self.queries.linkage.as_ref().and_then(|adopted| {
                    adopted
                        .value
                        .imports
                        .iter()
                        .find(|import| import.id == id)
                        .and_then(|import| import.display.clone().or_else(|| import.raw.clone()))
                }),
            },
            EvidenceKind::Pointer { source, entry } => DataEvidence::Pointer { source, entry },
            EvidenceKind::String(index) => {
                let string = self.data.strings.get(index as usize);
                DataEvidence::String {
                    index,
                    encoding: string.map(|s| s.encoding.clone()).unwrap_or_default(),
                    text: string.map(|s| s.text.clone()).unwrap_or_default(),
                    origin: if self.queries.strings_live {
                        Origin::Computed
                    } else {
                        Origin::Saved
                    },
                }
            }
        }
    }

    /// Rows that start in `[address, address + length)`. Bodies come only
    /// from views this page loads: the function entered at or before
    /// `address`, then entries inside the range, at most one worker
    /// listing request. Project memory definitions take precedence over
    /// evidence. An unloaded body ends the page so the next page loads it.
    pub(super) fn listing_page(
        &mut self,
        address: u64,
        length: usize,
        rank: ListingRank,
        limit: Option<usize>,
    ) -> Result<Output, Error> {
        let limit = page_limit(limit)?;
        if length == 0 || length > MAX_BYTE_READ {
            return Err(invalid(format!(
                "A listing range is 1 to {MAX_BYTE_READ} bytes"
            )));
        }
        let end = address
            .checked_add(length as u64)
            .ok_or_else(|| Error::new(ErrorCode::InvalidAddress, "Listing range overflows"))?;
        let functions = &self.data.info.functions;
        let first = functions.partition_point(|f| f.address <= address);
        let mut entries: Vec<u64> = first
            .checked_sub(1)
            .map(|i| functions[i].address)
            .into_iter()
            .collect();
        entries.extend(
            functions[first..]
                .iter()
                .take_while(|f| f.address < end)
                .map(|f| f.address)
                .take(MAX_LISTING_FUNCTIONS - entries.len()),
        );
        let outcomes = if entries.is_empty() {
            Vec::new()
        } else {
            self.listing_views(&entries)?
        };
        let evidence = self.listing_evidence()?;
        let examined: Vec<u64> = outcomes.iter().map(|o| o.entry).collect();
        let indexes: Vec<_> = outcomes
            .iter()
            .filter_map(|o| o.view.as_ref())
            .map(|view| (view, crate::function_presentation::ListingIndex::new(view)))
            .collect();
        let failed = outcomes
            .iter()
            .filter(|o| o.view.is_none())
            .map(|o| o.entry);
        let rows = ProgramRows::new(
            &self.data.info.sections,
            indexes.iter().map(|(view, index)| BodySource {
                owner: view.address,
                listing: index.listing(view),
            }),
            failed,
        )
        .with_definitions(&self.data.definitions);
        let expansions = Expansions::default();
        let functions = &self.data.info.functions;
        let members = Default::default();
        let types = self.data.types.store();
        let layout = rows
            .layout(functions, &expansions)
            .with_evidence(&evidence)
            .with_types(types, &members);
        let instruction = |owner: u64, start: u64| {
            indexes
                .iter()
                .find(|(view, _)| view.address == owner)
                .and_then(|(view, index)| {
                    let listing = index.listing(view);
                    listing.position(start).and_then(|row| listing.get(row))
                })
        };
        let header = |entry: u64| match function_at(functions, entry) {
            Some(f) => ListingRow::Function {
                address: entry,
                name: f.name.clone(),
                origin: self.queries.function_origin(f),
            },
            None => ListingRow::Function {
                address: entry,
                name: String::new(),
                origin: Origin::Computed,
            },
        };
        let mut out = Vec::new();
        let mut next = None;
        let mut row = layout.at_or_after(Position::new(address, rank.into()));
        while let Some(current) = row {
            let position = current.position();
            if position.address >= end {
                break;
            }
            let unloaded =
                matches!(current, Row::Pending { entry, .. } if !examined.contains(&entry));
            // An unloaded body ends a page only after it made progress, so a
            // client following `next` always advances.
            if out.len() == limit || (unloaded && !out.is_empty()) {
                // The loop stops at `end`, so at least one byte remains.
                next = Some(ListingNext {
                    address: position.address,
                    rank: position.rank.into(),
                    length: usize::try_from(end - position.address).unwrap_or(length),
                });
                break;
            }
            out.push(match current {
                Row::Section { section, start } => ListingRow::Section {
                    address: start,
                    section,
                    name: self.data.info.sections[section].name.clone(),
                },
                Row::Function { entry } => header(entry),
                Row::Instruction { start, end, .. } | Row::Defined { start, end, .. } => {
                    let owner = current.function();
                    let decoded = if matches!(current, Row::Defined { .. }) {
                        crate::listing_edits::instruction_at(&self.replay_status.manual_code, start)
                    } else {
                        owner.and_then(|owner| instruction(owner, start))
                    }
                    .ok_or_else(|| {
                        Error::new(ErrorCode::CommandFailed, "Listing row lost its view")
                    })?;
                    ListingRow::Instruction {
                        address: start,
                        end,
                        function: owner,
                        bytes: decoded.bytes.clone(),
                        mnemonic: decoded.mnemonic.clone(),
                        operands: decoded.operands.clone(),
                    }
                }
                Row::Undefined { start, end } => ListingRow::Undefined {
                    address: start,
                    end,
                },
                Row::Byte { address } => ListingRow::Undefined {
                    address,
                    end: address.saturating_add(1),
                },
                Row::ZeroFill { start, end } => ListingRow::ZeroFill {
                    address: start,
                    end,
                },
                Row::Pending { entry, start, end } => ListingRow::Pending {
                    address: start,
                    end,
                    function: entry,
                },
                Row::Data { start, end, kind } => ListingRow::Data {
                    address: start,
                    end,
                    evidence: self.data_evidence(kind),
                },
                Row::Typed { start, end, .. } => ListingRow::Typed {
                    address: start,
                    end,
                    definition: DataDefinition::at(self, start).ok_or_else(|| {
                        Error::new(ErrorCode::CommandFailed, "Listing row lost its data type")
                    })?,
                },
            });
            row = layout.next(&current);
        }
        Ok(Output::Listing(Box::new(ListingPage {
            address,
            end,
            rows: out,
            next,
            evidence: self.evidence(),
        })))
    }

    /// One worker listing request, validated as the desktop validates it:
    /// an ordered, non-empty prefix of the entries with checked views.
    fn listing_views(&mut self, entries: &[u64]) -> Result<Vec<ListingOutcome>, Error> {
        let binding = ListingBinding {
            generation: self.worker_epoch,
            token: self.queries.next_listing_request(),
        };
        let Response::Listing {
            binding: actual,
            outcomes,
        } = self.request(Request::Listing {
            binding,
            entries: entries.to_vec(),
        })?
        else {
            return self.unexpected();
        };
        let answers = actual == binding
            && !outcomes.is_empty()
            && outcomes.len() <= entries.len()
            && outcomes.iter().zip(entries).all(|(outcome, entry)| {
                outcome.entry == *entry
                    && outcome
                        .view
                        .as_ref()
                        .is_none_or(|view| view.address == *entry)
            });
        if !answers {
            return self.unexpected();
        }
        let ranges =
            crate::selection::MappedRanges::new(&self.data.info.sections).map_err(worker_failed)?;
        for outcome in &outcomes {
            let valid = self.data.definitions.allows_entry(outcome.entry)
                && crate::call_analysis::code_address(&self.data.info, outcome.entry)
                && outcome.view.as_ref().is_none_or(|view| {
                    crate::project::validate_view(view, &ranges, &self.data.info).is_ok()
                        && self
                            .data
                            .definitions
                            .validate_live_view(view, &self.replay_status.manual_code)
                            .is_ok()
                });
            if !valid {
                self.stop();
                return Err(worker_failed("Invalid worker listing view"));
            }
        }
        Ok(outcomes)
    }

    pub(super) fn data_at(&mut self, address: u64) -> Result<Output, Error> {
        let sections = &self.data.info.sections;
        let Some(index) = sections
            .partition_point(|s| s.address <= address)
            .checked_sub(1)
            .filter(|&i| address - sections[i].address < sections[i].size)
        else {
            return Err(Error::new(
                ErrorCode::InvalidAddress,
                "Address is outside every section",
            ));
        };
        let section = &sections[index];
        let section = SectionRef {
            index,
            name: section.name.clone(),
            executable: section.executable,
            file_backed: section.backs(address, 1),
        };
        let evidence = self.listing_evidence()?;
        let item = match evidence
            .covering(address)
            .copied()
            .filter(|item| !self.data.definitions.suppresses(item.start, item.end))
        {
            Some(item) => {
                let length = usize::try_from(item.end - item.start)
                    .unwrap_or(usize::MAX)
                    .min(MAX_BYTE_READ);
                let Response::Bytes {
                    address: actual,
                    bytes,
                } = self.request(Request::Bytes {
                    address: item.start,
                    length,
                })?
                else {
                    return self.unexpected();
                };
                if actual != item.start || bytes.len() != length {
                    return self.unexpected();
                }
                Some(DataItem {
                    start: item.start,
                    end: item.end,
                    evidence: self.data_evidence(item.kind),
                    bytes_truncated: (length as u64) < item.end - item.start,
                    bytes,
                })
            }
            None => None,
        };
        let count = self.replay_status.manual_data.incoming(address).len();
        let pointers = (count != 0).then_some(count);
        let references = self.call_index()?.map_or(
            ReferenceCounts {
                pointers,
                calls: 0,
                accesses: 0,
                addresses: 0,
            },
            |index| {
                let counts = crate::xrefs::counts(&index, address);
                ReferenceCounts {
                    pointers,
                    calls: counts.calls,
                    accesses: counts.accesses,
                    addresses: counts.addresses,
                }
            },
        );
        Ok(Output::Data(Box::new(DataAt {
            address,
            section,
            definition: DataDefinition::at(self, address),
            item,
            function: function_at(&self.data.info.functions, address)
                .map(|f| self.queries.function_row(f)),
            references,
            evidence: self.evidence(),
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The scope alone decides: same session, address, revision and offset,
    /// with no rows to bound the offset.
    #[test]
    fn xref_continuations_bind_direction_and_evidence_revision() {
        let queries = Queries::new(None);
        let scope = |revision, direction| Scope::Xrefs {
            revision,
            address: 0x1000,
            direction,
        };
        let token = Continuation(queries.seal(scope(1, XrefDirection::From), 1));
        assert_eq!(
            queries
                .open(Some(&token), scope(1, XrefDirection::From))
                .unwrap(),
            1
        );
        assert!(
            queries
                .open(Some(&token), scope(1, XrefDirection::To))
                .is_err()
        );
        assert!(
            queries
                .open(Some(&token), scope(2, XrefDirection::From))
                .is_err()
        );
    }
}
