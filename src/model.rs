use serde::{Deserialize, Serialize};

pub(crate) mod wire;

/// Parent-enforced deadline for one contained worker request. Progress does not extend it.
pub const WORKER_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Enforced by both the worker and the desktop before syntax-cache construction.
pub const MAX_DECOMPILED_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_CODE_MAPPINGS: usize = 32_768;
pub const MAX_MAPPING_ADDRESSES: usize = 64;
pub const MAX_CODE_ADDRESS_REFS: usize = 131_072;
pub const MAX_SEARCH_PATTERN_BYTES: usize = 256;
pub const MAX_SEARCH_RESULTS: usize = 10_000;
pub const MAX_SEARCH_PAGE_RESULTS: usize = 256;
pub const MAX_SEARCH_STEP_BYTES: u64 = 1024 * 1024;
// Full-domain scans plus bounded result and section restarts.
pub const MAX_SEARCH_STEPS: u64 =
    crate::analysis::MAX_IMAGE_BYTES.div_ceil(MAX_SEARCH_STEP_BYTES) + 64;
pub const MAX_MEMORY_SEARCH_REPLY_BYTES: usize = 32 * 1024;

pub const MAX_STRING_RESULTS: usize = 10_000;
/// Function inventory ceiling shared by loaders, worker replies, projects, and
/// reference validation. Large x64 PEs near the image size limit can carry
/// over 260,000 runtime functions. Discovery has its own smaller work budgets.
pub const MAX_FUNCTIONS: usize = 262_144;
pub const MAX_FUNCTION_NAME_BYTES: usize = 256;
/// Limits for the worker-only demangled-name backend. Raw identities are never
/// truncated to meet a display budget; callers keep the original name separately.
pub const MAX_SYMBOL_RAW_BYTES: usize = 4096;
pub const MAX_SYMBOL_DISPLAY_BYTES: usize = 1024;
pub const MAX_SYMBOL_FORMAT_WRITES: usize = 8192;
/// Cumulative MSVC parser entries, expanded-tree visits and payload bytes.
/// Includes backreference clones and memorization/equality walks; never resets
/// when entering a template's local backreference context.
pub const MAX_SYMBOL_MSVC_PARSE_WORK: usize = 32_768;
/// Itanium parser and renderer depth. Rust v0 additionally has its own pinned
/// backend depth limit (500); neither replaces the worker's resource controls.
pub const SYMBOL_DEMANGLE_RECURSION_LIMIT: u32 = 128;
/// Worker-derived symbol-name table: exact original symbols and compact
/// display names, kept apart from the function inventory and never persisted.
/// Records beyond either table bound are omitted; their functions keep the
/// effective inventory name.
pub const MAX_SYMBOL_NAME_RECORDS: usize = 65_536;
/// Total [`symbol_record_bytes`] of one table.
pub const MAX_SYMBOL_NAME_TABLE_BYTES: usize = 8 * 1024 * 1024;
/// One symbol-name reply holds at most this many records and encoded record
/// bytes, whichever fills first. A single record always fits.
pub const MAX_SYMBOL_NAME_PAGE_RECORDS: usize = 1024;
pub const MAX_SYMBOL_NAME_PAGE_BYTES: usize = 64 * 1024;
/// Total JSON-escaped bytes of all inventory names, excluding quotation marks.
/// With 43 bytes per entry for structure and 20-digit addresses, a full
/// inventory serializes to at most 43 * 262_144 + 8 MiB + 1 bytes (19.7 MB).
pub const MAX_FUNCTION_NAME_JSON_BYTES: usize = 8 * 1024 * 1024;
/// Largest encoded worker reply, excluding its newline. Fits the largest
/// function inventory (19.7 MB) with either all three reference classes
/// (about 6.3 MB) or worst-case section metadata (6.8 MB) plus the live
/// PDB name index (under 4.6 MB even when each name byte needs escaping).
pub const MAX_REPLY_BYTES: usize = 32 * 1024 * 1024;
/// Largest byte range one `Bytes` request may read.
pub const MAX_BYTE_READ: usize = 64 * 1024;
/// Deserialization caps for collections shared by worker replies and projects.
/// Tighter semantic limits are validated after decoding.
pub const MAX_SECTIONS: usize = 4096;
pub const MAX_WARNINGS: usize = 128;
pub const MAX_GRAPH_BLOCKS: usize = 128;
pub const MAX_GRAPH_EDGES: usize = 4096;
pub const MAX_GRAPH_CALLS: usize = 2048;
pub const MAX_GRAPH_INSTRUCTIONS: usize = 2048;
pub const MAX_INSTRUCTION_BYTES: usize = 32;
pub const MAX_PROJECT_STRINGS: usize = 20_000;
pub const MAX_CRYPTO_MATCHES: usize = 10_000;
pub const MIN_STRING_LENGTH: usize = 4;
pub const MAX_STRING_MINIMUM: usize = 64;
/// Per request, never a cumulative session ceiling.
pub const MAX_ANALYSIS_FUNCTIONS: usize = 128;
/// Interrupted batches retry each affected seed individually at most once.
pub const MAX_DISCOVERY_INTERRUPTION_ATTEMPTS: usize = 2;
/// Automatic worker restarts during one logical discovery run, shared by the
/// desktop and headless controllers. Successful resumed batches do not refund it.
pub const MAX_DISCOVERY_RESUMES: u8 = 3;
/// Entries in one function-name synchronization. Requests are also packed by
/// encoded size with [`sync_chunks`] or [`sync_entry_bytes`].
pub const MAX_DISCOVERY_SYNC_FUNCTIONS: usize = 1024;
/// Encoded entry bytes per synchronization, leaving room for the request
/// envelope below the 60 KiB request limit.
pub const MAX_SYNC_FUNCTION_BYTES: usize = 48 * 1024;
pub const MAX_ANALYSIS_INSTRUCTIONS: usize = 16_384;
/// Functions one Program-listing request may name; each runs the Graph path.
pub const MAX_LISTING_FUNCTIONS: usize = 32;
/// Once a Program-listing reply's encoded views reach this size, no further
/// function starts. The first entry is always examined.
pub const MAX_LISTING_REPLY_BYTES: usize = 4 * 1024 * 1024;
/// Elapsed allowance after which no further Program-listing function starts.
pub const LISTING_ALLOWANCE: std::time::Duration = std::time::Duration::from_millis(250);
/// Executable bytes inspected by one function-start pattern request.
pub const MAX_PATTERN_SCAN_BYTES: u64 = 1024 * 1024;
/// Pattern matching is chunked so a match flood has a local bound.
pub const PATTERN_SCAN_CHUNK_BYTES: usize = 64 * 1024;
pub const MAX_PATTERN_MATCHES_PER_CHUNK: usize = 4_096;
pub const MAX_PATTERN_MATCHES: usize =
    MAX_PATTERN_MATCHES_PER_CHUNK * (MAX_PATTERN_SCAN_BYTES as usize / PATTERN_SCAN_CHUNK_BYTES);
pub const MAX_PATTERN_VALIDATIONS: usize = 128;
/// Parent-accepted replies that perform pattern cursor work. Coverage-only
/// preparation is accounted separately by its distinct function identities.
/// An image can consume the entire cursor allowance. Extra match resumes
/// can therefore leave partial coverage on the largest files.
pub const MAX_PATTERN_CURSOR_STEPS: usize = 256;
/// Cursor replies that claim an uncharged match-point resume. Keeping this
/// separate prevents coverage preparation from replenishing the smaller bound.
pub const MAX_PATTERN_RESUME_STEPS: usize = 64;
/// Complete inventory rows the parent will reconstruct and validate while the
/// pattern phase is active. Unchanged inventories cost no rows. This admits an
/// initial full inventory and several replacement-worker epochs while bounding
/// repeated full replacements or tiny deltas that force complete validation.
pub const MAX_PATTERN_INVENTORY_VALIDATION_ROWS: usize = MAX_FUNCTIONS * 8;
/// Every prepared function consumes at least one decode attempt. The identities
/// let the parent reject repeated coverage claims from one worker epoch.
pub const MAX_PATTERN_COVERAGE: usize = MAX_ANALYSIS_INSTRUCTIONS;
/// Shared per-batch and session aggregate evidence caps. Reaching an aggregate
/// cap marks coverage partial; seed processing can still continue.
pub const MAX_CALL_REFERENCES: usize = 16_384;
pub const MAX_DATA_REFERENCES: usize = 16_384;
pub const MAX_DATA_OPERATIONS: usize = 131_072;
pub const MAX_DATA_OPERATIONS_PER_INSTRUCTION: usize = 256;
pub const MAX_DATA_OPERATION_INPUTS: usize = 16;
pub const MAX_DATA_ACCESS_BYTES: u32 = 64;
/// Address-taking evidence, separate from data accesses. References are
/// capped per reply and per discovery publication; candidates per batch.
pub const MAX_ADDRESS_REFERENCES: usize = 16_384;
pub const MAX_ADDRESS_CANDIDATES: usize = 16_384;
/// Lowest target accepted as address-taking evidence. Smaller values are far
/// more often counts, flags or offsets than pointers, so low-address images
/// deliberately lose these references.
pub const MIN_ADDRESS_REFERENCE_TARGET: u64 = 0x1000;
/// Cumulative ELF metadata records, pointer slots and candidate attempts per discovery.
pub const MAX_METADATA_RECORDS: usize = MAX_DATA_OPERATIONS;
pub const MAX_POINTER_SLOTS: usize = 8 * MAX_DATA_OPERATIONS;
pub const MAX_FUNCTION_ADMISSIONS: usize = MAX_DATA_REFERENCES;
/// Independent cursor/rebuild limits, shared by all pointer recovery phases.
pub const MAX_POINTER_STEPS: usize = MAX_PATTERN_CURSOR_STEPS;

/// Compact p-code operations retained per function for register propagation.
pub const MAX_DATA_RETAINED_OPERATIONS: usize = 16_384;
/// Register/unique byte ranges with known constant values at any point.
pub const MAX_DATA_TRACKED_VALUES: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataAccess {
    Read,
    Write,
}

/// How a data reference's pointer was established.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataProvenance {
    /// The accessing instruction's own p-code yields a constant pointer.
    #[default]
    InstructionLocal,
    /// The pointer depends on register constants established by earlier
    /// instructions, including values agreed on by incoming paths.
    Propagated,
}

/// A direct memory access established from engine p-code.
/// This does not classify the target as a data object or runtime pointer.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DataReference {
    pub function: u64,
    pub address: u64,
    pub target: u64,
    pub size: u32,
    pub access: DataAccess,
    /// Absent in replies from earlier workers, which were instruction-local only.
    #[serde(default)]
    pub provenance: DataProvenance,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DataAnalysis {
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_DATA_REFERENCES }>")]
    pub references: Vec<DataReference>,
    pub operations_charged: usize,
    pub accesses_examined: usize,
    pub unresolved_accesses: usize,
    pub omitted_accesses: usize,
    pub unsupported_instructions: usize,
    pub partial: bool,
}

/// A concrete pointer-width address materialized by the instruction at
/// `address` (x86 LEA or immediate, AArch64 ADRP/ADD or constant composition)
/// into a general register or a stored value. This records address formation,
/// not a proven source-language pointer, a memory access, or a runtime use.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressReference {
    pub function: u64,
    pub address: u64,
    pub target: u64,
    pub provenance: DataProvenance,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressAnalysis {
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_ADDRESS_REFERENCES }>")]
    pub references: Vec<AddressReference>,
    /// Pointer-width values reaching a register or store sink, charged
    /// before validation and deduplication.
    pub candidates_examined: usize,
    /// Candidates outside every file-backed section, below
    /// [`MIN_ADDRESS_REFERENCE_TARGET`], or wider than the ABI.
    pub omitted_candidates: usize,
    pub unsupported_instructions: usize,
    pub partial: bool,
}

/// An established direct call decoded from `address` while walking `caller`.
/// This records machine-code evidence, not a recovered source-language call.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CallReference {
    pub caller: u64,
    pub address: u64,
    pub target: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AnalysisStage {
    Seeds,
    Calls,
    Publish,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisProgress {
    pub stage: AnalysisStage,
    pub functions_examined: usize,
    pub decode_attempts: usize,
}

/// A fresh worker computation, or a discovery session's cumulative aggregate.
/// Projects store aggregates only through `discovery::DiscoverySnapshot`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CallAnalysis {
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_CALL_REFERENCES }>")]
    pub references: Vec<CallReference>,
    /// Optional for legacy protocol replies; absent evidence is not a fresh
    /// empty computation.
    #[serde(default)]
    pub data: Option<DataAnalysis>,
    /// Address-taking evidence. `None` is unavailable or not recomputed;
    /// `Some` with no references is an examined empty result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addresses: Option<Box<AddressAnalysis>>,
    pub functions_examined: usize,
    /// Charged decode attempts, including failures and instructions omitted by
    /// display limits. This is a work count, not the size of a displayed graph.
    pub decode_attempts: usize,
    pub unresolved_calls: usize,
    pub skipped_fallthrough_calls: usize,
    pub failed_functions: usize,
    pub partial: bool,
}

/// Parent session identity, echoed by a disposable worker. Request IDs are
/// additionally checked by the transport and the desktop's pending request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryBinding {
    pub generation: u64,
    pub epoch: u64,
    pub revision: u64,
    pub batch: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiscoveryStatus {
    Done,
    PartialByOwnLimit,
    Failed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiscoveryOutcome {
    pub address: u64,
    pub status: DiscoveryStatus,
}

/// A worker's function inventory relative to the revision the parent last
/// adopted from it. Revisions are scoped to one worker process.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "change", rename_all = "snake_case")]
pub enum InventoryChange {
    /// Identical to the requested base.
    Unchanged { revision: u64 },
    /// The requested base with strictly ordered, disjoint upserts and removals.
    Delta {
        base: u64,
        revision: u64,
        #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_FUNCTIONS }>")]
        upserts: Vec<FunctionInfo>,
        #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_FUNCTIONS }>")]
        removals: Vec<u64>,
    },
    /// The complete inventory, sent when the parent holds no matching base.
    Replace {
        revision: u64,
        #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_FUNCTIONS }>")]
        functions: Vec<FunctionInfo>,
    },
}

impl InventoryChange {
    pub fn revision(&self) -> u64 {
        match self {
            Self::Unchanged { revision }
            | Self::Delta { revision, .. }
            | Self::Replace { revision, .. } => *revision,
        }
    }

    /// The complete inventory this change produces from `base`, which must be
    /// the inventory adopted at the revision the request named. Unchanged rows
    /// are moved or shared, never revalidated here; callers validate the result.
    pub fn apply(
        self,
        base: Option<(u64, &[FunctionInfo])>,
    ) -> Result<Option<Vec<FunctionInfo>>, String> {
        match self {
            Self::Replace { functions, .. } => Ok(Some(functions)),
            Self::Unchanged { revision } => match base {
                Some((current, _)) if current == revision => Ok(None),
                _ => Err("Unchanged inventory does not match the adopted revision".into()),
            },
            Self::Delta {
                base: from,
                revision,
                upserts,
                removals,
            } => {
                let Some((current, functions)) = base.filter(|(current, _)| *current == from)
                else {
                    return Err("Inventory delta does not match the adopted revision".into());
                };
                if revision
                    != current
                        .checked_add(1)
                        .ok_or("Inventory revision overflow")?
                    || upserts.len().saturating_add(removals.len()) > MAX_FUNCTIONS
                    || upserts.is_empty() && removals.is_empty()
                    || upserts
                        .windows(2)
                        .any(|pair| pair[0].address >= pair[1].address)
                    || removals.windows(2).any(|pair| pair[0] >= pair[1])
                    || upserts
                        .iter()
                        .any(|function| function.name.len() > MAX_FUNCTION_NAME_BYTES)
                {
                    return Err("Invalid inventory delta bounds or ordering".into());
                }
                let mut merged = Vec::with_capacity(
                    (functions.len() + upserts.len()).min(MAX_FUNCTIONS.saturating_add(1)),
                );
                let mut upserts = upserts.into_iter().peekable();
                let mut removals = removals.into_iter().peekable();
                let mut rows = functions.iter().peekable();
                loop {
                    let next = [
                        rows.peek().map(|row| row.address),
                        upserts.peek().map(|row| row.address),
                        removals.peek().copied(),
                    ]
                    .into_iter()
                    .flatten()
                    .min();
                    let Some(address) = next else { break };
                    let existing = rows.next_if(|row| row.address == address);
                    let upsert = upserts.next_if(|row| row.address == address);
                    let removed = removals.next_if_eq(&address).is_some();
                    match (existing, upsert, removed) {
                        (Some(_), None, true) => {}
                        (Some(row), None, false) => merged.push(row.clone()),
                        (_, Some(row), false) => merged.push(row),
                        _ => return Err("Inventory delta removes an absent or upserted row".into()),
                    }
                    if merged.len() > MAX_FUNCTIONS {
                        return Err("Inventory delta exceeds the function limit".into());
                    }
                }
                Ok(Some(merged))
            }
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiscoveryBatch {
    pub binding: DiscoveryBinding,
    pub inventory: InventoryChange,
    pub truncated: bool,
    pub analysis: CallAnalysis,
    /// The examined prefix of the request's seeds; the suffix remains pending.
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_ANALYSIS_FUNCTIONS }>")]
    pub outcomes: Vec<DiscoveryOutcome>,
    /// Present exactly for a pattern-scan request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patterns: Option<PatternScan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pointers: Option<Box<PointerScan>>,
    /// Metadata work rebuilt by a seed batch after worker replacement.
    #[serde(default)]
    pub recovery_records: usize,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::bounded::vec::<_, _, { MAX_PATTERN_ADMISSIONS }>"
    )]
    pub admissions: Vec<FunctionAdmission>,
}

/// Function starts admitted by one pattern-scan request.
pub const MAX_PATTERN_ADMISSIONS: usize = 128;

/// One bounded step of the function-start pattern scan. Admitted starts are
/// in the reply's inventory and become ordinary discovery seeds.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatternScan {
    /// Where the next request continues; `None` when the scan is complete.
    pub next: Option<u64>,
    pub scanned_bytes: u64,
    pub matches: usize,
    /// Candidates whose code was decoded and checked.
    pub validated: usize,
    /// Strictly increasing new function starts.
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_PATTERN_ADMISSIONS }>")]
    pub admitted: Vec<u64>,
    /// Strictly increasing established function entries decoded to learn which
    /// bytes are already code. Each identity may appear once per worker epoch.
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_PATTERN_COVERAGE }>")]
    pub covered: Vec<u64>,
    /// Limits or failures left part of the scan unexamined.
    pub partial: bool,
}

/// Typed source cursor; seed work stays separate from source scanning.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiscoveryCursor {
    Pointers(PointerCursor),
    Patterns(u64),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PointerCursor {
    pub phase: PointerPhase,
    pub position: u64,
    pub run_start: Option<u64>,
    pub first_target: Option<u64>,
    pub confirmed: bool,
    pub pending: Option<u64>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum PointerPhase {
    #[default]
    Metadata,
    Tables,
    Tails,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdmissionReason {
    PointerTable,
    InitMetadata,
    CorroboratedTail,
    CrtForwarder,
    Pattern,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PointerEncoding {
    Absolute,
    Relative,
    LocalSymbol,
    Direct,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BoundaryEvidence {
    Fde,
    Pattern,
    Format,
    Forwarder,
}

/// Sparse, fixed-size admission witness, separate from names and references.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionAdmission {
    pub entry: u64,
    pub reason: AdmissionReason,
    pub source: u64,
    pub owner: Option<u64>,
    pub encoding: PointerEncoding,
    pub boundary: BoundaryEvidence,
    pub table: Option<u64>,
}

impl FunctionAdmission {
    pub fn hover_text(&self) -> String {
        let reason = match self.reason {
            AdmissionReason::PointerTable => "Pointer table",
            AdmissionReason::InitMetadata => "ELF init/fini metadata",
            AdmissionReason::CorroboratedTail => "Corroborated tail jump",
            AdmissionReason::CrtForwarder => "Init/fini forwarder",
            AdmissionReason::Pattern => "Function-start pattern",
        };
        let boundary = match self.boundary {
            BoundaryEvidence::Fde => "FDE boundary",
            BoundaryEvidence::Pattern => "Pattern boundary",
            BoundaryEvidence::Format => "Format entry",
            BoundaryEvidence::Forwarder => "Verified forwarder",
        };
        let encoding = match self.encoding {
            PointerEncoding::Absolute => "Absolute pointer",
            PointerEncoding::Relative => "ELF RELATIVE",
            PointerEncoding::LocalSymbol => "Local symbol relocation",
            PointerEncoding::Direct => "Direct address",
        };
        let mut text = format!("{reason} · {boundary}\n{encoding} · {:#x}", self.source);
        if let Some(owner) = self.owner {
            text.push_str(&format!("\nOwner {owner:#x}"));
        }
        if let Some(table) = self.table {
            text.push_str(&format!("\nTable {table:#x}"));
        }
        text
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PointerScan {
    pub next: Option<PointerCursor>,
    pub records: usize,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_PATTERN_COVERAGE }>")]
    pub covered: Vec<u64>,
    pub slots: usize,
    pub candidates: usize,
    pub decode_attempts: usize,
    pub partial: bool,
}

/// Cumulative parent-accepted recovery costs, exported by the differential harness.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RecoveryAccounting {
    pub metadata_records: usize,
    pub pointer_slots: usize,
    pub candidates: usize,
    pub decode_attempts: usize,
    pub cursor_steps: usize,
    pub inventory_rows: usize,
    pub witnesses: usize,
}

/// UTF-8 byte span in rendered C and its originating machine instructions.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CodeMapping {
    pub start: usize,
    pub end: usize,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_MAPPING_ADDRESSES }>")]
    pub addresses: Vec<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionInfo {
    pub address: u64,
    pub name: String,
}

/// The bounded inventory spelling of an engine-side function name.
pub(crate) fn inventory_spelling(name: &str) -> &str {
    let mut end = name.len().min(MAX_FUNCTION_NAME_BYTES);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    &name[..end]
}

/// Bytes `serde_json` emits for `text` inside a string literal, excluding quotes.
/// Upper bound on one synchronization entry's encoding: braces, keys, quotes,
/// a 20-digit address and a separator around the escaped name.
pub fn sync_entry_bytes(name: &str) -> usize {
    json_escaped_len(name) + 48
}

/// Consecutive name synchronizations, each within both the entry count and
/// the encoded byte budget. A single entry always fits, since names are
/// bounded by [`MAX_FUNCTION_NAME_BYTES`].
pub fn sync_chunks(functions: &[FunctionInfo]) -> impl Iterator<Item = &[FunctionInfo]> {
    let mut rest = functions;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let mut bytes = 0;
        let length = rest
            .iter()
            .take(MAX_DISCOVERY_SYNC_FUNCTIONS)
            .take_while(|function| {
                bytes += sync_entry_bytes(&function.name);
                bytes <= MAX_SYNC_FUNCTION_BYTES
            })
            .count()
            .max(1);
        let (chunk, tail) = rest.split_at(length);
        rest = tail;
        Some(chunk)
    })
}

pub fn json_escaped_len(text: &str) -> usize {
    // Only ASCII bytes expand. Count the unchanged UTF-8 bytes directly.
    const WIDTH: [u8; 256] = {
        let mut widths = [1; 256];
        let mut i = 0;
        while i < 0x20 {
            widths[i] = match i {
                8 | 9 | 10 | 12 | 13 => 2,
                _ => 6,
            };
            i += 1;
        }
        widths[b'"' as usize] = 2;
        widths[b'\\' as usize] = 2;
        widths
    };
    text.bytes().map(|b| WIDTH[b as usize] as usize).sum()
}

/// Exact lookup in an inventory validated by [`validate_functions`].
pub fn function_at(functions: &[FunctionInfo], address: u64) -> Option<&FunctionInfo> {
    functions
        .binary_search_by_key(&address, |function| function.address)
        .ok()
        .map(|index| &functions[index])
}

/// Count, ordering, and name bounds that make [`function_at`] valid. Worker
/// inventories also respect the aggregate escaped-name budget; legacy projects
/// pass `max_name_bytes` matching their original, larger per-name bound.
pub fn validate_functions(
    functions: &[FunctionInfo],
    max_name_bytes: usize,
    name_budget: bool,
) -> Result<(), String> {
    if functions.len() > MAX_FUNCTIONS {
        return Err(format!(
            "Function inventory exceeds the {MAX_FUNCTIONS}-entry limit"
        ));
    }
    let mut escaped = 0usize;
    for (index, function) in functions.iter().enumerate() {
        if index > 0 && functions[index - 1].address >= function.address {
            return Err("Function inventory is not strictly ordered by address".into());
        }
        if function.name.len() > max_name_bytes {
            return Err("Function name exceeds its length limit".into());
        }
        if name_budget {
            escaped = escaped.saturating_add(json_escaped_len(&function.name));
        }
    }
    if name_budget && escaped > MAX_FUNCTION_NAME_JSON_BYTES {
        return Err("Function names exceed the inventory byte budget".into());
    }
    Ok(())
}

/// One function's exact original symbol and its worker-derived display name.
/// `raw` is identity evidence only for display and lookup; the inventory name
/// stays the engine/replay name. `display` never carries type information.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SymbolName {
    pub address: u64,
    pub raw: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
}

/// Upper bound on one record's JSON encoding: braces, keys, quotes, a 20-digit
/// address and separators around the escaped strings.
pub fn symbol_record_bytes(record: &SymbolName) -> usize {
    json_escaped_len(&record.raw)
        + record
            .display
            .as_deref()
            .map_or(0, |display| json_escaped_len(display) + 16)
        + 48
}

/// Identity of the table a worker derived at open; pages must reproduce it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SymbolNameSummary {
    /// SHA-256 over every record, in order (see `symbol_names::digest`).
    pub digest: String,
    pub records: usize,
    /// Records were omitted by the table bounds.
    pub truncated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SymbolNamePage {
    pub digest: String,
    pub cursor: usize,
    /// Cursor of the following page; absent on the last page.
    pub next: Option<usize>,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_SYMBOL_NAME_PAGE_RECORDS }>")]
    pub entries: Vec<SymbolName>,
}

/// The loader splits ARM code at every proven change of instruction set.
/// A data mapping has no instruction set, even inside an ELF text section.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArmMode {
    Arm,
    Thumb,
}

impl ArmMode {
    pub(crate) fn alignment(self) -> u64 {
        match self {
            Self::Arm => 4,
            Self::Thumb => 2,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arm_mode: Option<ArmMode>,
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub file_offset: u64,
    pub file_size: u64,
    pub executable: bool,
}

impl SectionInfo {
    /// Whether `[address, address + length)` lies in this section's
    /// file-backed bytes.
    pub fn backs(&self, address: u64, length: u64) -> bool {
        address
            .checked_sub(self.address)
            .and_then(|offset| offset.checked_add(length))
            .is_some_and(|end| end <= self.size.min(self.file_size))
    }
}

/// Identity of an opened file, independent of its current pathname.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileIdentity {
    pub device: u64,
    pub inode: u64,
    /// Upper half of Windows' 128-bit file ID; zero for Unix inode numbers.
    #[serde(default)]
    pub inode_high: u64,
}

impl FileIdentity {
    pub fn from_file(file: &std::fs::File) -> Option<Self> {
        #[cfg(windows)]
        {
            crate::windows::file_identity(file).ok()
        }
        #[cfg(not(windows))]
        {
            Self::from_metadata(&file.metadata().ok()?)
        }
    }

    pub fn from_metadata(metadata: &std::fs::Metadata) -> Option<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Some(Self {
                device: metadata.dev(),
                inode: metadata.ino(),
                inode_high: 0,
            })
        }
        #[cfg(not(unix))]
        {
            let _ = metadata;
            None
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BinaryInfo {
    #[serde(default, skip_serializing_if = "crate::loader::Loader::automatic")]
    pub loader: crate::loader::Loader,
    pub path: String,
    pub architecture: String,
    pub format: String,
    pub entry: u64,
    pub file_len: u64,
    pub sha256: String,
    pub source_identity: Option<FileIdentity>,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_SECTIONS }>")]
    pub sections: Vec<SectionInfo>,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_FUNCTIONS }>")]
    pub functions: Vec<FunctionInfo>,
    #[serde(default)]
    pub functions_truncated: bool,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_WARNINGS }>")]
    pub warnings: Vec<String>,
}

/// Legacy Mach-O section membership computed only by the parsing worker.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachoLegacySections {
    /// Strictly increasing indices into the fresh section list avoid duplicating it.
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_SECTIONS }>")]
    pub indices: Vec<usize>,
    pub entry: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Instruction {
    pub address: u64,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_INSTRUCTION_BYTES }>")]
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BasicBlock {
    pub address: u64,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_GRAPH_INSTRUCTIONS }>")]
    pub instructions: Vec<Instruction>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EdgeKind {
    Branch,
    True,
    False,
    Unknown,
}

/// Analysis evidence beyond the instruction's own encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EdgeEvidence {
    /// A destination of a switch table recovered by engine flow analysis.
    EngineJumpTable,
    /// A local handler reached on unwinding the indicated call.
    ExceptionLandingPad { call: u64 },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(into = "EdgeRecord", try_from = "EdgeRecord")]
pub struct Edge {
    pub source: u64,
    pub target: Option<u64>,
    pub kind: EdgeKind,
    /// Absent in projects saved before switch recovery.
    pub evidence: Option<EdgeEvidence>,
}

// Like CallRecord, preserve the original discriminants on disk. An older
// reader can ignore the additional field before dropping incompatible flow.
#[derive(Serialize, Deserialize)]
struct EdgeRecord {
    source: u64,
    target: Option<u64>,
    kind: EdgeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    evidence: Option<EdgeEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exception_call: Option<u64>,
}

impl From<Edge> for EdgeRecord {
    fn from(edge: Edge) -> Self {
        let (evidence, exception_call) = match edge.evidence {
            Some(EdgeEvidence::ExceptionLandingPad { call }) => (None, Some(call)),
            evidence => (evidence, None),
        };
        Self {
            source: edge.source,
            target: edge.target,
            kind: edge.kind,
            evidence,
            exception_call,
        }
    }
}

impl TryFrom<EdgeRecord> for Edge {
    type Error = &'static str;

    fn try_from(record: EdgeRecord) -> Result<Self, Self::Error> {
        let evidence = match (record.evidence, record.exception_call) {
            (None, Some(call)) => Some(EdgeEvidence::ExceptionLandingPad { call }),
            (Some(EdgeEvidence::ExceptionLandingPad { .. }), _) | (Some(_), Some(_)) => {
                return Err("Invalid or conflicting edge evidence");
            }
            (evidence, None) => evidence,
        };
        Ok(Self {
            source: record.source,
            target: record.target,
            kind: record.kind,
            evidence,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "CallRecord", try_from = "CallRecord")]
pub struct CallSite {
    pub address: u64,
    /// Direct machine call only. No discovery or ABI decision may promote
    /// a display-time indirect target to an established direct edge.
    pub target: Option<u64>,
    pub inferred: Option<IndirectTarget>,
    /// Why this call has no normal return. A local exception landing pad
    /// can still be reachable. Absent in projects predating this analysis.
    pub no_return: Option<NoReturnEvidence>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndirectTarget {
    pub target: u64,
    /// None for a constant established entirely in registers.
    pub pointer_slot: Option<u64>,
}

impl IndirectTarget {
    pub fn label(self, name: Option<&str>) -> String {
        name.map_or_else(
            || format!("? {:#x}", self.target),
            |name| format!("? {}", crate::annotation_display::preview(name, 128)),
        )
    }

    pub fn description(self) -> String {
        match self.pointer_slot {
            Some(slot) => format!(
                "Inferred indirect call to {:#x} through read-only slot {slot:#x}",
                self.target
            ),
            None => format!(
                "Inferred indirect call to {:#x} from a constant register value",
                self.target
            ),
        }
    }
}

impl CallSite {
    pub fn navigation_target(&self) -> Option<u64> {
        match (self.target, self.inferred, self.no_return) {
            (Some(target), None, _) => Some(target),
            (None, Some(hint), None) => Some(hint.target),
            _ => None,
        }
    }
}

// Old project readers deserialize calls before comparing cache fingerprints.
// Keep their tagged enum unchanged and add a separate, ignorable field for
// wrapper evidence. They can then discard stale graphs and retain annotations.
#[derive(Serialize, Deserialize)]
struct CallRecord {
    address: u64,
    target: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    inferred: Option<IndirectTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    no_return: Option<NoReturnEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    no_return_via: Option<u64>,
}

impl From<CallSite> for CallRecord {
    fn from(call: CallSite) -> Self {
        let (no_return, no_return_via) = match call.no_return {
            Some(NoReturnEvidence::InferredWrapper { callee }) => (None, Some(callee)),
            evidence => (evidence, None),
        };
        Self {
            address: call.address,
            target: call.target,
            inferred: call.inferred,
            no_return,
            no_return_via,
        }
    }
}

impl TryFrom<CallRecord> for CallSite {
    type Error = &'static str;

    fn try_from(record: CallRecord) -> Result<Self, Self::Error> {
        if record.inferred.is_some()
            && (record.target.is_some()
                || record.no_return.is_some()
                || record.no_return_via.is_some())
        {
            return Err("Conflicting indirect call evidence");
        }
        let no_return = match (record.no_return, record.no_return_via) {
            (None, Some(callee)) => Some(NoReturnEvidence::InferredWrapper { callee }),
            (Some(NoReturnEvidence::InferredWrapper { .. }), _) | (Some(_), Some(_)) => {
                return Err("Invalid or conflicting no-return evidence");
            }
            (evidence, None) => evidence,
        };
        Ok(Self {
            address: record.address,
            target: record.target,
            inferred: record.inferred,
            no_return,
        })
    }
}

/// The identity that establishes a call never returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NoReturnEvidence {
    /// The target is a named no-return function or import stub.
    NamedTarget,
    /// Single-path x86-64 ELF wrapper chain ending in a named terminal import.
    InferredWrapper { callee: u64 },
    /// The call reaches a verified PE or ELF no-return slot directly,
    /// through an exact thunk or via a single-path x86-64 ELF wrapper.
    ImportSlot { slot: u64 },
}

impl NoReturnEvidence {
    pub fn description(self) -> String {
        match self {
            Self::NamedTarget => {
                "Does not return: original function/import identity matches the no-return list"
                    .into()
            }
            Self::InferredWrapper { callee } => {
                format!(
                    "Inferred no return from straight-line wrappers ending at import {callee:#x}"
                )
            }
            Self::ImportSlot { slot } => {
                format!("Does not return: named import through slot {slot:#x}")
            }
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FunctionView {
    pub address: u64,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_GRAPH_BLOCKS }>")]
    pub blocks: Vec<BasicBlock>,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_GRAPH_EDGES }>")]
    pub edges: Vec<Edge>,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_GRAPH_CALLS }>")]
    pub calls: Vec<CallSite>,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_WARNINGS }>")]
    pub warnings: Vec<String>,
}

impl FunctionView {
    /// A menu or double-click must never choose the first of conflicting
    /// records. Duplicate identical records do not change the destination.
    pub(crate) fn call_at(&self, pc: u64) -> Option<&CallSite> {
        let mut calls = self.calls.iter().filter(|call| call.address == pc);
        let first = calls.next()?;
        calls.all(|other| first == other).then_some(first)
    }
}

/// Identity of one Program-listing request: the binary generation and a
/// desktop token that changes for every request sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListingBinding {
    pub generation: u64,
    pub token: u64,
}

/// One examined Program-listing entry; `view` is absent when its walk failed.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListingOutcome {
    pub entry: u64,
    pub view: Option<FunctionView>,
}

/// Entries of a Program-listing request: non-empty, strictly increasing and
/// within [`MAX_LISTING_FUNCTIONS`].
pub fn validate_listing_entries(entries: &[u64]) -> Result<(), String> {
    if entries.is_empty() || entries.len() > MAX_LISTING_FUNCTIONS {
        return Err(format!(
            "A listing request names 1 to {MAX_LISTING_FUNCTIONS} functions"
        ));
    }
    if !entries.is_sorted_by(|a, b| a < b) {
        return Err("Listing entries are not strictly increasing".into());
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StringEntry {
    /// Byte length of the scanned run; no terminator is required or counted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<u32>,
    pub address: u64,
    pub text: String,
    pub encoding: String,
}

impl StringEntry {
    /// Validate known lengths against the preview, or infer legacy ASCII only.
    /// A trailing ellipsis is scanner metadata, not part of the scanned bytes.
    pub(crate) fn evidence_length(&self) -> Result<Option<u64>, &'static str> {
        let Some(length) = self.length else {
            return Ok(
                (self.encoding == "ASCII" && self.text.is_ascii() && !self.text.is_empty())
                    .then_some(self.text.len() as u64),
            );
        };
        let truncated = self.text.ends_with('…');
        let preview = self.text.strip_suffix('…').unwrap_or(&self.text);
        let (bytes, unit) = match self.encoding.as_str() {
            "ASCII" if preview.is_ascii() => (preview.len() as u64, 1),
            "UTF-16LE" | "UTF-16BE" => (preview.chars().count() as u64 * 2, 2),
            _ => return Err("String length has an unsupported preview encoding"),
        };
        let length = u64::from(length);
        if bytes == 0
            || length == 0
            || length % unit != 0
            || if truncated {
                length <= bytes
            } else {
                length != bytes
            }
        {
            return Err("String length is inconsistent with its preview");
        }
        Ok(Some(length))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CryptoMatch {
    pub address: u64,
    pub algorithm: String,
    pub signature: String,
    pub length: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    InspectFormat {
        path: String,
    },
    DebugTypes {
        binding: crate::debug_info::recovery::Binding,
    },
    Open {
        #[serde(default, skip_serializing_if = "crate::loader::Loader::automatic")]
        loader: crate::loader::Loader,
        #[serde(default)]
        debug: crate::debug_info::DebugOptions,
        path: String,
    },
    Graph {
        address: u64,
    },
    Decompile {
        address: u64,
    },
    DecompileWithLocals {
        address: u64,
        #[serde(
            deserialize_with = "crate::bounded::vec::<_, _, { crate::semantic::MAX_FUNCTION_RENAMES }>"
        )]
        renames: Vec<crate::semantic::LocalRename>,
    },
    /// [`Request::DecompileWithLocals`] that never reuses a cached render.
    RefreshDecompile {
        address: u64,
        #[serde(
            deserialize_with = "crate::bounded::vec::<_, _, { crate::semantic::MAX_FUNCTION_RENAMES }>"
        )]
        renames: Vec<crate::semantic::LocalRename>,
    },
    /// Managed first phase (private to the host/worker pair): the ordinary
    /// render as a baseline, plus an offer for one optional debug render.
    #[doc(hidden)]
    PrepareDecompile {
        logical_id: u64,
        address: u64,
        #[serde(
            deserialize_with = "crate::bounded::vec::<_, _, { crate::semantic::MAX_FUNCTION_RENAMES }>"
        )]
        renames: Vec<crate::semantic::LocalRename>,
        /// Never reuse a cached final render.
        refresh: bool,
        /// A one-shot recovery after the first attempt stopped before its
        /// baseline: only the ordinary render, with no evidence capture,
        /// offer or optional job, answered by a final `Decompiled`.
        #[serde(default)]
        inference_only: bool,
    },
    /// Managed second phase in a disposable fork of this worker.
    #[doc(hidden)]
    TryPreparedDebug {
        job: crate::analysis::managed::PeerJob,
    },
    /// A debug peer's one optional render, after its verified replay.
    #[doc(hidden)]
    RenderDebugOnce {
        job: crate::analysis::managed::PeerJob,
    },
    Discover,
    DiscoverBatch {
        binding: DiscoveryBinding,
        /// Inventory revision the parent adopted from this worker, if any.
        #[serde(default)]
        inventory_base: Option<u64>,
        #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_ANALYSIS_FUNCTIONS }>")]
        seeds: Vec<u64>,
        /// With no seeds: continue the function-start pattern scan from this
        /// address instead of walking functions.
        #[serde(default)]
        patterns: Option<DiscoveryCursor>,
    },
    SyncFunctions {
        #[serde(
            deserialize_with = "crate::bounded::vec::<_, _, { MAX_DISCOVERY_SYNC_FUNCTIONS }>"
        )]
        functions: Vec<FunctionInfo>,
    },
    /// Decode a bounded selection without changing the program.
    Disassemble {
        selection: crate::listing_edits::Selection,
    },
    /// Interpret one explicitly bounded selection without changing the image.
    PreviewData {
        item: crate::listing_edits::data::Formatted,
    },
    /// Install definitions on a fresh worker before any analysis or type replay.
    #[doc(hidden)]
    SyncListing {
        binary_sha256: String,
        context: String,
        listing: crate::listing_edits::Record,
    },
    /// One contiguous part of the project type snapshot, before any analysis.
    #[doc(hidden)]
    SyncTypes {
        binary_sha256: String,
        context: String,
        offset: usize,
        total: usize,
        #[serde(
            deserialize_with = "crate::bounded::string::<_, { crate::type_replay::WIRE_MAX }>"
        )]
        contents: String,
    },
    /// Complete prototype state, accepted only before this worker analyzes code.
    SyncSignatures {
        binary_sha256: String,
        context: String,
        #[serde(
            deserialize_with = "crate::bounded::vec::<_, _, { crate::signatures::MAX_SIGNATURES }>"
        )]
        signatures: Vec<crate::signatures::FunctionSignature>,
    },
    Rename {
        address: u64,
        name: String,
    },
    Bytes {
        address: u64,
        length: usize,
    },
    Strings,
    StringsWithOptions {
        minimum_length: usize,
    },
    Crypto,
    /// One page of the symbol-name table derived when the image was opened.
    SymbolNames {
        cursor: usize,
    },
    /// One bounded memory page over the immutable file-backed image.
    SearchMemory {
        binding: crate::search::SearchBinding,
        spec: crate::search::MemorySearchSpec,
        cursor: crate::search::SearchCursor,
        remaining_results: usize,
    },
    /// Read-only C++ class and virtual-table evidence from the current image.
    ClassTables,
    /// One page of the import/export table derived from the immutable snapshot.
    Linkage {
        cursor: usize,
        /// Required after the first page, binding the request to one table.
        #[serde(default)]
        digest: Option<String>,
    },
    /// Graph-path views of several known functions for the Program listing.
    Listing {
        binding: ListingBinding,
        #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_LISTING_FUNCTIONS }>")]
        entries: Vec<u64>,
    },
}

impl Request {
    pub(crate) fn changes_managed_program(&self) -> bool {
        matches!(
            self,
            Self::Open { .. }
                | Self::Discover
                | Self::DiscoverBatch { .. }
                | Self::SyncFunctions { .. }
                | Self::SyncTypes { .. }
                | Self::SyncListing { .. }
                | Self::SyncSignatures { .. }
                | Self::Rename { .. }
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureStatus {
    pub function: u64,
    #[serde(deserialize_with = "crate::bounded::string::<_, 1024>")]
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Response {
    Inspected {
        report: Box<crate::inspection::Report>,
        identity: FileIdentity,
    },
    DebugTypes {
        recovered: crate::debug_info::recovery::Recovered,
    },
    Opened {
        #[serde(default)]
        debug: Option<crate::debug_info::DebugSummary>,
        info: BinaryInfo,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        macho_legacy: Option<MachoLegacySections>,
        /// Absent from workers that derive no symbol-name table.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        symbols: Option<SymbolNameSummary>,
    },
    Graph {
        view: FunctionView,
    },
    Decompiled {
        address: u64,
        text: String,
        #[serde(default)]
        #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_CODE_MAPPINGS }>")]
        mappings: Vec<CodeMapping>,
        #[serde(default)]
        semantics: crate::semantic::SemanticInfo,
    },
    Functions {
        #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_FUNCTIONS }>")]
        functions: Vec<FunctionInfo>,
        truncated: bool,
        analysis: CallAnalysis,
    },
    DiscoveryBatch {
        batch: DiscoveryBatch,
    },
    /// A managed request's baseline and its optional-render offer.
    #[doc(hidden)]
    PreparedDecompile {
        address: u64,
        text: String,
        #[serde(default)]
        #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_CODE_MAPPINGS }>")]
        mappings: Vec<CodeMapping>,
        #[serde(default)]
        semantics: crate::semantic::SemanticInfo,
        offer: crate::analysis::managed::DebugOffer,
    },
    /// No optional render result for this exchange; the baseline stands.
    #[doc(hidden)]
    DebugUnavailable {
        ticket: crate::analysis::managed::Ticket,
        #[serde(deserialize_with = "crate::bounded::string::<_, 32>")]
        reason: String,
    },
    /// A single non-terminal notice that isolated debug work started.
    #[doc(hidden)]
    DebugStarted {
        ticket: crate::analysis::managed::Ticket,
        direct: bool,
    },
    /// An executor's measured digests and its uncommitted outcome.
    #[doc(hidden)]
    DebugFinished {
        ticket: crate::analysis::managed::Ticket,
        measured: crate::analysis::managed::Binding,
        outcome: crate::analysis::managed::PeerOutcome,
    },
    DataPreview {
        #[serde(deserialize_with = "crate::bounded::string::<_, 64>")]
        binary_sha256: String,
        #[serde(deserialize_with = "crate::bounded::string::<_, 64>")]
        context: String,
        item: crate::listing_edits::data::Formatted,
        value: crate::listing_edits::data::Value,
    },
    Disassembled {
        #[serde(deserialize_with = "crate::bounded::string::<_, 64>")]
        binary_sha256: String,
        #[serde(deserialize_with = "crate::bounded::string::<_, 64>")]
        context: String,
        #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_GRAPH_INSTRUCTIONS>")]
        instructions: Vec<Instruction>,
    },
    #[doc(hidden)]
    ListingSynced {
        data: crate::listing_edits::data::Replay,
        #[serde(deserialize_with = "crate::bounded::string::<_, 64>")]
        binary_sha256: String,
        #[serde(deserialize_with = "crate::bounded::string::<_, 64>")]
        context: String,
        #[serde(
            deserialize_with = "crate::bounded::vec::<_, _, { crate::listing_edits::MAX_INSTRUCTIONS }>"
        )]
        instructions: Vec<Instruction>,
    },
    FunctionsSynced,
    #[doc(hidden)]
    TypesSynced {
        #[serde(deserialize_with = "crate::bounded::string::<_, 64>")]
        binary_sha256: String,
        #[serde(deserialize_with = "crate::bounded::string::<_, 64>")]
        context: String,
        received: usize,
        #[serde(
            deserialize_with = "crate::bounded::vec::<_, _, { crate::semantic::MAX_FUNCTION_RENAMES }>"
        )]
        warnings: Vec<String>,
    },
    SignaturesSynced {
        binary_sha256: String,
        context: String,
        #[serde(
            deserialize_with = "crate::bounded::vec::<_, _, { crate::signatures::MAX_SIGNATURES }>"
        )]
        unapplied: Vec<SignatureStatus>,
    },
    Progress {
        progress: AnalysisProgress,
    },
    Renamed {
        address: u64,
        name: String,
    },
    Bytes {
        address: u64,
        #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_BYTE_READ }>")]
        bytes: Vec<u8>,
    },
    Strings {
        #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_PROJECT_STRINGS }>")]
        strings: Vec<StringEntry>,
        truncated: bool,
    },
    Crypto {
        #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_CRYPTO_MATCHES }>")]
        matches: Vec<CryptoMatch>,
        truncated: bool,
    },
    SymbolNames {
        page: SymbolNamePage,
    },
    ClassTables {
        report: crate::class_tables::ClassReport,
    },
    Linkage {
        summary: crate::linkage::LinkageSummary,
        page: crate::linkage::LinkagePage,
    },
    MemorySearch(crate::search::MemorySearchPage),
    /// An examined, ordered prefix of the request's entries.
    Listing {
        binding: ListingBinding,
        #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_LISTING_FUNCTIONS }>")]
        outcomes: Vec<ListingOutcome>,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub struct WorkerRequest {
    pub id: u64,
    pub request: Request,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct WorkerResponse {
    pub id: u64,
    pub response: Response,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapper_evidence_is_additive_for_previous_call_readers() {
        let record = CallSite {
            inferred: None,
            address: 0x1000,
            target: Some(0x1100),
            no_return: Some(NoReturnEvidence::InferredWrapper { callee: 0x1200 }),
        };
        let mut json = serde_json::to_value(&record).unwrap();
        assert_eq!(json["no_return_via"], 0x1200);
        assert!(json.get("no_return").is_none());
        let decoded: CallSite = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(decoded.no_return, record.no_return);
        json["no_return"] = serde_json::json!({"kind": "named_target"});
        assert!(serde_json::from_value::<CallSite>(json).is_err());
    }

    #[test]
    fn escaped_length_matches_serde_json() {
        let ascii: String = (0u8..=127).map(char::from).collect();
        for text in [
            ascii.as_str(),
            "",
            "plain",
            "q\"b\\",
            "\n\r\t\u{8}\u{c}",
            "\u{0}\u{1f}\u{7f}",
            "é漢🦀",
        ] {
            assert_eq!(
                json_escaped_len(text) + 2,
                serde_json::to_string(text).unwrap().len(),
                "{text:?}"
            );
        }
    }

    #[test]
    fn inventory_validation_requires_order_count_and_budget() {
        let function = |address, name: &str| FunctionInfo {
            address,
            name: name.into(),
        };
        let ordered = vec![function(1, "a"), function(2, "b")];
        validate_functions(&ordered, 1, true).unwrap();
        assert_eq!(function_at(&ordered, 2).unwrap().name, "b");
        assert!(function_at(&ordered, 3).is_none());
        assert!(validate_functions(&[function(2, "b"), function(1, "a")], 1, true).is_err());
        assert!(validate_functions(&[function(1, "a"), function(1, "b")], 1, true).is_err());
        assert!(validate_functions(&[function(1, "ab")], 1, true).is_err());
        let long = "\u{1}".repeat(MAX_FUNCTION_NAME_BYTES);
        let count = MAX_FUNCTION_NAME_JSON_BYTES / json_escaped_len(&long) + 1;
        let heavy: Vec<_> = (0..count as u64).map(|a| function(a, &long)).collect();
        assert!(validate_functions(&heavy, MAX_FUNCTION_NAME_BYTES, true).is_err());
        validate_functions(&heavy, MAX_FUNCTION_NAME_BYTES, false).unwrap();
        let many: Vec<_> = (0..=MAX_FUNCTIONS as u64)
            .map(|a| function(a, ""))
            .collect();
        assert!(validate_functions(&many, 1, false).is_err());
    }

    #[test]
    fn pattern_coverage_reply_is_bounded_while_decoding() {
        let scan = PatternScan {
            covered: vec![0; MAX_PATTERN_COVERAGE + 1],
            ..Default::default()
        };
        let encoded = serde_json::to_value(scan).unwrap();
        assert!(serde_json::from_value::<PatternScan>(encoded).is_err());
    }

    #[test]
    fn name_synchronizations_pack_short_names_and_stay_below_the_request_limit() {
        let function = |address, name: &str| FunctionInfo {
            address,
            name: name.to_owned(),
        };
        let encoded = |chunk: &[FunctionInfo]| {
            serde_json::to_vec(&Request::SyncFunctions {
                functions: chunk.to_vec(),
            })
            .unwrap()
            .len()
        };
        let short: Vec<_> = (0..3000u64)
            .map(|a| function(u64::MAX - a, &format!("sub_{a:x}")))
            .collect();
        let chunks: Vec<_> = sync_chunks(&short).collect();
        assert!(
            chunks[0].len() > 512,
            "{} short names per request",
            chunks[0].len()
        );
        assert_eq!(chunks.concat(), short);
        let worst: Vec<_> = (0..200u64)
            .map(|a| function(u64::MAX - a, &"\u{1}".repeat(MAX_FUNCTION_NAME_BYTES)))
            .collect();
        let worst_chunks: Vec<_> = sync_chunks(&worst).collect();
        assert_eq!(worst_chunks.concat(), worst);
        for chunk in chunks.iter().chain(&worst_chunks) {
            assert!(encoded(chunk) < 60 * 1024, "{} entries", chunk.len());
        }
    }
}
