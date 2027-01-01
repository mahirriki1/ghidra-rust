//! Portable project snapshots. Cached analysis is data, never executable SQL or code.
//!
//! A project stores bounded per-function caches, annotations, and optionally
//! the exact analyzed input. The decompiler's internal database is rebuilt on open.
mod incremental;
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) mod isolated;
#[cfg(test)]
pub(crate) use incremental::EXIT_AT_PUBLICATION;
pub mod index;
mod prototypes;
mod records;
pub use incremental::{ProjectWriter, SaveStats};

use crate::discovery::{DISCOVERY_FINGERPRINT, DiscoverySnapshot};
use crate::model::{
    BinaryInfo, CodeMapping, CryptoMatch, EdgeEvidence, EdgeKind, FunctionView, MAX_CRYPTO_MATCHES,
    MAX_DECOMPILED_BYTES, MAX_GRAPH_BLOCKS, MAX_GRAPH_CALLS, MAX_GRAPH_EDGES,
    MAX_GRAPH_INSTRUCTIONS, MAX_INSTRUCTION_BYTES, MAX_PROJECT_STRINGS, MAX_SECTIONS, MAX_WARNINGS,
    SectionInfo, StringEntry, validate_functions,
};
use crate::selection::{ExecutableRanges, MappedRanges, validate_mappings};
use crate::session::{self, BinaryProtection, Session};
use crate::type_store::{
    Abi, MAX_STORE_BYTES,
    history::{ProjectTypes, TypeEdit},
    sources::MAX_SOURCE_BYTES,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, config::DbConfig, limits::Limit, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

fn default_use_debug_info() -> bool {
    true
}

const APPLICATION_ID: i64 = 0x4752504a; // GRPJ
/// Use the oldest format that can represent the saved type state.
const UNTYPED_VERSION: i64 = 6;
const DEFINITIONS_VERSION: i64 = 7;
const ASSIGNMENTS_VERSION: i64 = 8;
const VERSION: i64 = records::MAPPED_VERSION;
const SUPPORTED_EXTENSIONS: &[&str] =
    &[records::LISTING, records::PROTOTYPES, records::TYPE_SOURCES];
pub const MAX_SAVED_FUNCTIONS: usize = 128;
const MAX_FUNCTION_RESULTS: usize = 16 * 1024 * 1024;
const LEGACY_ENGINE_FINGERPRINT: &str = "ghidra-rust-project-v3-semantic-v1-mapping-v1-pe-v1-aarch64-v1-calls-v1-arm64pe-v1-inventory-v2-elfcrt-v1-switch-v1-noreturn-v1:268c3a406d8d964bc00ae2ead4d3e1e1373aaa27";
const FLOW_V1_ENGINE_FINGERPRINT: &str = "ghidra-rust-project-v3-semantic-v1-mapping-v1-pe-v1-aarch64-v1-calls-v1-arm64pe-v1-inventory-v2-elfcrt-v1-switch-v1-noreturn-v1-macho-sections-v1:268c3a406d8d964bc00ae2ead4d3e1e1373aaa27";
const PREVIOUS_ENGINE_FINGERPRINT: &str = "ghidra-rust-project-v3-semantic-v1-mapping-v1-pe-v1-aarch64-v1-calls-v1-arm64pe-v1-inventory-v2-elfcrt-v1-switch-v2-noreturn-v2-macho-sections-v1-symbols-v2:268c3a406d8d964bc00ae2ead4d3e1e1373aaa27";
const RAX_ENGINE_FINGERPRINT: &str = "ghidra-rust-project-v3-semantic-v1-mapping-v1-pe-v1-aarch64-v1-calls-v1-arm64pe-v1-inventory-v2-elfcrt-v1-switch-v2-noreturn-v2-macho-sections-v1-symbols-v2-preserved-rax-v1:268c3a406d8d964bc00ae2ead4d3e1e1373aaa27";
const ARM64_ARGS_ENGINE_FINGERPRINT: &str = "ghidra-rust-project-v3-semantic-v1-mapping-v1-pe-v1-aarch64-v1-calls-v1-arm64pe-v1-inventory-v2-elfcrt-v1-switch-v2-noreturn-v2-macho-sections-v1-symbols-v2-preserved-rax-v1-arm64-args-v1:268c3a406d8d964bc00ae2ead4d3e1e1373aaa27";
const INDIRECT_ENGINE_FINGERPRINT: &str = "ghidra-rust-project-v3-semantic-v1-mapping-v1-pe-v1-aarch64-v1-calls-v1-arm64pe-v1-inventory-v2-elfcrt-v1-switch-v2-noreturn-v2-macho-sections-v1-symbols-v2-preserved-rax-v1-arm64-args-v1-indirect-flow-v1:268c3a406d8d964bc00ae2ead4d3e1e1373aaa27";
pub const ENGINE_FINGERPRINT: &str = "ghidra-rust-project-v3-semantic-v1-mapping-v1-pe-v1-aarch64-v1-calls-v1-arm64pe-v1-inventory-v2-elfcrt-v1-switch-v2-noreturn-v2-macho-sections-v1-symbols-v2-preserved-rax-v1-arm64-args-v1-indirect-flow-v1-x64-flow-v3:268c3a406d8d964bc00ae2ead4d3e1e1373aaa27";
const MAX_BINARY: usize = crate::analysis::MAX_IMAGE_BYTES as usize;
const MAX_BODY: usize = 48 * 1024 * 1024;
const MAX_PROJECT: u64 = crate::resources::PROJECT_BYTES;
const LARGE_EMBEDDED_IMAGE: u64 = 8 * 1024 * 1024;
/// A full function inventory uses about 1.3 million metadata nodes.
const MAX_JSON_NODES: usize = 3_000_000;
const SCHEMA: &str = "CREATE TABLE project_data (key TEXT NOT NULL, value BLOB NOT NULL)";

#[derive(Clone, Debug)]
pub struct ProjectData {
    pub definitions: crate::listing_edits::Definitions,
    pub types: ProjectTypes,
    pub debug_source: Option<crate::debug_info::companion::DebugSource>,
    pub debug_state: String,
    pub use_debug_info: bool,
    /// Sorted function entries rendered without debug prototypes after a
    /// worker failure was attributed to them.
    pub debug_skip: Vec<u64>,
    pub info: BinaryInfo,
    pub session: Session,
    pub view: Option<FunctionView>,
    pub decompiled: Option<String>,
    pub mappings: Vec<CodeMapping>,
    pub semantics: crate::semantic::SemanticInfo,
    pub strings: Vec<StringEntry>,
    pub strings_truncated: bool,
    pub crypto: Vec<CryptoMatch>,
    pub crypto_truncated: bool,
    pub selected_address: Option<u64>,
    /// Shared with the desktop so capturing a save never copies the evidence.
    pub discovery: Option<Arc<DiscoverySnapshot>>,
    pub function_results: Vec<SavedFunction>,
}

/// Portable analysis for an additional function. Presentation caches are rebuilt
/// off the GUI thread; stored bytes never authenticate engine output.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedFunction {
    pub view: FunctionView,
    pub decompiled: Option<String>,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { crate::model::MAX_CODE_MAPPINGS }>")]
    pub mappings: Vec<CodeMapping>,
    pub semantics: crate::semantic::SemanticInfo,
}

impl SavedFunction {
    /// Called by the save job, never the GUI. The displayed function has its
    /// own record; preserve most recent additional results within one byte cap.
    pub fn capture(
        hits: Vec<crate::function_results::FunctionHit>,
        displayed: Option<u64>,
        sections: &[SectionInfo],
    ) -> Vec<Self> {
        let mut results = Vec::new();
        let mut bytes = 64usize;
        for hit in hits {
            let Some((graph, _)) = hit.graph else {
                continue;
            };
            if Some(graph.address()) == displayed {
                continue;
            }
            let code = hit.decompiled.map(|(code, _)| code);
            let saved = Self {
                view: persistable_view(graph.view(), sections),
                decompiled: code.as_ref().map(|v| v.text().to_owned()),
                mappings: code
                    .as_ref()
                    .map_or_else(Vec::new, |v| v.mappings().to_vec()),
                semantics: code
                    .as_ref()
                    .map_or_else(Default::default, |v| v.semantics().clone()),
            };
            let Ok(encoded) = encode(&saved, MAX_FUNCTION_RESULTS.saturating_sub(bytes + 1)) else {
                continue;
            };
            bytes += encoded.len() + 1;
            results.push(saved);
        }
        results
    }
}

/// Prepared on the file job, then admitted under the verified program context.
pub struct PreparedFunction {
    pub graph: crate::function_presentation::PreparedGraph,
    pub code: Option<crate::function_presentation::PreparedDecompilation>,
}

/// Saved graphs are untrusted. Gather just the manual units on the file job
/// before presentation preparation consumes the saved views. The resulting
/// index is bounded by the number of distinct instructions in the listing.
#[derive(Default)]
pub(crate) struct CachedListing(std::collections::BTreeMap<u64, Vec<u8>>);

impl CachedListing {
    pub(crate) fn verify(&self, fresh: &[crate::model::Instruction]) -> Result<(), String> {
        for (&pc, bytes) in &self.0 {
            if crate::listing_edits::instruction_at(fresh, pc).is_none_or(|i| i.bytes != *bytes) {
                return Err(format!(
                    "Saved instruction bytes at {pc:#x} differ from the freshly decoded listing"
                ));
            }
        }
        Ok(())
    }
}

/// Reconstruct bounded presentation data away from the GUI. Recent functions
/// win; results which cannot fit are recomputed on demand after reopening.
pub fn prepare_functions(data: &mut ProjectData) -> Vec<PreparedFunction> {
    use crate::function_presentation::{PreparedDecompilation, PreparedGraph};
    use crate::result_store::Retained;
    let mut remaining = crate::resources::budgets().results / 2;
    let mut prepared = Vec::new();
    for saved in std::mem::take(&mut data.function_results) {
        if PreparedGraph::estimated_bytes(&saved.view) > remaining {
            continue;
        }
        let graph = PreparedGraph::new(saved.view);
        let bytes = graph.retained_bytes().unwrap_or(usize::MAX);
        if bytes > remaining {
            continue;
        }
        remaining -= bytes;
        let code = saved.decompiled.and_then(|text| {
            let bytes =
                PreparedDecompilation::estimated_bytes(&text, &saved.mappings, &saved.semantics);
            if bytes > remaining {
                return None;
            }
            let code = PreparedDecompilation::validate(
                graph.address(),
                text,
                saved.mappings,
                saved.semantics,
                &data.info.sections,
            )
            .ok()?;
            let bytes = code.retained_bytes().unwrap_or(usize::MAX);
            if bytes > remaining {
                return None;
            }
            remaining -= bytes;
            Some(code)
        });
        prepared.push(PreparedFunction { graph, code });
    }
    prepared
}

#[derive(Serialize)]
struct FunctionRecordsRef<'a> {
    functions: &'a [SavedFunction],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FunctionRecords {
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_SAVED_FUNCTIONS }>")]
    functions: Vec<SavedFunction>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    listing_context: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    type_context: Option<[u8; 32]>,
    #[serde(default)]
    debug_source: Option<crate::debug_info::companion::DebugSource>,
    #[serde(default)]
    #[serde(deserialize_with = "crate::bounded::string::<_, 96>")]
    debug_state: String,
    #[serde(default = "default_use_debug_info")]
    use_debug_info: bool,
    #[serde(
        default,
        deserialize_with = "crate::bounded::vec::<_, u64, { crate::debug_info::MAX_SKIPPED_FUNCTIONS }>"
    )]
    debug_skip: Vec<u64>,
    engine: String,
    #[serde(default)]
    signature_fingerprint: String,
    #[serde(default)]
    signature_context: String,
    #[serde(default)]
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { crate::model::MAX_CODE_MAPPINGS }>")]
    mappings: Vec<CodeMapping>,
    #[serde(default)]
    semantics: crate::semantic::SemanticInfo,
    info: BinaryInfo,
    view: Option<FunctionView>,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_PROJECT_STRINGS }>")]
    strings: Vec<StringEntry>,
    strings_truncated: bool,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { MAX_CRYPTO_MATCHES }>")]
    crypto: Vec<CryptoMatch>,
    crypto_truncated: bool,
    selected_address: Option<u64>,
}

/// Owns the private extracted input until the last worker using it is stopped.
#[derive(Clone, Debug)]
pub struct EmbeddedBinary {
    path: Arc<tempfile::TempPath>,
}
impl EmbeddedBinary {
    pub fn path(&self) -> &Path {
        self.path.as_ref().as_ref()
    }
}

#[derive(Debug)]
pub struct LoadedProject {
    pub data: ProjectData,
    pub binary: Option<EmbeddedBinary>,
    /// Display-only. An external input must be explicitly selected by the user.
    pub source_hint: String,
    pub cache_compatible: bool,
    /// The entry of the saved function view, kept even when the view itself
    /// is discarded as an incompatible cache. Unvalidated: a restore uses it
    /// only while it is still an inventory entry.
    pub displayed_entry: Option<u64>,
}

impl LoadedProject {
    pub fn accept_debug(&mut self, state: &str) {
        if self.data.debug_state != state {
            self.data.clear_decompiled_results();
            self.data.debug_state = state.into();
        }
    }

    /// Adopt only validated worker metadata; never parse binary bytes in the desktop.
    pub fn accept_opened(
        &mut self,
        fresh: &BinaryInfo,
        legacy: Option<&crate::model::MachoLegacySections>,
    ) -> Result<(), String> {
        if self.data.validate_against(fresh).is_ok() {
            return Ok(());
        }
        let legacy = legacy
            .filter(|_| {
                fresh.format == "Mach-O"
                    && self.data.info.format == "Mach-O"
                    && !crate::architecture::expanded(fresh)
                    && !crate::architecture::expanded(&self.data.info)
            })
            .ok_or("Project metadata does not match the freshly analyzed binary")?;
        validate_macho_legacy(fresh, legacy)?;
        let mut old = fresh.clone();
        old.sections = legacy
            .indices
            .iter()
            .map(|&index| fresh.sections[index].clone())
            .collect();
        old.entry = legacy.entry;
        self.data.validate_against(&old)?;
        self.data.info.sections = fresh.sections.clone();
        self.data.info.entry = fresh.entry;
        self.data.function_results.clear();
        self.data.view = None;
        self.data.decompiled = None;
        self.data.mappings.clear();
        self.data.semantics = Default::default();
        self.data.discovery = None;
        self.data.strings.clear();
        self.data.strings_truncated = false;
        self.data.crypto.clear();
        self.data.crypto_truncated = false;
        self.cache_compatible = false;
        self.data.validate_against(fresh)
    }
}

/// Exact ordered subsequence: every old section is unchanged, and only
/// worker-identified executable sections may have been added.
pub(crate) fn validate_macho_legacy(
    fresh: &BinaryInfo,
    legacy: &crate::model::MachoLegacySections,
) -> Result<(), String> {
    if fresh.format != "Mach-O"
        || legacy.indices.len() > fresh.sections.len()
        || legacy.indices.windows(2).any(|pair| pair[0] >= pair[1])
        || legacy
            .indices
            .last()
            .is_some_and(|&index| index >= fresh.sections.len())
    {
        return Err("Invalid worker Mach-O legacy section inventory".into());
    }
    let mut old = legacy.indices.iter().peekable();
    for (index, section) in fresh.sections.iter().enumerate() {
        if old.peek().is_some_and(|&&previous| previous == index) {
            old.next();
        } else if !section.executable {
            return Err(
                "Mach-O Opened migration requires exact executable section additions".into(),
            );
        }
    }
    Ok(())
}

pub(crate) fn type_abi(info: &BinaryInfo) -> Result<Abi, String> {
    let format = match info.format.as_str() {
        "ELF" | "Raw" | "ELF object" => object::BinaryFormat::Elf,
        "PE" | "COFF object" => object::BinaryFormat::Pe,
        "Mach-O" => object::BinaryFormat::MachO,
        _ => return Err("Unsupported project type layout".into()),
    };
    Abi::for_container(&info.architecture, format)
}

// Keep the v7/v8 digest exactly as written. Bind the separate provenance
// record as well in v9, without exposing it to the analysis worker.
fn type_context(types: &[u8], sources: Option<&[u8]>) -> [u8; 32] {
    let Some(sources) = sources else {
        return Sha256::digest(types).into();
    };
    let mut hash = Sha256::new();
    hash.update(b"ghidra-rust/project/type_sources/v1\0");
    hash.update((types.len() as u64).to_le_bytes());
    hash.update(types);
    hash.update(sources);
    hash.finalize().into()
}

// V7 and v8 encode a particular kind of type store. V9 instead records
// independent extensions. Only type_sources binds a second document to types.
fn load_types(db: &impl RecordReader, version: i64, body: &Body) -> Result<ProjectTypes, String> {
    let sources = read_blob(db, records::TYPE_SOURCES, MAX_SOURCE_BYTES)?;
    let Some(bytes) = read_blob(db, "types", MAX_STORE_BYTES)? else {
        if sources.is_some()
            || body.type_context.is_some()
            || matches!(version, DEFINITIONS_VERSION | ASSIGNMENTS_VERSION)
        {
            return Err("Project types are missing".into());
        }
        return Ok(ProjectTypes::default());
    };
    if body.type_context != Some(type_context(&bytes, sources.as_deref())) {
        return Err("Project type context does not match the type store".into());
    }
    let abi = type_abi(&body.info)?;
    let mut types = ProjectTypes::loaded(&bytes, abi)?;
    if version < records::EXTENSIONS_VERSION
        && types.store().has_assignments() != (version == ASSIGNMENTS_VERSION)
    {
        return Err("Applied types require project version 8".into());
    }
    if let Some(sources) = sources {
        types.load_sources(&sources, abi)?;
    }
    Ok(types)
}

impl ProjectData {
    pub(crate) fn cached_listing(&self) -> Result<CachedListing, String> {
        let mut cache = CachedListing::default();
        if !self.definitions.is_empty() {
            for view in self
                .view
                .iter()
                .chain(self.function_results.iter().map(|saved| &saved.view))
            {
                for i in view.blocks.iter().flat_map(|block| &block.instructions) {
                    if self.definitions.unit_at(i.address).is_some()
                        && *cache.0.entry(i.address).or_insert_with(|| i.bytes.clone()) != i.bytes
                    {
                        return Err(format!(
                            "Conflicting cached instruction bytes at {:#x}",
                            i.address
                        ));
                    }
                }
            }
        }
        Ok(cache)
    }

    /// Edit an offline project's formal prototype. Pass a bound signature
    /// (see FunctionSignature::bind_types) or None to remove an override.
    /// The next worker independently verifies the entry and engine storage.
    pub fn set_signature(
        &mut self,
        function: u64,
        replacement: Option<crate::signatures::FunctionSignature>,
    ) -> Result<(), String> {
        if crate::model::function_at(&self.info.functions, function).is_none()
            || !crate::call_analysis::code_address(&self.info, function)
        {
            return Err("Choose an exact executable function entry".into());
        }
        if let Some(signature) = &replacement {
            if signature.engine != crate::signatures::SIGNATURE_FINGERPRINT {
                return Err("Cannot edit a signature for another engine".into());
            }
            crate::signatures::StoragePlan::for_signature(
                signature,
                &self.types,
                crate::signatures::layout_abi(&self.info)?,
            )?;
        }
        let signatures =
            crate::signatures::replacing(&self.session.signatures, function, replacement)?;
        if signatures != self.session.signatures {
            self.session.signatures = signatures;
            self.session.upgrade_version();
            self.clear_signature_results();
        }
        Ok(())
    }

    fn clear_signature_results(&mut self) {
        self.view = None;
        self.function_results.clear();
        self.discovery = None;
        self.clear_decompiled_results();
    }

    /// Stage a group of edits on a private copy. Validate the complete graph
    /// before publishing it and invalidating derived results. Run off the GUI thread.
    pub fn edit_types<T>(
        &mut self,
        edit: impl FnOnce(&mut TypeEdit<'_>) -> Result<T, String>,
    ) -> Result<T, String> {
        self.change_types(|next, abi| next.commit(abi, edit).map(|(result, _)| result))
    }

    pub fn undo_types(&mut self) -> Result<bool, String> {
        self.change_types(ProjectTypes::undo)
    }

    pub fn redo_types(&mut self) -> Result<bool, String> {
        self.change_types(ProjectTypes::redo)
    }

    pub(crate) fn change_types<T>(
        &mut self,
        change: impl FnOnce(&mut ProjectTypes, Abi) -> Result<T, String>,
    ) -> Result<T, String> {
        // Hold history as well as the active store until the complete edit,
        // including indirect changes in applied record sizes, fits this image.
        let mut next = self.types.clone();
        let result = change(&mut next, type_abi(&self.info)?)?;
        if !self.types.same_snapshot(&next) {
            next.store().validate_listing_assignments(
                &self.info.architecture,
                &self.info.sections,
                &self.definitions,
            )?;
            let signatures = crate::signatures::check_type_edit(
                &self.session.signatures,
                &next,
                type_abi(&self.info)?,
            )?;
            if signatures != self.session.signatures {
                self.session.signatures = signatures;
                self.clear_signature_results();
            } else {
                self.clear_decompiled_results();
            }
            self.types = next;
        }
        Ok(result)
    }

    fn clear_decompiled_results(&mut self) {
        self.decompiled = None;
        self.mappings.clear();
        self.semantics = Default::default();
        for saved in &mut self.function_results {
            saved.decompiled = None;
            saved.mappings.clear();
            saved.semantics = Default::default();
        }
    }

    pub fn save(
        &self,
        path: &Path,
        protection: &BinaryProtection,
        embed_binary: bool,
    ) -> Result<(), String> {
        self.save_with_guards(
            path,
            protection,
            embed_binary,
            &crate::save_guards::Guards::default(),
        )
    }

    pub(crate) fn save_with_guards(
        &self,
        path: &Path,
        protection: &BinaryProtection,
        embed_binary: bool,
        guards: &crate::save_guards::Guards,
    ) -> Result<(), String> {
        self.write_snapshot(path, protection, embed_binary, guards, None)
            .map(|_| ())
    }

    fn write_snapshot(
        &self,
        path: &Path,
        protection: &BinaryProtection,
        embed_binary: bool,
        guards: &crate::save_guards::Guards,
        writer: Option<&mut Option<incremental::Basis>>,
    ) -> Result<SaveStats, String> {
        self.validate()?;
        if let Some(discovery) = &self.discovery {
            discovery.validate(&self.info)?;
            self.definitions.validate_discovery(discovery)?;
        }
        protection.ensure_bound(&self.info.sha256)?;
        protection.verify_identity(&self.info)?;
        // An external reference to a modified file would be unreopenable.
        // Embedded saves verify the exact bytes written inside the transaction.
        if !embed_binary {
            protection.copy_verified_snapshot(&mut std::io::sink(), self.info.file_len)?;
        }
        let mut persisted_info = self.info.clone();
        persisted_info.source_identity = None; // live file identities are not portable capabilities
        let listing = (!self.definitions.is_empty())
            .then(|| self.definitions.encode())
            .transpose()?;
        let (types, sources) = if self.types.pristine() {
            (None, None)
        } else {
            let abi = type_abi(&self.info)?;
            (
                Some(self.types.encoded(abi)?),
                self.types.encoded_sources(abi)?,
            )
        };
        let prototypes::Encoded {
            annotations,
            prototypes,
        } = prototypes::split(&self.session)?;
        let version = if crate::architecture::expanded(&self.info) {
            records::MAPPED_VERSION
        } else {
            records::save_version(
                &self.types,
                listing.is_some() || prototypes.is_some() || sources.is_some(),
            )
        };
        let metadata = Body {
            listing_context: listing.as_ref().map(|bytes| Sha256::digest(bytes).into()),
            type_context: types
                .as_ref()
                .map(|bytes| type_context(bytes, sources.as_deref())),
            debug_source: self.debug_source.clone(),
            debug_state: self.debug_state.clone(),
            use_debug_info: self.use_debug_info,
            debug_skip: self.debug_skip.clone(),
            engine: image_engine(&self.info)?,
            signature_fingerprint: crate::signatures::STORAGE_FINGERPRINT.into(),
            signature_context: crate::signatures::state_digest(&self.session.signatures),
            mappings: self.mappings.clone(),
            semantics: self.semantics.clone(),
            info: persisted_info,
            view: self.view.clone(),
            strings: self.strings.clone(),
            strings_truncated: self.strings_truncated,
            crypto: self.crypto.clone(),
            crypto_truncated: self.crypto_truncated,
            selected_address: self.selected_address,
        };
        let body = encode(&metadata, MAX_BODY)?;
        drop(metadata);
        check_json_budget(&body)?;
        // Metadata and discovery share one decoded-JSON budget.
        let discovery = self
            .discovery
            .as_ref()
            .map(|discovery| encode(&**discovery, MAX_BODY - body.len()))
            .transpose()?;
        if let Some(discovery) = &discovery {
            check_json_budget(discovery)?;
        }
        let functions = encode(
            &FunctionRecordsRef {
                functions: &self.function_results,
            },
            MAX_FUNCTION_RESULTS,
        )?;
        check_function_json(&functions)?;
        let batch = incremental::Batch {
            records: [
                (records::LISTING, listing.as_deref()),
                (records::PROTOTYPES, prototypes.as_deref()),
                ("types", types.as_deref()),
                (records::TYPE_SOURCES, sources.as_deref()),
                ("body", Some(body.as_slice())),
                ("annotations", Some(annotations.as_slice())),
                ("functions", Some(functions.as_slice())),
                ("discovery", discovery.as_deref()),
                ("decompiled", self.decompiled.as_deref().map(str::as_bytes)),
            ]
            .into_iter()
            .filter_map(|(key, bytes)| bytes.map(|value| (key, value)))
            .collect(),
            image: embed_binary.then_some(self.info.sha256.as_str()),
        };
        let destination = session::safe_destination(path, protection)?;
        protect_binary_destination(&destination, &self.info)?;
        guards.check(&destination)?;
        let directory = destination
            .parent()
            .ok_or("Project path has no directory")?;
        // SQLite discovers journals by appending suffixes to the database
        // name. Keep those files in a fresh private directory on the same
        // volume as the destination, including when reusing a checkpoint.
        let mut staging = tempfile::Builder::new();
        staging.prefix(".grproj-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            staging.permissions(fs::Permissions::from_mode(0o700));
        }
        let staging = staging
            .tempdir_in(directory)
            .map_err(|e| format!("Cannot create project staging directory: {e}"))?;
        let temporary = staging.path().join("snapshot");
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
            // Keep the original name pinned while SQLite has write access.
            options.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
        }
        let mut file = options
            .open(&temporary)
            .map_err(|e| format!("Cannot create project snapshot: {e}"))?;
        let identity = crate::model::FileIdentity::from_file(&file)
            .ok_or("Cannot identify project staging file")?;
        let staged = batch.stage(
            &destination,
            &mut file,
            writer.as_deref().and_then(Option::as_ref),
        )?;
        let saved = staged.base;
        if embed_binary && saved.is_some() {
            // Reuse never exempts the retained input from independent verification.
            protection.copy_verified_snapshot(&mut std::io::sink(), self.info.file_len)?;
        }
        let mut db = Connection::open_with_flags(
            &temporary,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(sql_error)?;
        // Incremental BLOB saves allocate the row and then fill it. Larger
        // pages reduce I/O for both passes, but waste space on small files.
        let page_size =
            (embed_binary && self.info.file_len >= LARGE_EMBEDDED_IMAGE).then_some(64 * 1024);
        configure_with_page_size(&db, false, page_size)?;
        db.execute_batch(
            "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA temp_store=MEMORY;
                 PRAGMA secure_delete=ON;",
        )
        .map_err(sql_error)?;
        if saved.is_none() {
            if writer.is_some() {
                db.execute_batch("PRAGMA auto_vacuum=FULL;")
                    .map_err(sql_error)?;
            }
            db.pragma_update(None, "application_id", APPLICATION_ID)
                .map_err(sql_error)?;
            db.execute_batch(SCHEMA).map_err(sql_error)?;
        }
        let transaction = db.transaction().map_err(sql_error)?;
        transaction
            .pragma_update(None, "user_version", version)
            .map_err(sql_error)?;
        let (stats, records) = batch.write(&transaction, saved, writer.is_some())?;
        if embed_binary && saved.is_none() {
            let length = i32::try_from(self.info.file_len)
                .map_err(|_| "Embedded binary length exceeds SQLite limits")?;
            transaction
                .execute(
                    "INSERT INTO project_data (key,value) VALUES ('binary',?1)",
                    params![rusqlite::blob::ZeroBlob(length)],
                )
                .map_err(sql_error)?;
            let mut blob = transaction
                .blob_open(
                    "main",
                    "project_data",
                    "value",
                    transaction.last_insert_rowid(),
                    false,
                )
                .map_err(sql_error)?;
            // A failed read, short write or final digest mismatch rolls
            // back the transaction and discards the temporary database.
            protection.copy_verified_snapshot(&mut blob, self.info.file_len)?;
            blob.close().map_err(sql_error)?;
        }
        transaction.commit().map_err(sql_error)?;
        db.close().map_err(|(_, error)| sql_error(error))?;
        #[cfg(unix)]
        if let Ok(metadata) = fs::symlink_metadata(&destination) {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(
                metadata.permissions().mode() & 0o600,
            ))
            .map_err(|e| format!("Cannot protect project: {e}"))?;
        }
        file.sync_all()
            .map_err(|e| format!("Cannot sync project: {e}"))?;
        drop(file);
        let verified = verify_written_database(&temporary, identity)?;
        let next = if writer.is_some() {
            Some(incremental::Basis::seal(
                &destination,
                &verified,
                records,
                batch.image,
            )?)
        } else {
            None
        };
        if session::safe_destination(&destination, protection)? != destination {
            return Err("Project destination moved during save".into());
        }
        protect_binary_destination(&destination, &self.info)?;
        guards.check(&destination)?;
        staged.verify(&destination)?;
        guards.observe_publication(&temporary)?;
        session::atomic_replace(&temporary, &destination)
            .map_err(|e| format!("Cannot replace project: {e}"))?;
        if let Ok(file) = File::open(directory) {
            let _ = file.sync_all();
        }
        if let Some(basis) = writer {
            *basis = next;
        }
        Ok(stats)
    }

    fn private_snapshot() -> Result<tempfile::NamedTempFile, String> {
        // SQLite must not follow attacker-controlled journals, race concurrent
        // edits, or open a FIFO through a replaced path.
        tempfile::NamedTempFile::new()
            .map_err(|e| format!("Cannot create private project snapshot: {e}"))
    }

    /// In-process loader for trusted projects. Windows x64 controllers use
    /// ProjectWriter::load_with_executable to isolate the SQLite reader.
    pub fn load(path: &Path) -> Result<LoadedProject, String> {
        let file = session::open_regular_file(path, MAX_PROJECT)?;
        let mut snapshot = Self::private_snapshot()?;
        let limited_file = file.take(MAX_PROJECT + 1);
        // Batch Windows reads and writes for large embedded projects. Keep
        // the length cap inside the reader and Linux's file-copy fast path.
        #[cfg(windows)]
        let mut reader = std::io::BufReader::with_capacity(128 * 1024, limited_file);
        #[cfg(not(windows))]
        let mut reader = limited_file;
        let copied = std::io::copy(&mut reader, snapshot.as_file_mut())
            .map_err(|e| format!("Cannot snapshot project: {e}"))?;
        drop(reader);
        if copied > MAX_PROJECT {
            return Err(format!(
                "Project exceeds the {} MiB size limit",
                MAX_PROJECT / (1024 * 1024)
            ));
        }
        Self::load_snapshot(snapshot, None)
    }

    fn load_snapshot(
        mut snapshot: tempfile::NamedTempFile,
        cancelled: Option<&dyn Fn() -> bool>,
    ) -> Result<LoadedProject, String> {
        let check = || -> Result<(), String> {
            if cancelled.is_some_and(|stop| stop()) {
                return Err("Project open cancelled".into());
            }
            Ok(())
        };
        check()?;
        snapshot
            .flush()
            .map_err(|e| format!("Cannot flush project snapshot: {e}"))?;
        let db = open_snapshot(snapshot.path())?;
        let version = verify_database(&db)?;
        Self::load_records(db, version, check)
    }

    fn load_records(
        db: impl RecordReader,
        version: i64,
        check: impl Fn() -> Result<(), String>,
    ) -> Result<LoadedProject, String> {
        check()?;
        let body_bytes = read_blob(&db, "body", MAX_BODY)?.ok_or("Project metadata is missing")?;
        check_json_budget(&body_bytes)?;
        let body: Body = serde_json::from_slice(&body_bytes)
            .map_err(|e| format!("Invalid project metadata: {e}"))?;
        if crate::architecture::expanded(&body.info) != (version == records::MAPPED_VERSION) {
            return Err("Project version does not match the image interpretation".into());
        }
        // The decoded records own their fields. Only the encoded length
        // is needed to preserve the shared metadata/discovery budget.
        let discovery_budget = MAX_BODY - body_bytes.len();
        drop(body_bytes);
        check()?;
        let definitions = if let Some(bytes) =
            read_blob(&db, records::LISTING, crate::listing_edits::MAX_DOCUMENT)?
        {
            // Validate the sorted section table before resolving any spans.
            validate_info(&body.info, 4096, false)?;
            if body.listing_context != Some(Sha256::digest(&bytes).into()) {
                return Err("Project listing context does not match its definitions".into());
            }
            crate::listing_edits::Definitions::decode(&bytes, &body.info)?
        } else {
            if body.listing_context.is_some() {
                return Err("Project listing definitions are missing".into());
            }
            Default::default()
        };
        // Version 9 can carry code-only decisions on a target with no type ABI.
        let types = load_types(&db, version, &body)?;
        // Version 1 never recorded discovery; absence is not "never analyzed".
        let discovery = if version >= 2 {
            read_blob(&db, "discovery", discovery_budget)?
        } else {
            None
        };
        let discovery = discovery
            .map(|bytes| {
                check_json_budget(&bytes)?;
                serde_json::from_slice::<DiscoverySnapshot>(&bytes)
                    .map_err(|e| format!("Invalid saved discovery: {e}"))
            })
            .transpose()?;
        check()?;
        let annotations = read_blob(&db, "annotations", session::MAX_SESSION_BYTES as usize)?
            .ok_or("Project annotations are missing")?;
        let session = prototypes::load(&db, version, &annotations)?;
        drop(annotations);
        if version < UNTYPED_VERSION && session.version >= 5 {
            return Err("Project analyst annotations require version 6".into());
        }
        if version < 4 && session.needed_version() >= 3 {
            return Err("Project signatures require version 4".into());
        }
        if version >= 4
            && body.signature_context != crate::signatures::state_digest(&session.signatures)
        {
            return Err("Project signature context does not match its saved annotations".into());
        }
        let decompiled = read_blob(&db, "decompiled", MAX_DECOMPILED_BYTES)?
            .map(String::from_utf8)
            .transpose()
            .map_err(|_| "Project decompilation is not UTF-8")?;
        let function_results = if version >= 5 {
            read_blob(&db, "functions", MAX_FUNCTION_RESULTS)?
                .map(|bytes| {
                    check_function_json(&bytes)?;
                    serde_json::from_slice::<FunctionRecords>(&bytes)
                        .map(|records| records.functions)
                        .map_err(|e| format!("Invalid saved functions: {e}"))
                })
                .transpose()?
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        check()?;
        let source_hint = body.info.path.clone();
        let displayed_entry = body.view.as_ref().map(|view| view.address);
        let local_fingerprint =
            crate::semantic::local_fingerprint_for_signatures(!session.signatures.is_empty());
        // Changes to inferred call inputs or outputs do not alter the graph,
        // symbol or discovery rules. Earlier flow versions may reuse scans only.
        let previous_engine = body.engine == PREVIOUS_ENGINE_FINGERPRINT;
        let before_arm64_args = previous_engine || body.engine == RAX_ENGINE_FINGERPRINT;
        let before_indirect_flow =
            before_arm64_args || body.engine == ARM64_ARGS_ENGINE_FINGERPRINT;
        let older_flow = version < records::MAPPED_VERSION
            && (before_indirect_flow || body.engine == INDIRECT_ENGINE_FINGERPRINT);
        let previous_riscv = crate::architecture::is_riscv(&body.info.architecture)
            && version < records::MAPPED_VERSION
            && (body.engine == ENGINE_FINGERPRINT || older_flow);
        let graph_compatible =
            body.engine == image_engine(&body.info)? || previous_riscv || older_flow;
        // Changed normal and exceptional reachability also affects discovery,
        // even in functions with no previously recognized terminal calls.
        let stale_elf_flow =
            older_flow && body.info.format == "ELF" && body.info.architecture == "x86-64";
        let scans_compatible = graph_compatible
            || version < records::MAPPED_VERSION && body.engine == FLOW_V1_ENGINE_FINGERPRINT
            || version < ASSIGNMENTS_VERSION
                && body.info.format != "Mach-O"
                && body.engine == LEGACY_ENGINE_FINGERPRINT;
        // The old default x86-32 installer could retain an inferred purge.
        // Rebuild those callers and graphs while keeping the editable v3
        // records and identities. Other legacy scalar layouts are unchanged.
        let storage_compatible = body.signature_fingerprint
            == crate::signatures::STORAGE_FINGERPRINT
            || session.version < 4
                && body.signature_fingerprint == crate::signatures::SIGNATURE_FINGERPRINT
                && (session.signatures.is_empty() || body.info.architecture != "x86");
        let compatible = version >= 4
            && graph_compatible
            && !stale_elf_flow
            && storage_compatible
            && body
                .semantics
                .locals
                .iter()
                .all(|v| v.identity.engine == local_fingerprint);
        let mut data = ProjectData {
            definitions,
            types,
            debug_source: body.debug_source,
            debug_state: body.debug_state,
            use_debug_info: body.use_debug_info,
            debug_skip: body.debug_skip,
            info: body.info,
            session,
            view: body.view,
            decompiled,
            mappings: body.mappings,
            semantics: body.semantics,
            strings: body.strings,
            strings_truncated: body.strings_truncated,
            crypto: body.crypto,
            crypto_truncated: body.crypto_truncated,
            selected_address: body.selected_address,
            discovery: None,
            function_results,
        };
        // Incompatible cached semantics may use an older identity schema. Keep
        // annotations, but do not interpret those caches with current validators.
        if !compatible {
            data.function_results.clear();
            data.view = None;
            data.decompiled = None;
            data.mappings.clear();
            data.semantics = Default::default();
        }
        if !scans_compatible {
            data.strings.clear();
            data.crypto.clear();
            data.strings_truncated = false;
            data.crypto_truncated = false;
        }
        data.validate()?;
        // Old x64 discovery may have stopped at a repeated byte operation.
        // Preserve unrelated graphs on images without the ELF flow change.
        let stale_x64 = older_flow && data.info.architecture == "x86-64";
        if compatible && stale_x64 {
            let affected = |view: &FunctionView| {
                view.blocks
                    .iter()
                    .flat_map(|b| &b.instructions)
                    .any(|i| matches!(i.bytes.as_slice(), [0xf3, 0xa4 | 0xaa]))
                    || before_indirect_flow
                        && data.info.format == "PE"
                        && view.blocks.len() > 1
                        && view
                            .calls
                            .iter()
                            .any(|c| c.target.is_none() && c.no_return.is_none())
            };
            if data.view.as_ref().is_some_and(affected) {
                data.view = None;
                data.decompiled = None;
                data.mappings.clear();
                data.semantics = Default::default();
            }
            data.function_results.retain(|saved| !affected(&saved.view));
        }
        // Keep validated graphs, inventory and analyst edits. Only cached
        // renders and their marks may contain a spurious RAX output or x8 input.
        if compatible
            && (previous_engine && data.info.architecture == "x86-64"
                || before_arm64_args && data.info.architecture == "AArch64")
        {
            data.clear_decompiled_results();
        }
        // Discovery also has its own format version.
        if let Some(discovery) = discovery
            && compatible
            && !stale_x64
            && !previous_riscv
            && discovery.fingerprint == DISCOVERY_FINGERPRINT
        {
            discovery.validate(&data.info)?;
            data.definitions.validate_discovery(&discovery)?;
            data.discovery = Some(Arc::new(discovery));
        }
        let binary = if let Some(Record { length, mut reader }) = db.record("binary", MAX_BINARY)? {
            if length as u64 != data.info.file_len {
                return Err("Embedded binary length does not match project metadata".into());
            }
            let mut file = tempfile::NamedTempFile::new()
                .map_err(|e| format!("Cannot create private embedded binary: {e}"))?;
            let mut hash = Sha256::new();
            let mut buffer = [0_u8; 64 * 1024];
            let mut copied = 0usize;
            loop {
                check()?;
                let length = reader
                    .read(&mut buffer)
                    .map_err(|e| format!("Cannot read embedded binary: {e}"))?;
                if length == 0 {
                    break;
                }
                copied = copied
                    .checked_add(length)
                    .ok_or("Embedded binary size overflow")?;
                bounded(copied, MAX_BINARY, "Embedded binary")?;
                hash.update(&buffer[..length]);
                file.write_all(&buffer[..length])
                    .map_err(|e| format!("Cannot extract embedded binary: {e}"))?;
            }
            if copied != length || format!("{:x}", hash.finalize()) != data.info.sha256 {
                return Err(
                    "Embedded binary does not match the project SHA-256 fingerprint".into(),
                );
            }
            file.flush()
                .map_err(|e| format!("Cannot flush embedded binary: {e}"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.as_file()
                    .set_permissions(fs::Permissions::from_mode(0o400))
                    .map_err(|e| format!("Cannot protect embedded binary: {e}"))?;
            }
            // Close the writable handle before Windows opens a deny-write guard.
            Some(EmbeddedBinary {
                path: Arc::new(file.into_temp_path()),
            })
        } else {
            None
        };
        data.info.source_identity = None;
        Ok(LoadedProject {
            data,
            binary,
            source_hint,
            cache_compatible: compatible,
            displayed_entry,
        })
    }

    fn validate(&self) -> Result<(), String> {
        if self.debug_state.len() > 96 {
            return Err("Invalid debug state".into());
        }
        if self.debug_skip.len() > crate::debug_info::MAX_SKIPPED_FUNCTIONS
            || !self.debug_skip.is_sorted_by(|a, b| a < b)
        {
            return Err("Invalid debug skip list".into());
        }
        if let Some(source) = &self.debug_source {
            source.validate()?;
            if source.pdb_age.is_some() && self.info.format != "PE" {
                return Err("A PDB source hint requires a PE image".into());
            }
        }

        // Legacy projects allowed 4 KiB names and no aggregate name budget.
        let ranges = validate_info(&self.info, 4096, false)?;
        self.types.store().validate_listing_assignments(
            &self.info.architecture,
            &self.info.sections,
            &self.definitions,
        )?;
        self.definitions.validate_image(&self.info)?;
        self.session.validate_ranges_with(&ranges)?;
        if self.session.annotations.iter().any(|(&pc, note)| {
            note.marks.has_function_marks() && !crate::call_analysis::code_address(&self.info, pc)
        }) {
            return Err("Function tags and colors require executable file-backed code".into());
        }
        for signature in &self.session.signatures {
            signature.check_types(&self.types)?;
        }
        if self
            .session
            .local_renames
            .iter()
            .any(|r| !crate::call_analysis::code_address(&self.info, r.identity.function))
        {
            return Err("Local rename function is not executable file-backed code".into());
        }
        if self
            .session
            .signatures
            .iter()
            .any(|s| !crate::call_analysis::code_address(&self.info, s.function))
        {
            return Err("Signature function is not executable file-backed code".into());
        }
        if self.info.sha256 != self.session.binary_sha256 {
            return Err("Project metadata and annotation fingerprints differ".into());
        }
        if let Some(address) = self.selected_address {
            mapped(&ranges, address)?;
        }
        let executable = ExecutableRanges::new(&self.info.sections)?;
        let checks = GraphChecks {
            info: &self.info,
            ranges: &ranges,
            executable: &executable,
            known: &|pc| crate::model::function_at(&self.info.functions, pc).is_some(),
        };
        validate_function(
            self.view.as_ref(),
            &self.decompiled,
            &self.mappings,
            &self.semantics,
            &checks,
        )?;
        bounded(
            self.function_results.len(),
            MAX_SAVED_FUNCTIONS,
            "Saved functions",
        )?;
        let mut addresses = std::collections::BTreeSet::new();
        if let Some(view) = &self.view {
            self.definitions.validate_view(view)?;
            self.definitions
                .validate_mappings(view.address, &self.mappings)?;
            addresses.insert(view.address);
        }
        let local_fingerprint =
            crate::semantic::local_fingerprint_for_signatures(!self.session.signatures.is_empty());
        for saved in &self.function_results {
            self.definitions.validate_view(&saved.view)?;
            self.definitions
                .validate_mappings(saved.view.address, &saved.mappings)?;
            if !addresses.insert(saved.view.address) {
                return Err("Project has duplicate function results".into());
            }
            validate_function(
                Some(&saved.view),
                &saved.decompiled,
                &saved.mappings,
                &saved.semantics,
                &checks,
            )?;
            if saved
                .semantics
                .locals
                .iter()
                .any(|v| v.identity.engine != local_fingerprint)
            {
                return Err("Saved function has incompatible semantic identities".into());
            }
        }
        validate_strings(&self.strings, MAX_PROJECT_STRINGS, &ranges)?;
        validate_crypto(&self.crypto, &ranges)?;
        Ok(())
    }

    /// Compare persisted mapping metadata with a fresh parse of the chosen input.
    pub fn validate_against(&self, actual: &BinaryInfo) -> Result<(), String> {
        self.validate()?;
        if !same_image(&self.info, actual) {
            return Err("Project metadata does not match the freshly analyzed binary".into());
        }
        Ok(())
    }
}

/// Earlier readers cannot safely restore a map from the binary digest alone.
/// Keep their fingerprints unchanged on the inputs they already understand.
fn image_engine(info: &BinaryInfo) -> Result<String, String> {
    if !crate::architecture::expanded(info) {
        // Existing RISC-V function caches are unchanged. Discovery must
        // re-examine register materializations absent from earlier versions.
        if crate::architecture::is_riscv(&info.architecture) {
            return Ok(format!("{ENGINE_FINGERPRINT}:riscv-addresses-v1"));
        }
        return Ok(ENGINE_FINGERPRINT.into());
    }
    let mut digest = Sha256::new();
    digest.update(b"ghidra-rust/mapped-image/v1\0");
    let layout = (
        &info.loader,
        &info.architecture,
        &info.format,
        info.entry,
        info.file_len,
        &info.sections,
    );
    digest.update(serde_json::to_vec(&layout).map_err(|e| e.to_string())?);
    Ok(format!(
        "{ENGINE_FINGERPRINT}:map-v1:{:x}",
        digest.finalize()
    ))
}

/// Whether two parses describe the same image hash, format and address mapping.
pub fn same_image(a: &BinaryInfo, b: &BinaryInfo) -> bool {
    a.sha256 == b.sha256
        && a.file_len == b.file_len
        && a.architecture == b.architecture
        && a.format == b.format
        && a.entry == b.entry
        && a.loader == b.loader
        && a.sections == b.sections
}

// Share the exact same checks for live graphs, portable caches and index
// pages. An index keeps sorted entry addresses without a second table of names.
struct GraphChecks<'a> {
    info: &'a BinaryInfo,
    ranges: &'a MappedRanges,
    executable: &'a ExecutableRanges,
    known: &'a dyn Fn(u64) -> bool,
}

fn validate_function(
    view: Option<&FunctionView>,
    decompiled: &Option<String>,
    mappings: &[CodeMapping],
    semantics: &crate::semantic::SemanticInfo,
    checks: &GraphChecks<'_>,
) -> Result<(), String> {
    let info = checks.info;
    let ranges = checks.ranges;
    if decompiled
        .as_ref()
        .is_some_and(|s| s.len() > MAX_DECOMPILED_BYTES)
    {
        return Err("Decompilation exceeds the 2 MiB size limit".into());
    }
    if let Some(text) = decompiled {
        validate_mappings(text, mappings, &info.sections)?;
        semantics.validate_in_image(
            text,
            view.ok_or("Semantic cache has no function")?.address,
            &info.sections,
            Some(&info.architecture),
        )?;
    } else if !mappings.is_empty()
        || !semantics.tokens.is_empty()
        || !semantics.integers.is_empty()
        || !semantics.recovery.is_empty()
        || !semantics.globals.is_empty()
        || !semantics.locals.is_empty()
        || !semantics.warnings.is_empty()
        || semantics.prototype.is_some()
    {
        return Err("Decompiler mappings have no corresponding text".into());
    }
    if decompiled.is_some() && view.is_none() {
        return Err("Decompilation has no corresponding function view".into());
    }
    if let Some(view) = view {
        validate_checked_view(view, checks)?;
        // Saved graphs have always required mapped exits and call sites.
        for edge in &view.edges {
            if let Some(target) = edge.target {
                mapped(ranges, target)?;
            }
        }
        for call in &view.calls {
            mapped(ranges, call.address)?;
            if let Some(target) = call.target {
                mapped(ranges, target)?;
            }
        }
    }
    Ok(())
}

/// An embedded project's guard protects the extracted image. Also reserve the
/// original pathname, without following or opening that saved hint.
pub(crate) fn protect_original_path(destination: &Path, hint: &Path) -> Result<(), String> {
    #[cfg(windows)]
    crate::windows::validate_local_path(destination)
        .map_err(|e| format!("Cannot save file: {e}"))?;
    #[cfg(not(windows))]
    let same_hint = hint.is_absolute() && hint == destination;
    #[cfg(windows)]
    let same_hint = hint.is_absolute()
        && hint
            .to_string_lossy()
            .trim_start_matches(r"\\?\")
            .eq_ignore_ascii_case(destination.to_string_lossy().trim_start_matches(r"\\?\"));
    if same_hint {
        return Err("Cannot save over the original input binary pathname".into());
    }
    Ok(())
}

/// Replace-capable saves also check the contents of a chosen destination.
pub(crate) fn protect_binary_destination(
    destination: &Path,
    info: &BinaryInfo,
) -> Result<(), String> {
    protect_source(
        destination,
        Path::new(&info.path),
        info.file_len,
        &info.sha256,
    )
}

pub(crate) fn protect_source(
    destination: &Path,
    hint: &Path,
    file_len: u64,
    sha256: &str,
) -> Result<(), String> {
    protect_original_path(destination, hint)?;
    match fs::symlink_metadata(destination) {
        Ok(metadata) if metadata.is_file() && metadata.len() == file_len => {
            let file = session::open_regular_file(destination, MAX_BINARY as u64)?;
            let mut hash = Sha256::new();
            let mut bytes = [0u8; 64 * 1024];
            let mut reader = file.take(MAX_BINARY as u64 + 1);
            let mut count = 0u64;
            loop {
                let length = reader
                    .read(&mut bytes)
                    .map_err(|e| format!("Cannot inspect project destination: {e}"))?;
                if length == 0 {
                    break;
                }
                count += length as u64;
                if count > MAX_BINARY as u64 {
                    return Err("Project destination changed during validation".into());
                }
                hash.update(&bytes[..length]);
            }
            if count == file_len && format!("{:x}", hash.finalize()) == sha256 {
                return Err(
                    "Cannot save a project over a file containing the original input binary".into(),
                );
            }
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("Cannot inspect project destination: {error}")),
    }
    Ok(())
}

fn open_snapshot(path: &Path) -> Result<Connection, String> {
    let db = Connection::open_with_flags(
        immutable_uri(path)?,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_URI,
    )
    .map_err(sql_error)?;
    configure(&db, true)?;
    Ok(db)
}

/// Returns the accepted project version.
fn verify_database(db: &Connection) -> Result<i64, String> {
    let application: i64 = db
        .pragma_query_value(None, "application_id", |row| row.get(0))
        .map_err(sql_error)?;
    let version: i64 = db
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(sql_error)?;
    if application != APPLICATION_ID {
        return Err("File is not a Ghidra Rust project".into());
    }
    if !(1..=VERSION).contains(&version) {
        return Err(format!(
            "Unsupported project version {version} (expected 1 to {VERSION})"
        ));
    }
    // No views, virtual tables, triggers, generated columns, or attacker SQL.
    // Only this exact ordinary table definition is accepted before reading it.
    let schema: Vec<(String, String, String, String)> = {
        // Cap the encoded bytes of every field before copying it into Rust.
        // length(text) alone ignores any tail after an embedded NUL.
        let mut statement = db
            .prepare(
                "SELECT CASE WHEN octet_length(type)<=32 THEN type END,
                        CASE WHEN octet_length(name)<=32 THEN name END,
                        CASE WHEN octet_length(tbl_name)<=32 THEN tbl_name END,
                        CASE WHEN octet_length(sql)<=512 THEN sql END
                   FROM sqlite_schema LIMIT 2",
            )
            .map_err(sql_error)?;
        statement
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .map_err(sql_error)?
            .collect::<rusqlite::Result<_>>()
            .map_err(sql_error)?
    };
    if schema
        != vec![(
            "table".into(),
            "project_data".into(),
            "project_data".into(),
            SCHEMA.into(),
        )]
    {
        return Err("Project has an unsupported or unsafe database schema".into());
    }

    records::verify(db, version, SUPPORTED_EXTENSIONS)?;
    Ok(version)
}

fn verify_written_database(
    path: &Path,
    identity: crate::model::FileIdentity,
) -> Result<File, String> {
    use std::io::Seek;
    let mut file = session::open_regular_file(path, MAX_PROJECT)?;
    if crate::model::FileIdentity::from_file(&file) != Some(identity) {
        return Err("Project staging file was replaced".into());
    }
    let mut header = [0u8; 16];
    (&file)
        .read_exact(&mut header)
        .map_err(|e| format!("Cannot verify written project: {e}"))?;
    if &header != b"SQLite format 3\0" {
        return Err("Written project has an invalid SQLite header".into());
    }
    let db = Connection::open_with_flags(
        immutable_uri(path)?,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_URI,
    )
    .map_err(sql_error)?;
    configure(&db, true)?;
    verify_database(&db)?;
    for (key, limit) in RECORD_LIMITS {
        blob_properties(&db, key, limit)?;
    }
    file.rewind()
        .map_err(|e| format!("Cannot rewind staged project: {e}"))?;
    Ok(file)
}

const RECORD_LIMITS: [(&str, usize); 10] = [
    ("body", MAX_BODY),
    ("discovery", MAX_BODY),
    ("types", MAX_STORE_BYTES),
    (records::TYPE_SOURCES, MAX_SOURCE_BYTES),
    (records::LISTING, crate::listing_edits::MAX_DOCUMENT),
    (records::PROTOTYPES, crate::signatures::MAX_SIGNATURE_BYTES),
    ("functions", MAX_FUNCTION_RESULTS),
    ("annotations", session::MAX_SESSION_BYTES as usize),
    ("decompiled", MAX_DECOMPILED_BYTES),
    ("binary", MAX_BINARY),
];

/// Binary metadata bounds shared by projects and worker `Opened` replies.
/// Counts and sections are checked before any per-element address work; the
/// returned intervals make each later address check logarithmic.
pub(crate) fn validate_info(
    info: &BinaryInfo,
    max_name_bytes: usize,
    name_budget: bool,
) -> Result<MappedRanges, String> {
    bounded(info.sections.len(), MAX_SECTIONS, "Section count")?;
    bounded(info.warnings.len(), MAX_WARNINGS, "Warning count")?;
    crate::resources::budgets().check_image(info.file_len)?;
    bounded(info.path.len(), 32 * 1024, "Source hint")?;
    bounded(info.architecture.len(), 128, "Architecture")?;
    info.loader.validate(info)?;
    if crate::architecture::is_object(info)
        && !crate::architecture::object_supported(&info.architecture, &info.format)
    {
        return Err("Invalid relocatable object architecture".into());
    }
    if crate::architecture::is_riscv(&info.architecture)
        && !matches!(info.format.as_str(), "ELF" | "Raw" | "ELF object")
    {
        return Err("RISC-V metadata requires an ELF image".into());
    }
    if info.architecture == crate::architecture::RV32 && info.entry > u64::from(u32::MAX) {
        return Err("RV32 entry exceeds the 32-bit address space".into());
    }
    if crate::architecture::apple_variant(&info.architecture) && info.format != "Mach-O" {
        return Err("Apple Silicon subtype requires a Mach-O image".into());
    }
    if crate::architecture::is_powerpc(&info.architecture)
        && (!matches!(info.format.as_str(), "ELF" | "Raw")
            || !info.entry.is_multiple_of(4)
            || (info.architecture == crate::architecture::PPC32_BE
                && info.entry > u64::from(u32::MAX)))
    {
        return Err("Invalid PowerPC format or entry address".into());
    }
    if crate::architecture::is_mips(&info.architecture)
        && (!matches!(info.format.as_str(), "ELF" | "Raw")
            || info.entry > u64::from(u32::MAX)
            || !info.entry.is_multiple_of(4))
    {
        return Err("Invalid MIPS O32 format or entry address".into());
    }
    let arm = crate::architecture::is_arm(&info.architecture);
    if arm
        && (!matches!(info.format.as_str(), "ELF" | "Raw")
            || info.entry > u64::from(u32::MAX)
            || info.entry & 1 != 0)
    {
        return Err("Invalid ARM image format or entry address".into());
    }
    bounded(info.format.len(), 128, "Binary format")?;
    bounded(info.sha256.len(), 64, "Binary fingerprint")?;
    for warning in &info.warnings {
        bounded(warning.len(), 4096, "Warning text")?;
    }
    let mut previous_end = None;
    for section in &info.sections {
        bounded(section.name.len(), 4096, "Section name")?;
        if section.arm_mode.is_some() != (arm && section.executable)
            || section
                .arm_mode
                .is_some_and(|mode| !section.address.is_multiple_of(mode.alignment()))
        {
            return Err("Invalid ARM instruction mode or region alignment".into());
        }
        let end =
            crate::architecture::section_end(&info.architecture, section.address, section.size)?;
        let file_end = section
            .file_offset
            .checked_add(section.file_size)
            .ok_or("Section file range overflows")?;
        if file_end > info.file_len || section.file_size > section.size {
            return Err("Section exceeds the binary bounds".into());
        }
        // The loader publishes ordered, non-overlapping sections.
        if previous_end.is_some_and(|previous| previous > section.address) {
            return Err("Sections are unordered or overlapping".into());
        }
        previous_end = Some(end);
    }
    let ranges = MappedRanges::new(&info.sections)?;
    validate_functions(&info.functions, max_name_bytes, name_budget)?;
    for function in &info.functions {
        require_code_address(info, function.address)?;
    }
    Ok(ranges)
}

pub(crate) fn validate_strings(
    strings: &[StringEntry],
    maximum: usize,
    ranges: &MappedRanges,
) -> Result<(), String> {
    bounded(strings.len(), maximum, "String count")?;
    for string in strings {
        bounded(string.text.len(), 4096, "String text")?;
        bounded(string.encoding.len(), 64, "String encoding")?;
        string.evidence_length().map_err(str::to_owned)?;
        mapped(ranges, string.address)?;
        if let Some(length) = string.length
            && !ranges.backs_span(string.address, u64::from(length))
        {
            return Err("String length is outside mapped file-backed bytes".into());
        }
    }
    Ok(())
}

pub(crate) fn validate_crypto(crypto: &[CryptoMatch], ranges: &MappedRanges) -> Result<(), String> {
    bounded(crypto.len(), MAX_CRYPTO_MATCHES, "Crypto match count")?;
    for item in crypto {
        bounded(item.algorithm.len(), 256, "Algorithm name")?;
        bounded(item.signature.len(), 1024, "Signature name")?;
        bounded(item.length, MAX_BINARY, "Signature length")?;
        mapped_range(ranges, item.address, item.length)?;
    }
    Ok(())
}

/// A copy of a live graph that project files can store. Saved graphs have always
/// required mapped exit and call targets, so earlier releases can open them. Live
/// exits into unmapped gaps, such as the fallthrough after a no-return call at
/// the end of a section, are saved as unresolved instead of failing the save.
pub(crate) fn persistable_view(view: &FunctionView, sections: &[SectionInfo]) -> FunctionView {
    let mut view = view.clone();
    // Invalid section metadata is rejected by the project validation itself.
    if let Ok(ranges) = MappedRanges::new(sections) {
        normalize_exits(&mut view, &ranges);
    }
    view
}

/// The index owns each worker result and can normalize it in place.
pub(crate) fn normalize_exits(view: &mut FunctionView, ranges: &MappedRanges) {
    let edges = view.edges.iter_mut().map(|edge| &mut edge.target);
    let calls = view.calls.iter_mut().map(|call| &mut call.target);
    for target in edges.chain(calls) {
        if target.is_some_and(|address| !ranges.contains(address)) {
            *target = None;
        }
    }
    for edge in &mut view.edges {
        if edge.target.is_none() {
            edge.evidence = None;
        }
    }
}

/// Structural graph bounds shared by projects and worker replies. Exits and
/// call targets may legitimately leave the displayed blocks, so only their
/// sources are checked here.
pub(crate) fn validate_view(
    view: &FunctionView,
    ranges: &MappedRanges,
    info: &BinaryInfo,
) -> Result<(), String> {
    validate_checked_view(
        view,
        &GraphChecks {
            info,
            ranges,
            executable: &ExecutableRanges::new(&info.sections)?,
            known: &|pc| crate::model::function_at(&info.functions, pc).is_some(),
        },
    )
}

fn validate_checked_view(view: &FunctionView, checks: &GraphChecks<'_>) -> Result<(), String> {
    let info = checks.info;
    let ranges = checks.ranges;
    bounded(view.blocks.len(), MAX_GRAPH_BLOCKS, "Basic block count")?;
    bounded(view.edges.len(), MAX_GRAPH_EDGES, "Edge count")?;
    bounded(view.calls.len(), MAX_GRAPH_CALLS, "Call count")?;
    bounded(view.warnings.len(), MAX_WARNINGS, "Graph warning count")?;
    let count = view
        .blocks
        .iter()
        .map(|b| b.instructions.len())
        .fold(0usize, usize::saturating_add);
    bounded(count, MAX_GRAPH_INSTRUCTIONS, "Instruction count")?;
    require_code_address(info, view.address)?;
    let executable = checks.executable;
    for warning in &view.warnings {
        bounded(warning.len(), 4096, "Graph warning text")?;
    }
    let mut blocks = std::collections::BTreeSet::new();
    let mut instructions = std::collections::BTreeSet::new();
    for block in &view.blocks {
        if !blocks.insert(block.address) {
            return Err("Graph has duplicate basic blocks".into());
        }
        require_code_address(info, block.address)?;
        if block
            .instructions
            .first()
            .is_some_and(|i| i.address != block.address)
        {
            return Err("Basic block address does not match its first instruction".into());
        }
        for instruction in &block.instructions {
            if !instructions.insert(instruction.address) {
                return Err("Graph has duplicate instructions".into());
            }
            bounded(
                instruction.bytes.len(),
                MAX_INSTRUCTION_BYTES,
                "Instruction bytes",
            )?;
            bounded(instruction.mnemonic.len(), 128, "Instruction mnemonic")?;
            bounded(instruction.operands.len(), 4096, "Instruction operands")?;
            mapped_range(ranges, instruction.address, instruction.bytes.len())?;
            require_code_address(info, instruction.address)?;
            if !crate::architecture::valid_encoding(info, instruction.address, &instruction.bytes) {
                return Err(format!(
                    "Invalid {} instruction encoding length",
                    info.architecture
                ));
            }
            if !executable.contains_span(instruction.address, instruction.bytes.len() as u64) {
                return Err("Code instruction span is not executable file-backed bytes".into());
            }
        }
    }
    if view
        .calls
        .iter()
        .any(|call| call.no_return.is_some() || call.inferred.is_some())
        || view.edges.iter().any(|edge| {
            matches!(
                edge.evidence,
                Some(EdgeEvidence::ExceptionLandingPad { .. })
            )
        })
    {
        use crate::model::NoReturnEvidence;
        let (pointer_bytes, _) = crate::architecture::properties(&info.architecture)
            .ok_or("Unknown architecture for call evidence")?;
        let mut sites = std::collections::BTreeMap::<u64, usize>::new();
        for call in &view.calls {
            *sites.entry(call.address).or_default() += 1;
        }
        if view.calls.iter().any(|call| call.inferred.is_some()) {
            let fallthrough: std::collections::BTreeMap<_, _> = view
                .blocks
                .iter()
                .flat_map(|block| &block.instructions)
                .map(|i| (i.address, i.address.checked_add(i.bytes.len() as u64)))
                .collect();
            for call in &view.calls {
                let Some(hint) = call.inferred else { continue };
                if call.target.is_some()
                    || call.no_return.is_some()
                    || sites[&call.address] != 1
                    || !matches!(fallthrough.get(&call.address), Some(Some(end)) if *end != hint.target && *end > call.address)
                    || !(checks.known)(hint.target)
                    || !crate::call_analysis::code_address(info, hint.target)
                    || hint.pointer_slot.is_some_and(|slot| {
                        !slot.is_multiple_of(pointer_bytes)
                            || !ranges.backs_span(slot, pointer_bytes)
                            || !crate::semantic::mapped_data_span(
                                &info.sections,
                                slot,
                                pointer_bytes,
                            )
                    })
                {
                    return Err("Invalid inferred indirect call site, target or slot".into());
                }
            }
        }
        let terminals = view
            .blocks
            .iter()
            .filter_map(|block| {
                block
                    .instructions
                    .last()
                    .map(|instruction| (instruction.address, block.address))
            })
            .collect::<std::collections::BTreeMap<_, _>>();
        let mut outgoing = std::collections::BTreeSet::new();
        let mut exceptional = std::collections::BTreeSet::new();
        for edge in &view.edges {
            if let Some(EdgeEvidence::ExceptionLandingPad { call }) = edge.evidence {
                if info.format != "ELF"
                    || info.architecture != "x86-64"
                    || sites.get(&call) != Some(&1)
                    || terminals.get(&call) != Some(&edge.source)
                    || edge.kind != EdgeKind::Branch
                    || !edge.target.is_some_and(|target| {
                        target != call
                            && target > view.address
                            && blocks.contains(&target)
                            && instructions.contains(&target)
                    })
                    || !exceptional.insert(call)
                {
                    return Err("Invalid exception landing pad or owning call".into());
                }
            } else {
                outgoing.insert(edge.source);
            }
        }
        for call in &view.calls {
            let Some(evidence) = call.no_return else {
                continue;
            };
            let block = terminals
                .get(&call.address)
                .ok_or("No-return call is not the last displayed instruction of a block")?;
            if sites[&call.address] != 1 || outgoing.contains(block) {
                return Err("No-return call has conflicting sites or outgoing edges".into());
            }
            match evidence {
                NoReturnEvidence::NamedTarget => {
                    let target = call.target.ok_or("Named no-return call has no target")?;
                    if !crate::call_analysis::code_address(info, target) {
                        return Err(
                            "Named no-return target is not executable file-backed code".into()
                        );
                    }
                }
                NoReturnEvidence::InferredWrapper { callee } => {
                    if info.format != "ELF"
                        || info.architecture != "x86-64"
                        || !crate::call_analysis::code_address(info, callee)
                        || !call.target.is_some_and(|wrapper| {
                            wrapper != callee && crate::call_analysis::code_address(info, wrapper)
                        })
                    {
                        return Err("Invalid inferred no-return wrapper".into());
                    }
                }
                NoReturnEvidence::ImportSlot { slot } => {
                    if !info
                        .sections
                        .iter()
                        .any(|section| section.backs(slot, pointer_bytes))
                    {
                        return Err("No-return import slot is not fully file-backed".into());
                    }
                }
            }
        }
    }
    for edge in &view.edges {
        if !blocks.contains(&edge.source) {
            return Err("Graph edge source is not a basic block".into());
        }
        if edge.evidence == Some(EdgeEvidence::EngineJumpTable) {
            // Switch evidence describes an engine-established code
            // destination, so preserve the worker's aligned executable-backed
            // rule when validating both live replies and cached projects.
            let target = edge
                .target
                .filter(|_| edge.kind == EdgeKind::Branch)
                .ok_or("Graph switch evidence lacks a branch destination")?;
            if !crate::call_analysis::code_address(info, target) {
                return Err(
                    "Graph switch destination is not aligned executable file-backed code".into(),
                );
            }
        }
    }
    Ok(())
}

fn require_code_address(info: &BinaryInfo, address: u64) -> Result<(), String> {
    if crate::call_analysis::code_address(info, address) {
        Ok(())
    } else {
        Err(format!(
            "Code entry {address:#x} is not aligned executable file-backed code (unmapped or non-code)"
        ))
    }
}

fn mapped_range(ranges: &MappedRanges, address: u64, length: usize) -> Result<(), String> {
    if length == 0 {
        return Err("Project cache contains an empty mapped range".into());
    }
    address
        .checked_add(length as u64)
        .ok_or("Project cache range overflows")?;
    if ranges.contains_span(address, length as u64) {
        Ok(())
    } else {
        Err("Project cache range includes unmapped bytes".into())
    }
}

fn mapped(ranges: &MappedRanges, address: u64) -> Result<(), String> {
    if ranges.contains(address) {
        Ok(())
    } else {
        Err(format!(
            "Project cache contains unmapped address {address:#x}"
        ))
    }
}
fn bounded(length: usize, maximum: usize, what: &str) -> Result<(), String> {
    if length > maximum {
        Err(format!("{what} exceeds its {maximum} size limit"))
    } else {
        Ok(())
    }
}
fn sql_error(error: rusqlite::Error) -> String {
    format!("Invalid project database: {error}")
}

pub(crate) fn configure(db: &Connection, read_only: bool) -> Result<(), String> {
    configure_with_page_size(db, read_only, None)
}

fn configure_with_page_size(
    db: &Connection,
    read_only: bool,
    page_size: Option<u32>,
) -> Result<(), String> {
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .map_err(sql_error)?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)
        .map_err(sql_error)?;
    for (limit, value) in [
        (Limit::SQLITE_LIMIT_LENGTH, (MAX_BINARY + 1024) as i32),
        (Limit::SQLITE_LIMIT_SQL_LENGTH, 4096),
        (Limit::SQLITE_LIMIT_COLUMN, 16),
        (Limit::SQLITE_LIMIT_EXPR_DEPTH, 32),
        (Limit::SQLITE_LIMIT_COMPOUND_SELECT, 4),
        (Limit::SQLITE_LIMIT_VDBE_OP, 10_000),
        (Limit::SQLITE_LIMIT_FUNCTION_ARG, 16),
        (Limit::SQLITE_LIMIT_ATTACHED, 0),
        (Limit::SQLITE_LIMIT_VARIABLE_NUMBER, 16),
        (Limit::SQLITE_LIMIT_TRIGGER_DEPTH, 0),
        (Limit::SQLITE_LIMIT_WORKER_THREADS, 0),
        (Limit::SQLITE_LIMIT_LIKE_PATTERN_LENGTH, 1024),
    ] {
        db.set_limit(limit, value).map_err(sql_error)?;
    }
    db.busy_timeout(Duration::from_millis(0))
        .map_err(sql_error)?;
    let steps = AtomicUsize::new(0);
    let deadline = Instant::now() + Duration::from_secs(15);
    db.progress_handler(
        1000,
        Some(move || steps.fetch_add(1, Ordering::Relaxed) > 20_000 || Instant::now() > deadline),
    )
    .map_err(sql_error)?;
    // Only set this on a fresh temporary file. SQLite converts the negative
    // cache size from KiB to pages using the page size in effect at that time.
    if let Some(size) = page_size {
        db.pragma_update(None, "page_size", size)
            .map_err(sql_error)?;
    }
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-2048; PRAGMA mmap_size=0;").map_err(sql_error)?;
    if read_only {
        db.execute_batch("PRAGMA query_only=ON;")
            .map_err(sql_error)?;
    }
    Ok(())
}

fn blob_properties(
    db: &Connection,
    key: &str,
    maximum: usize,
) -> Result<Option<(i64, usize)>, String> {
    let properties: Option<(i64, String, i64)> = db
        .query_row(
            "SELECT rowid,typeof(value),length(value) FROM project_data WHERE key=?1",
            [key],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(sql_error)?;
    let Some((rowid, kind, length)) = properties else {
        return Ok(None);
    };
    if kind != "blob" || length < 0 || length as u64 > maximum as u64 {
        return Err(format!(
            "Project {key} record exceeds its size limit or has an invalid type"
        ));
    }
    Ok(Some((rowid, length as usize)))
}
struct Record<'a> {
    length: usize,
    reader: Box<dyn Read + 'a>,
}

trait RecordReader {
    fn record(&self, key: &str, maximum: usize) -> Result<Option<Record<'_>>, String>;
}

impl RecordReader for Connection {
    fn record(&self, key: &str, maximum: usize) -> Result<Option<Record<'_>>, String> {
        let Some((rowid, length)) = blob_properties(self, key, maximum)? else {
            return Ok(None);
        };
        // Use the checked row directly. SELECT value would first materialize
        // the entire record in SQLite and then copy it into the Rust buffer.
        let blob = self
            .blob_open("main", "project_data", "value", rowid, true)
            .map_err(sql_error)?;
        if blob.len() != length {
            return Err(format!("Project {key} length changed during load"));
        }
        Ok(Some(Record {
            length,
            reader: Box::new(blob),
        }))
    }
}

fn read_blob(db: &impl RecordReader, key: &str, maximum: usize) -> Result<Option<Vec<u8>>, String> {
    let Some(Record { length, mut reader }) = db.record(key, maximum)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(|_| format!("Insufficient memory for project {key}"))?;
    bytes.resize(length, 0);
    reader
        .read_exact(&mut bytes)
        .map_err(|e| format!("Cannot read project {key}: {e}"))?;
    Ok(Some(bytes))
}

pub(crate) fn immutable_uri(path: &Path) -> Result<String, String> {
    let path = path.to_str().ok_or("Private snapshot path is not UTF-8")?;
    #[cfg(windows)]
    let path = path
        .replace('\\', "/")
        .trim_start_matches("//?/")
        .to_owned();
    let mut uri = String::from("file:");
    #[cfg(windows)]
    if !path.starts_with('/') {
        uri.push('/');
    }
    for byte in path.as_bytes() {
        if byte.is_ascii_alphanumeric() || b"/-_.~:".contains(byte) {
            uri.push(*byte as char);
        } else {
            uri.push_str(&format!("%{byte:02X}"));
        }
    }
    uri.push_str("?immutable=1");
    Ok(uri)
}

struct Capped {
    bytes: Vec<u8>,
    maximum: usize,
}
impl Write for Capped {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > self.maximum.saturating_sub(self.bytes.len()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::FileTooLarge,
                "Project record exceeds its size limit",
            ));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl Capped {
    fn json<T: Serialize>(value: &T, maximum: usize) -> std::io::Result<Vec<u8>> {
        let mut output = Self {
            bytes: Vec::new(),
            maximum,
        };
        serde_json::to_writer(&mut output, value)?;
        Ok(output.bytes)
    }
}

fn encode<T: Serialize>(value: &T, maximum: usize) -> Result<Vec<u8>, String> {
    Capped::json(value, maximum).map_err(|e| format!("Cannot serialize project: {e}"))
}

/// Function records include pseudocode, whose string limit is larger than
/// metadata. The byte cap bounds the aggregate rather than multiplying the
/// independent per-function collection limits.
fn check_function_json(bytes: &[u8]) -> Result<(), String> {
    crate::bounded::check_json(bytes, MAX_FUNCTION_RESULTS / 2, MAX_DECOMPILED_BYTES)
        .map_err(|e| format!("Invalid saved functions: {e}"))
}

/// Bound collection construction before materializing hostile cached DTOs.
fn check_json_budget(bytes: &[u8]) -> Result<(), String> {
    crate::bounded::check_json(bytes, MAX_JSON_NODES, 256 * 1024)
        .map_err(|e| format!("Invalid project metadata: {e}"))
}

#[cfg(test)]
mod tests {
    mod extensions;
    mod incremental;
    mod listing;
    mod prototypes;
    mod type_sources;
    use super::*;
    use crate::model::{FileIdentity, FunctionInfo, SectionInfo};
    use crate::session::Annotation;

    fn sample(directory: &Path) -> (ProjectData, BinaryProtection) {
        let path = directory.join("original.bin");
        fs::write(&path, b"example binary").unwrap();
        let protection = BinaryProtection::open(&path).unwrap();
        let info = BinaryInfo {
            loader: Default::default(),
            // Match WorkerClient's canonical display path. Windows runner temp
            // paths may use an 8.3 alias that canonicalize expands to its name.
            path: protection.path().to_string_lossy().into_owned(),
            architecture: "x86-64".into(),
            format: "ELF".into(),
            entry: 0x1000,
            file_len: 14,
            sha256: session::fingerprint(&path).unwrap(),
            source_identity: FileIdentity::from_file(&File::open(&path).unwrap()),
            sections: vec![SectionInfo {
                arm_mode: None,
                name: ".text".into(),
                address: 0x1000,
                size: 14,
                file_offset: 0,
                file_size: 14,
                executable: true,
            }],
            functions: vec![FunctionInfo {
                address: 0x1000,
                name: "main".into(),
            }],
            functions_truncated: false,
            warnings: vec![],
        };
        let mut session = Session::new(info.sha256.clone());
        session.annotations.insert(
            0x1000,
            Annotation {
                label: "entry".into(),
                comment: "saved note".into(),
                pre_comment: String::new(),
                decoded: vec![],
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
            semantics: Default::default(),
            info: info.clone(),
            session,
            view: Some(FunctionView {
                address: 0x1000,
                blocks: vec![],
                edges: vec![],
                calls: vec![],
                warnings: vec![],
            }),
            decompiled: Some("int main(void) { return 0; }".into()),
            mappings: vec![CodeMapping {
                start: 17,
                end: 25,
                addresses: vec![0x1000],
            }],
            strings: vec![],
            strings_truncated: false,
            crypto: vec![],
            crypto_truncated: false,
            selected_address: Some(0x1000),
            discovery: None,
            function_results: Vec::new(),
        };
        (data, protection.bind_snapshot(&info).unwrap())
    }

    fn signature(function: u64) -> crate::signatures::FunctionSignature {
        use crate::signatures::{
            FunctionSignature, SignatureBase, SignatureParameter, SignatureType,
        };
        FunctionSignature {
            convention: Default::default(),
            arguments: Default::default(),
            type_context: String::new(),
            function,
            engine: crate::signatures::SIGNATURE_FINGERPRINT.into(),
            abi: "saved-abi".into(),
            return_type: SignatureType {
                base: SignatureBase::I32,
                pointer_depth: 0,
            },
            parameters: vec![
                SignatureParameter {
                    name: "buffer".into(),
                    ty: SignatureType {
                        base: SignatureBase::U8,
                        pointer_depth: 1,
                    },
                },
                SignatureParameter {
                    name: "length".into(),
                    ty: SignatureType {
                        base: SignatureBase::U64,
                        pointer_depth: 0,
                    },
                },
            ],
        }
    }

    fn rewrite_json(db: &Connection, key: &str, edit: impl FnOnce(&mut serde_json::Value)) {
        let bytes = read_blob(db, key, MAX_BODY).unwrap().unwrap();
        let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        edit(&mut value);
        db.execute(
            "UPDATE project_data SET value=?1 WHERE key=?2",
            params![serde_json::to_vec(&value).unwrap(), key],
        )
        .unwrap();
    }

    fn additional_function() -> SavedFunction {
        SavedFunction {
            view: FunctionView {
                address: 0x1008,
                blocks: vec![crate::model::BasicBlock {
                    address: 0x1008,
                    instructions: vec![crate::model::Instruction {
                        address: 0x1008,
                        bytes: vec![0xc3],
                        mnemonic: "ret".into(),
                        operands: String::new(),
                    }],
                }],
                edges: vec![],
                calls: vec![],
                warnings: vec![],
            },
            decompiled: Some("return;".into()),
            mappings: vec![CodeMapping {
                start: 0,
                end: 6,
                addresses: vec![0x1008],
            }],
            semantics: Default::default(),
        }
    }

    #[test]
    fn multiple_functions_roundtrip_and_old_v4_projects_still_open() {
        let directory = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample(directory.path());
        data.function_results.push(additional_function());
        let path = directory.path().join("functions.grproj");
        data.save(&path, &protection, true).unwrap();
        let mut loaded = ProjectData::load(&path).unwrap();
        assert_eq!(loaded.data.selected_address, Some(0x1000));
        assert_eq!(loaded.data.function_results.len(), 1);
        let prepared = prepare_functions(&mut loaded.data);
        assert_eq!(prepared[0].graph.address(), 0x1008);
        assert_eq!(prepared[0].graph.listing().get(0).unwrap().address, 0x1008);
        let code = prepared[0].code.as_ref().unwrap();
        assert_eq!(code.text(), "return;");
        assert_eq!(code.mappings()[0].addresses, vec![0x1008]);
        assert_eq!(loaded.data.decompiled, data.decompiled);
        let db = Connection::open(&path).unwrap();
        db.execute_batch("DELETE FROM project_data WHERE key='functions'; PRAGMA user_version=4")
            .unwrap();
        drop(db);
        let mut loaded = ProjectData::load(&path).unwrap();
        assert!(loaded.cache_compatible && loaded.data.function_results.is_empty());
        assert_eq!(loaded.data.decompiled, data.decompiled);
        loaded.data.info.source_identity = data.info.source_identity;
        loaded.data.save(&path, &protection, true).unwrap();
        assert_eq!(
            verify_database(&Connection::open(&path).unwrap()).unwrap(),
            6
        );
    }

    #[test]
    fn additional_pseudocode_uses_the_full_decompiler_string_budget() {
        let directory = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample(directory.path());
        let mut saved = additional_function();
        saved.decompiled = Some(format!("/*{}*/", "x".repeat(300_000)));
        saved.mappings.clear();
        data.function_results.push(saved);
        let path = directory.path().join("long-pseudocode.grproj");
        data.save(&path, &protection, true).unwrap();
        let mut loaded = ProjectData::load(&path).unwrap();
        let prepared = prepare_functions(&mut loaded.data);
        assert_eq!(prepared[0].code.as_ref().unwrap().text().len(), 300_004);
    }

    #[test]
    fn saved_functions_reject_duplicates_bad_mappings_and_aggregate_limits() {
        let directory = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample(directory.path());
        let path = directory.path().join("functions.grproj");
        data.function_results.push(additional_function());
        data.save(&path, &protection, true).unwrap();
        let original = fs::read(&path).unwrap();
        data.function_results.push(additional_function());
        assert!(
            data.save(&path, &protection, true)
                .unwrap_err()
                .contains("duplicate")
        );
        assert_eq!(fs::read(&path).unwrap(), original);
        data.function_results.pop();
        for mode in 0..4 {
            data.save(&path, &protection, true).unwrap();
            let db = Connection::open(&path).unwrap();
            rewrite_json(&db, "functions", |value| {
                let record = &mut value["functions"][0];
                match mode {
                    0 => record["mappings"][0]["end"] = 999.into(),
                    1 => record["view"]["address"] = 0x9000.into(),
                    2 => value["functions"]
                        .as_array_mut()
                        .unwrap()
                        .push(serde_json::to_value(additional_function()).unwrap()),
                    _ => {
                        value["functions"] = serde_json::to_value(vec![
                            additional_function();
                            MAX_SAVED_FUNCTIONS + 1
                        ])
                        .unwrap()
                    }
                }
            });
            drop(db);
            assert!(
                ProjectData::load(&path).is_err(),
                "forged functions mode {mode}"
            );
        }
        data.save(&path, &protection, true).unwrap();
        let db = Connection::open(&path).unwrap();
        db.execute(
            "UPDATE project_data SET value=zeroblob(?1) WHERE key='functions'",
            [(MAX_FUNCTION_RESULTS + 1) as i64],
        )
        .unwrap();
        drop(db);
        assert!(ProjectData::load(&path).unwrap_err().contains("size limit"));
    }

    #[test]
    fn project_types_commit_atomically_and_invalidate_only_derived_code() {
        use crate::type_store::{BuiltinId, CategoryId, Kind, Ty, TypeId, TypeRecord};
        let dir = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample(dir.path());
        data.function_results.push(additional_function());
        let snapshot = data.clone();
        let alias = |name, ty| TypeRecord::new(name, Kind::typedef(ty));
        assert!(
            data.edit_types(|edit| {
                edit.add_category(CategoryId::ROOT, "lost")?;
                edit.insert(alias("Missing", Ty::user(TypeId(42))))
            })
            .is_err()
        );
        data.edit_types(|_| Ok(())).unwrap();
        assert!(!data.undo_types().unwrap());
        assert_eq!(data.decompiled, snapshot.decompiled);
        let (cat, id) = data
            .edit_types(|edit| {
                let cat = edit.add_category(CategoryId::ROOT, "geometry")?;
                let mut record = alias("Coord", Ty::builtin(BuiltinId::Int32));
                record.category = cat;
                let id = edit.insert(record)?;
                edit.insert(alias("CoordPtr", Ty::pointer(Ty::user(id))))?;
                Ok((cat, id))
            })
            .unwrap();
        assert_eq!(data.types.store().categories().count(), 1);
        assert!(snapshot.types.store().is_empty());
        assert!(data.view.is_some() && data.decompiled.is_none() && data.mappings.is_empty());
        assert!(
            data.function_results[0].decompiled.is_none()
                && data.function_results[0].mappings.is_empty()
        );
        assert!(data.edit_types(|edit| edit.remove(id)).is_err());
        data.edit_types(|edit| edit.rename(id, "Position")).unwrap();
        let path = dir.path().join("typed.grproj");
        for embed in [true, false] {
            data.save(&path, &protection, embed).unwrap();
            let mut loaded = ProjectData::load(&path).unwrap();
            assert_eq!(loaded.binary.is_some(), embed);
            assert!(loaded.cache_compatible);
            assert_eq!(
                loaded.data.types.store().find(cat, "Position").unwrap().id,
                id
            );
            assert_eq!(
                loaded.data.types.store().content_hashes().unwrap(),
                data.types.store().content_hashes().unwrap()
            );
            assert!(!loaded.data.undo_types().unwrap());
            assert!(!loaded.data.redo_types().unwrap());
            assert_eq!(
                loaded.data.session.annotations[&0x1000].comment,
                "saved note"
            );
        }
        assert!(data.undo_types().unwrap());
        assert_eq!(data.types.store().get(id).unwrap().name, "Coord");
        data.decompiled = snapshot.decompiled.clone();
        assert!(data.redo_types().unwrap());
        assert_eq!(data.types.store().get(id).unwrap().name, "Position");
        assert!(data.decompiled.is_none() && data.view.is_some());
        assert!(data.undo_types().unwrap());
        assert!(data.undo_types().unwrap());
        assert!(data.types.store().is_empty());
        data.save(&path, &protection, true).unwrap();
        let mut loaded = ProjectData::load(&path).unwrap().data;
        loaded
            .edit_types(|edit| {
                assert!(edit.add_category(CategoryId::ROOT, "geometry")? > cat);
                assert!(edit.insert(alias("Other", Ty::builtin(BuiltinId::Int)))?.0 > id.0 + 1);
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn typed_projects_require_matching_bounded_records_and_version() {
        use crate::type_store::CategoryId;
        let dir = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample(dir.path());
        let path = dir.path().join("typed.grproj");
        data.edit_types(|edit| edit.add_category(CategoryId::ROOT, "types"))
            .unwrap();
        data.save(&path, &protection, true).unwrap();
        let db = Connection::open(&path).unwrap();
        assert_eq!(
            db.pragma_query_value::<i64, _>(None, "user_version", |r| r.get(0))
                .unwrap(),
            7
        );
        rewrite_json(&db, "body", |value| value["engine"] = "old".into());
        drop(db);
        let loaded = ProjectData::load(&path).unwrap();
        assert!(!loaded.cache_compatible);
        assert_eq!(
            loaded.data.types.store().categories().next().unwrap().name,
            "types"
        );
        for sql in [
            "DELETE FROM project_data WHERE key='types'",
            "INSERT INTO project_data SELECT * FROM project_data WHERE key='types'",
            "UPDATE project_data SET value=x'7b7d' WHERE key='types'",
            "UPDATE project_data SET value=zeroblob(8388609) WHERE key='types'",
            "PRAGMA user_version=6",
            "PRAGMA user_version=8",
            "DELETE FROM project_data WHERE key='types'; PRAGMA user_version=6",
        ] {
            data.save(&path, &protection, true).unwrap();
            Connection::open(&path).unwrap().execute_batch(sql).unwrap();
            assert!(ProjectData::load(&path).is_err(), "{sql}");
        }
    }

    fn sample_with_data(directory: &Path) -> (ProjectData, BinaryProtection) {
        let (mut data, protection) = sample(directory);
        data.info.sections.push(SectionInfo {
            arm_mode: None,
            name: ".bss".into(),
            address: 0x2000,
            size: 16,
            file_offset: 14,
            file_size: 0,
            executable: false,
        });
        (data, protection)
    }

    fn typed_local() -> crate::semantic::LocalIdentity {
        crate::semantic::LocalIdentity {
            function: 0x1000,
            engine: crate::semantic::LOCAL_FINGERPRINT.into(),
            storage: crate::semantic::LocalStorage::Register,
            offset: 0,
            size: 8,
            verification: "1".repeat(64),
        }
    }

    #[test]
    fn applied_types_round_trip_and_select_the_oldest_lossless_project_version() {
        use crate::type_store::{BuiltinId, Kind, Ty, TypeRecord};
        let dir = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample_with_data(dir.path());
        let path = dir.path().join("applied.grproj");
        let version = || verify_database(&Connection::open(&path).unwrap()).unwrap();
        let variable = typed_local();
        // Built-ins need no named records, but these are real project edits.
        data.edit_types(|edit| {
            edit.set_local_type(variable.clone(), Some(Ty::builtin(BuiltinId::UInt64)))
        })
        .unwrap();
        data.save(&path, &protection, true).unwrap();
        assert_eq!(version(), 8);
        assert_eq!(
            ProjectData::load(&path)
                .unwrap()
                .data
                .types
                .store()
                .local_types(),
            data.types.store().local_types()
        );
        data.edit_types(|edit| edit.set_local_type(variable.clone(), None))
            .unwrap();
        data.save(&path, &protection, true).unwrap();
        assert_eq!(version(), 6);
        let id = data
            .edit_types(|edit| {
                edit.insert(TypeRecord::new(
                    "Counter",
                    Kind::typedef(Ty::builtin(BuiltinId::UInt32)),
                ))
            })
            .unwrap();
        data.save(&path, &protection, true).unwrap();
        assert_eq!(version(), 7);
        data.edit_types(|edit| {
            edit.set_local_type(variable.clone(), Some(Ty::pointer(Ty::user(id))))?;
            edit.set_memory_type(0x2000, Some(Ty::array(Ty::user(id), 4)))
        })
        .unwrap();
        data.decompiled = Some("Counter *p;".into());
        data.function_results.push(additional_function());
        for embed in [false, true] {
            data.save(&path, &protection, embed).unwrap();
            assert_eq!(version(), 8);
            let mut loaded = ProjectData::load(&path).unwrap();
            assert!(loaded.cache_compatible);
            assert_eq!(loaded.binary.is_some(), embed);
            loaded.accept_opened(&data.info, None).unwrap();
            let saved = &loaded.data;
            assert_eq!(saved.decompiled, data.decompiled);
            assert_eq!(saved.function_results.len(), 1);
            assert_eq!(
                saved.types.store().local_types()[&variable],
                Ty::pointer(Ty::user(id))
            );
            assert_eq!(
                saved.types.store().memory_at(0x200f),
                Some((0x2000, &Ty::array(Ty::user(id), 4), 16))
            );
            assert_eq!(
                saved.types.assignment_digest(),
                data.types.assignment_digest()
            );
            assert_eq!(
                saved.types.assignment_bytes(),
                data.types.assignment_bytes()
            );
            assert!(!saved.types.can_undo() && !saved.types.can_redo());
        }
        let db = Connection::open(&path).unwrap();
        rewrite_json(&db, "body", |value| {
            value["engine"] = PREVIOUS_ENGINE_FINGERPRINT.into()
        });
        drop(db);
        let loaded = ProjectData::load(&path).unwrap();
        // Earlier x86-64 ELF graphs may have followed an invalid fallthrough
        // or omitted a handler. Type assignments survive that cache change.
        assert!(!loaded.cache_compatible && loaded.data.view.is_none());
        assert!(loaded.data.decompiled.is_none() && loaded.data.function_results.is_empty());
        assert_eq!(
            loaded.data.types.store().local_types(),
            data.types.store().local_types()
        );
        assert_eq!(
            loaded.data.types.assignment_digest(),
            data.types.assignment_digest()
        );
        for engine in [FLOW_V1_ENGINE_FINGERPRINT, LEGACY_ENGINE_FINGERPRINT] {
            let db = Connection::open(&path).unwrap();
            rewrite_json(&db, "body", |value| value["engine"] = engine.into());
            drop(db);
            let loaded = ProjectData::load(&path).unwrap();
            assert!(!loaded.cache_compatible && loaded.data.view.is_none());
            assert!(loaded.data.decompiled.is_none() && loaded.data.function_results.is_empty());
            assert_eq!(
                loaded.data.types.assignment_digest(),
                data.types.assignment_digest()
            );
        }
        data.edit_types(|edit| {
            edit.set_local_type(variable.clone(), None)?;
            edit.set_memory_type(0x2000, None)
        })
        .unwrap();
        assert!(data.decompiled.is_none() && data.function_results[0].decompiled.is_none());
        data.save(&path, &protection, true).unwrap();
        assert_eq!(version(), 7);
    }

    #[test]
    fn rejected_assignment_and_indirect_resize_keep_caches_history_and_saved_project() {
        use crate::type_store::{BuiltinId, Kind, Ty, TypeRecord};
        let dir = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample_with_data(dir.path());
        let path = dir.path().join("bounded.grproj");
        let word = Ty::builtin(BuiltinId::UInt32);
        let counter = data
            .edit_types(|edit| {
                let id = edit.insert(TypeRecord::new("Counter", Kind::typedef(word.clone())))?;
                edit.set_memory_type(0x200c, Some(Ty::user(id)))?;
                Ok(id)
            })
            .unwrap();
        data.edit_types(|edit| edit.set_memory_type(0x2000, Some(word.clone())))
            .unwrap();
        assert!(data.undo_types().unwrap());
        data.decompiled = Some("int value;".into());
        data.function_results.push(additional_function());
        data.save(&path, &protection, true).unwrap();
        let bytes = fs::read(&path).unwrap();
        let original = data.clone();
        assert!(
            data.edit_types(|edit| edit.set_memory_type(0x1000, Some(word.clone())))
                .is_err()
        );
        assert!(
            data.edit_types(|edit| {
                let mut variable = typed_local();
                variable.function = 0x2000;
                edit.set_local_type(variable, Some(Ty::pointer(Ty::user(counter))))
            })
            .is_err()
        );
        assert!(
            data.edit_types(|edit| {
                let mut record = edit.store().get(counter).unwrap().clone();
                record.kind = Kind::typedef(Ty::builtin(BuiltinId::UInt64));
                edit.replace(record)
            })
            .unwrap_err()
            .contains("section")
        );
        assert!(data.types.same_snapshot(&original.types));
        assert_eq!(data.decompiled, original.decompiled);
        assert_eq!(
            data.function_results[0].decompiled,
            original.function_results[0].decompiled
        );
        // Changing the associated image cannot bypass the save-time guard.
        data.info.sections[1].size = 12;
        assert!(data.save(&path, &protection, true).is_err());
        assert_eq!(fs::read(&path).unwrap(), bytes);
        data.info.sections[1].size = 16;
        assert!(data.redo_types().unwrap());
        assert!(data.decompiled.is_none());
        assert_eq!(data.types.store().memory_at(0x2000).unwrap().1, &word);
    }

    #[test]
    fn assigned_project_rejects_version_mismatch_unmapped_keys_and_changed_type_context() {
        use crate::type_store::{BuiltinId, Ty};
        let dir = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample_with_data(dir.path());
        let path = dir.path().join("tampered.grproj");
        data.edit_types(|edit| {
            edit.set_local_type(typed_local(), Some(Ty::builtin(BuiltinId::UInt64)))?;
            edit.set_memory_type(0x2000, Some(Ty::builtin(BuiltinId::UInt64)))
        })
        .unwrap();
        for mode in 0..4 {
            data.save(&path, &protection, true).unwrap();
            let db = Connection::open(&path).unwrap();
            match mode {
                0 => db.execute_batch("PRAGMA user_version=7").unwrap(),
                1 => rewrite_json(&db, "types", |v| {
                    v["assignments"]["memory"][0][0] = 0x2008.into()
                }),
                _ => {
                    rewrite_json(&db, "types", |v| {
                        let assignments = &mut v["assignments"];
                        if mode == 2 {
                            assignments["memory"][0][0] = 0x1000.into();
                        } else {
                            assignments["locals"][0][0]["function"] = 0x2000.into();
                        }
                    });
                    // Matching bytes and digest still cannot authorize bad targets.
                    let raw = read_blob(&db, "types", MAX_STORE_BYTES).unwrap().unwrap();
                    let hash: [u8; 32] = Sha256::digest(raw).into();
                    rewrite_json(&db, "body", |v| v["type_context"] = serde_json::json!(hash));
                }
            }
            drop(db);
            assert!(ProjectData::load(&path).is_err(), "tamper mode {mode}");
        }
    }

    #[test]
    fn mapped_projects_require_their_version_and_bind_caches_to_the_exact_map() {
        let directory = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample(directory.path());
        data.info.format = "Raw".into();
        data.info.loader =
            crate::loader::Loader::raw("x86-64", "0x1000", "code .text 0 0x1000 14").unwrap();
        data.use_debug_info = false;
        data.function_results.push(additional_function());
        let path = directory.path().join("flash.grproj");
        data.save(&path, &protection, true).unwrap();
        let saved = ProjectData::load(&path).unwrap();
        assert!(saved.cache_compatible);
        assert_eq!(saved.data.function_results.len(), 1);
        drop(saved);

        let db = Connection::open(&path).unwrap();
        assert_eq!(
            db.pragma_query_value::<i64, _>(None, "user_version", |r| r.get(0))
                .unwrap(),
            10
        );
        db.pragma_update(None, "user_version", 6).unwrap();
        drop(db);
        assert!(ProjectData::load(&path).is_err());

        let db = Connection::open(&path).unwrap();
        db.pragma_update(None, "user_version", 10).unwrap();
        rewrite_json(&db, "body", |v| {
            v["info"]["loader"]["regions"][0]["name"] = "other".into()
        });
        drop(db);
        assert!(ProjectData::load(&path).is_err());

        // A coherent but different layout is still no authority to replay
        // the original cache, even with identical input bytes and entry PC.
        let db = Connection::open(&path).unwrap();
        rewrite_json(&db, "body", |v| {
            v["info"]["sections"][0]["name"] = "other".into()
        });
        drop(db);
        let mut restored = ProjectData::load(&path).unwrap();
        assert!(!restored.cache_compatible);
        assert!(restored.data.function_results.is_empty());
        assert!(restored.data.view.is_none());
        assert!(restored.data.mappings.is_empty());
        assert_eq!(
            restored.data.session.annotations[&0x1000].comment,
            "saved note"
        );
        assert!(restored.accept_opened(&data.info, None).is_err());
    }

    #[test]
    fn incompatible_engine_discards_all_function_results_but_keeps_notes() {
        let directory = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample(directory.path());
        data.function_results.push(additional_function());
        let path = directory.path().join("functions.grproj");
        data.save(&path, &protection, true).unwrap();
        let db = Connection::open(&path).unwrap();
        rewrite_json(&db, "body", |value| value["engine"] = "incompatible".into());
        drop(db);
        let loaded = ProjectData::load(&path).unwrap();
        assert!(!loaded.cache_compatible && loaded.data.function_results.is_empty());
        assert_eq!(
            loaded.data.session.annotations[&0x1000].comment,
            "saved note"
        );
    }

    #[test]
    fn project_round_trips_both_comment_kinds() {
        let directory = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample(directory.path());
        let path = directory.path().join("comments.grproj");
        let embedded = |path: &Path| {
            let db = Connection::open(path).unwrap();
            let bytes: Vec<u8> = db
                .query_row(
                    "SELECT value FROM project_data WHERE key='annotations'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
        };
        data.session.annotations.insert(
            0x1008,
            Annotation {
                comment: "legacy".into(),
                ..Default::default()
            },
        );
        data.session.upgrade_version();
        data.save(&path, &protection, true).unwrap();
        let json = embedded(&path);
        assert!(json["version"].as_u64().unwrap() <= 3);
        assert!(json["annotations"]["4104"].get("pre_comment").is_none());

        let both = data.session.annotations.get_mut(&0x1000).unwrap();
        both.comment = "end of line".into();
        both.pre_comment = "above\nsecond".into();
        data.session.upgrade_version();
        data.save(&path, &protection, true).unwrap();
        assert_eq!(embedded(&path)["version"], 5);
        let loaded = ProjectData::load(&path).unwrap();
        assert_eq!(
            serde_json::to_value(&loaded.data.session).unwrap(),
            serde_json::to_value(&data.session).unwrap()
        );
        let both = &loaded.data.session.annotations[&0x1000];
        assert_eq!(
            (both.label.as_str(), both.comment.as_str()),
            ("entry", "end of line")
        );
        assert_eq!(both.pre_comment, "above\nsecond");
        assert_eq!(loaded.data.session.annotations[&0x1008].pre_comment, "");

        // A project version that predates comment kinds cannot carry them.
        let db = Connection::open(&path).unwrap();
        rewrite_json(&db, "body", |v| {
            for key in ["debug_state", "use_debug_info", "debug_source"] {
                v.as_object_mut().unwrap().remove(key);
            }
        });
        db.pragma_update(None, "user_version", 5).unwrap();
        drop(db);
        assert!(
            ProjectData::load(&path)
                .unwrap_err()
                .contains("analyst annotations require version 6")
        );
    }

    #[test]
    fn version_4_signature_context_round_trips_and_binds_every_signature_field() {
        let directory = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample(directory.path());
        data.session.signatures = vec![signature(0x1000)];
        data.session.upgrade_version();
        data.discovery = Some(Arc::new(discovered(&data)));
        let path = directory.path().join("signatures.grproj");
        data.save(&path, &protection, true).unwrap();
        let loaded = ProjectData::load(&path).unwrap();
        assert!(loaded.cache_compatible && loaded.data.discovery.is_some());
        assert_eq!(loaded.data.session.signatures, data.session.signatures);
        assert_eq!(loaded.data.decompiled, data.decompiled);
        let db = Connection::open(&path).unwrap();
        assert_eq!(
            db.pragma_query_value::<i64, _>(None, "user_version", |r| r.get(0))
                .unwrap(),
            6
        );
        drop(db);

        let original = data.session.signatures[0].clone();
        let mut changed = Vec::new();
        let mut s = original.clone();
        s.parameters[0].name = "other".into();
        changed.push(s);
        let mut s = original.clone();
        s.parameters[0].ty.pointer_depth = 2;
        changed.push(s);
        let mut s = original.clone();
        s.parameters.swap(0, 1);
        changed.push(s);
        let mut s = original.clone();
        s.abi = "different-abi".into();
        changed.push(s);
        let mut s = original.clone();
        s.engine = "different-engine".into();
        changed.push(s);
        let mut s = original.clone();
        s.function = 0x1001;
        changed.push(s);
        let mut s = original;
        s.return_type.base = crate::signatures::SignatureBase::U32;
        changed.push(s);
        for signature in changed {
            data.save(&path, &protection, true).unwrap();
            let db = Connection::open(&path).unwrap();
            rewrite_json(&db, "annotations", |v| {
                v["signatures"][0] = serde_json::to_value(signature).unwrap()
            });
            drop(db);
            assert!(
                ProjectData::load(&path)
                    .unwrap_err()
                    .contains("signature context")
            );
        }
        data.save(&path, &protection, true).unwrap();
        let db = Connection::open(&path).unwrap();
        rewrite_json(&db, "body", |v| {
            v["signature_context"] = "0".repeat(64).into()
        });
        drop(db);
        assert!(
            ProjectData::load(&path)
                .unwrap_err()
                .contains("signature context")
        );

        // Function insertion order is irrelevant; parameter order is semantic.
        data.session.signatures.push(signature(0x1008));
        data.save(&path, &protection, true).unwrap();
        let db = Connection::open(&path).unwrap();
        rewrite_json(&db, "annotations", |v| {
            v["signatures"].as_array_mut().unwrap().reverse();
        });
        drop(db);
        assert!(ProjectData::load(&path).unwrap().cache_compatible);
    }

    #[test]
    fn signature_fingerprint_migration_retains_pending_overrides_and_annotations() {
        let directory = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample(directory.path());
        data.session.signatures = vec![signature(0x1000)];
        data.session.signatures[0].engine = "older-engine".into();
        data.session.upgrade_version();
        data.discovery = Some(Arc::new(discovered(&data)));
        let path = directory.path().join("old-signature-engine.grproj");
        data.save(&path, &protection, true).unwrap();
        let db = Connection::open(&path).unwrap();
        rewrite_json(&db, "body", |v| {
            v["signature_fingerprint"] = "old-signature-format".into()
        });
        drop(db);
        let loaded = ProjectData::load(&path).unwrap();
        assert!(!loaded.cache_compatible);
        assert!(loaded.data.view.is_none() && loaded.data.decompiled.is_none());
        assert!(loaded.data.discovery.is_none() && loaded.data.mappings.is_empty());
        assert_eq!(loaded.data.session.signatures, data.session.signatures);
        assert_eq!(
            loaded.data.session.annotations[&0x1000].comment,
            "saved note"
        );
        assert_eq!(loaded.data.info.functions.len(), data.info.functions.len());
        assert!(loaded.binary.is_some());
    }

    #[test]
    fn cached_local_identities_use_the_signature_context_fingerprint() {
        let directory = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample(directory.path());
        data.session.signatures = vec![signature(0x1000)];
        data.session.upgrade_version();
        let context = crate::signatures::state_digest(&data.session.signatures);
        let expected = crate::semantic::local_fingerprint(&context);
        data.semantics.locals.push(
            serde_json::from_value(serde_json::json!({
                "identity": {
                    "function": 0x1000, "engine": expected, "storage": "stack",
                    "offset": 0, "size": 4, "verification": "a".repeat(64)
                },
                "name": "saved_local"
            }))
            .unwrap(),
        );
        let path = directory.path().join("signature-locals.grproj");
        data.save(&path, &protection, true).unwrap();
        assert!(ProjectData::load(&path).unwrap().cache_compatible);
        let db = Connection::open(&path).unwrap();
        rewrite_json(&db, "body", |v| {
            v["semantics"]["locals"][0]["identity"]["engine"] =
                crate::semantic::LOCAL_FINGERPRINT.into();
        });
        drop(db);
        let loaded = ProjectData::load(&path).unwrap();
        assert!(!loaded.cache_compatible && loaded.data.decompiled.is_none());
        assert_eq!(loaded.data.session.signatures, data.session.signatures);

        // A changed engine identity also preserves annotations during migration.
        data.save(&path, &protection, true).unwrap();
        let db = Connection::open(&path).unwrap();
        rewrite_json(&db, "body", |v| {
            v["engine"] = "older-engine".into();
            v["semantics"]["locals"][0]["identity"]["engine"] = "older-local-schema".into();
        });
        drop(db);
        let loaded = ProjectData::load(&path).unwrap();
        assert!(!loaded.cache_compatible && loaded.data.semantics.locals.is_empty());
        assert_eq!(loaded.data.session.signatures, data.session.signatures);
        assert_eq!(loaded.data.session.annotations[&0x1000].label, "entry");
    }

    #[test]
    fn version_3_project_migration_keeps_notes_but_discards_analysis_caches() {
        let directory = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample(directory.path());
        data.discovery = Some(Arc::new(discovered(&data)));
        let path = directory.path().join("legacy-v3.grproj");
        data.save(&path, &protection, true).unwrap();
        let db = Connection::open(&path).unwrap();
        rewrite_json(&db, "body", |v| {
            v.as_object_mut().unwrap().remove("signature_context");
            v.as_object_mut().unwrap().remove("signature_fingerprint");
        });
        db.execute_batch("DELETE FROM project_data WHERE key='functions'; PRAGMA user_version=3")
            .unwrap();
        drop(db);
        let loaded = ProjectData::load(&path).unwrap();
        assert!(!loaded.cache_compatible);
        assert!(loaded.data.view.is_none() && loaded.data.discovery.is_none());
        assert!(loaded.data.decompiled.is_none() && loaded.data.semantics.locals.is_empty());
        assert_eq!(loaded.data.session.annotations[&0x1000].label, "entry");
        assert!(loaded.data.session.signatures.is_empty() && loaded.binary.is_some());

        data.session.signatures = vec![signature(0x1000)];
        data.session.upgrade_version();
        data.save(&path, &protection, true).unwrap();
        let db = Connection::open(&path).unwrap();
        db.execute_batch("DELETE FROM project_data WHERE key='functions'; PRAGMA user_version=3")
            .unwrap();
        drop(db);
        assert!(ProjectData::load(&path).unwrap_err().contains("version 4"));
    }

    #[test]
    fn project_signature_ranges_require_executable_file_backed_addresses() {
        let directory = tempfile::tempdir().unwrap();
        let (mut data, _) = sample(directory.path());
        data.session.signatures = vec![signature(0x1000)];
        data.session.upgrade_version();
        data.validate().unwrap();
        data.session.signatures[0].function = 0x100e;
        assert!(data.validate().is_err());
        data.session.signatures[0].function = 0x1000;
        data.info.sections[0].file_size = 0;
        assert!(
            data.validate()
                .unwrap_err()
                .contains("executable file-backed")
        );
    }

    #[test]
    fn known_string_lengths_validate_preview_and_file_backing() {
        let section = |address, size, file_size| SectionInfo {
            arm_mode: None,
            name: String::new(),
            address,
            size,
            file_size,
            file_offset: 0,
            executable: false,
        };
        let ranges = MappedRanges::new(&[section(0, 8, 8), section(8, 8, 4)]).unwrap();
        let check = |address, text: &str, encoding: &str, length| {
            validate_strings(
                &[StringEntry {
                    address,
                    text: text.into(),
                    encoding: encoding.into(),
                    length: Some(length),
                }],
                MAX_PROJECT_STRINGS,
                &ranges,
            )
        };
        assert!(check(0, "hi", "ASCII", 2).is_ok());
        assert!(check(6, "hi", "ASCII", 2).is_ok()); // first section end
        assert!(check(6, "hello", "ASCII", 5).is_ok()); // adjacent backed sections
        assert!(check(10, "hi", "ASCII", 2).is_ok()); // backed end
        assert!(check(11, "hi", "ASCII", 2).is_err()); // zero-fill tail
        assert!(check(0, "Hello", "UTF-16LE", 10).is_ok());
        assert!(check(0, "hi…", "ASCII", 3).is_ok());
        assert!(check(0, "hi…", "UTF-16LE", 6).is_ok());
        for (text, encoding, length) in [
            ("hi", "ASCII", 1_000_000),
            ("hi", "ASCII", 1),
            ("hi", "UTF-16LE", 2),
            ("hi…", "ASCII", 2),
            ("hi…", "UTF-16LE", 4),
            ("hi…", "UTF-16LE", 5),
        ] {
            assert!(check(0, text, encoding, length).is_err());
        }
        let gap = MappedRanges::new(&[section(0, 8, 8), section(9, 8, 8)]).unwrap();
        assert!(
            validate_strings(
                &[StringEntry {
                    address: 6,
                    text: "hello".into(),
                    encoding: "ASCII".into(),
                    length: Some(5)
                }],
                MAX_PROJECT_STRINGS,
                &gap
            )
            .is_err()
        );
    }

    #[test]
    fn version_4_strings_without_length_round_trip_and_bad_lengths_fail() {
        let directory = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample(directory.path());
        data.strings = vec![
            serde_json::from_value(serde_json::json!({
                "address": 4096, "text": "example", "encoding": "ASCII"
            }))
            .unwrap(),
        ];
        assert!(
            serde_json::to_value(&data.strings[0])
                .unwrap()
                .get("length")
                .is_none()
        );
        let path = directory.path().join("strings.grproj");
        data.save(&path, &protection, true).unwrap();
        let loaded = ProjectData::load(&path).unwrap();
        assert_eq!(loaded.data.strings[0].length, None);
        // Rebind the loaded records to the original opened-file identity;
        // extracted images deliberately do not carry that identity on load.
        data.strings = loaded.data.strings;
        data.save(&path, &protection, true).unwrap();
        assert_eq!(
            ProjectData::load(&path).unwrap().data.strings[0].text,
            "example"
        );
        let db = Connection::open(&path).unwrap();
        let version: i64 = db
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(
            version, 6,
            "optional string lengths must not change the v6 project format"
        );
        for length in [0, 15, u32::MAX] {
            data.strings[0].length = Some(length);
            assert!(data.validate().unwrap_err().contains("String length"));
        }
        data.info.sections[0].file_size = 4;
        data.strings[0].length = Some(5);
        assert!(data.validate().unwrap_err().contains("String length"));
    }

    #[test]
    fn string_records_accept_unknown_fields_for_older_reader_compatibility() {
        // Exercise the actual production type, not just a surrogate old reader.
        let current: StringEntry = serde_json::from_value(serde_json::json!({
            "address": 4096, "text": "hello", "encoding": "ASCII",
            "length": 5, "future_optional_field": {"value": 1}
        }))
        .unwrap();
        assert_eq!(current.length, Some(5));
        #[derive(serde::Serialize, serde::Deserialize)]
        struct OldStringEntry {
            address: u64,
            text: String,
            encoding: String,
        }
        let entry = StringEntry {
            address: 0x1000,
            text: "hello".into(),
            encoding: "ASCII".into(),
            length: Some(5),
        };
        let old: OldStringEntry =
            serde_json::from_value(serde_json::to_value(entry).unwrap()).unwrap();
        let reread: StringEntry =
            serde_json::from_value(serde_json::to_value(old).unwrap()).unwrap();
        assert_eq!(reread.length, None);
        assert_eq!(reread.text, "hello");
    }

    #[test]
    fn embedded_project_round_trip_and_private_extraction_lifetime() {
        let directory = tempfile::tempdir().unwrap();
        let (data, protection) = sample(directory.path());
        let path = directory.path().join("portable.grproj");
        data.save(&path, &protection, true).unwrap();
        assert!(fs::read(&path).unwrap().starts_with(b"SQLite format 3\0"));
        let loaded = ProjectData::load(&path).unwrap();
        assert_eq!(
            loaded.data.session.annotations[&0x1000].comment,
            "saved note"
        );
        assert_eq!(loaded.data.decompiled, data.decompiled);
        assert_eq!(loaded.data.mappings.len(), 1);
        assert_eq!(loaded.data.mappings[0].addresses, vec![0x1000]);
        assert_eq!(loaded.data.selected_address, Some(0x1000));
        assert!(loaded.cache_compatible);
        assert!(loaded.data.info.source_identity.is_none());
        let extracted = loaded.binary.as_ref().unwrap().path().to_owned();
        assert_eq!(fs::read(&extracted).unwrap(), b"example binary");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&extracted).unwrap().permissions().mode() & 0o777,
                0o400
            );
        }
        let lease = loaded.binary.clone();
        drop(loaded);
        assert!(extracted.exists());
        drop(lease);
        assert!(!extracted.exists());
    }

    #[test]
    fn multi_chunk_snapshot_is_exact_and_late_mismatches_never_replace_a_project() {
        let directory = tempfile::tempdir().unwrap();
        let (mut data, original) = sample(directory.path());
        let input = original.path().to_owned();
        drop(original);
        let mut bytes: Vec<_> = (0..LARGE_EMBEDDED_IMAGE + 17)
            .map(|n| (n % 251) as u8)
            .collect();
        fs::write(&input, &bytes).unwrap();
        data.info.source_identity = FileIdentity::from_file(&File::open(&input).unwrap());
        data.info.file_len = bytes.len() as u64;
        data.info.sha256 = format!("{:x}", Sha256::digest(&bytes));
        data.session.binary_sha256.clone_from(&data.info.sha256);
        let protection = BinaryProtection::open(&input)
            .unwrap()
            .bind_snapshot(&data.info)
            .unwrap();
        let path = directory.path().join("existing.grproj");
        data.save(&path, &protection, true).unwrap();
        let reopened = ProjectData::load(&path).unwrap();
        assert!(fs::read(reopened.binary.unwrap().path()).unwrap() == bytes);
        assert!(protection.verified_snapshot().unwrap() == bytes);
        protection.verify_current_snapshot().unwrap();
        protection.verify_sha256(&data.info.sha256).unwrap();
        let saved = fs::read(&path).unwrap();

        // Simulate a bad worker binding without modifying a protected Windows file.
        *bytes.last_mut().unwrap() ^= 1;
        data.info.sha256 = format!("{:x}", Sha256::digest(&bytes));
        data.session.binary_sha256.clone_from(&data.info.sha256);
        let mismatch = protection.bind_snapshot(&data.info).unwrap();
        for embedded in [true, false] {
            let error = data.save(&path, &mismatch, embedded).unwrap_err();
            assert!(error.contains("changed after analysis"), "{error}");
            assert!(fs::read(&path).unwrap() == saved);
            assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);
        }
        assert!(mismatch.verify_current_snapshot().is_err());
        assert!(mismatch.verified_snapshot().is_err());
        assert!(mismatch.verify_sha256(&data.info.sha256).is_err());
    }

    #[test]
    fn external_project_requires_explicit_matching_source_and_does_not_open_hint() {
        let directory = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample(directory.path());
        data.info.path = "\\\\server\\share\\untrusted.exe".into();
        let path = directory.path().join("external.grproj");
        data.save(&path, &protection, false).unwrap();
        let loaded = ProjectData::load(&path).unwrap();
        assert!(loaded.binary.is_none());
        assert_eq!(loaded.source_hint, data.info.path);
        protection.verify_sha256(&loaded.data.info.sha256).unwrap();
        let other = directory.path().join("other");
        fs::write(&other, b"different binary").unwrap();
        assert!(
            BinaryProtection::open(&other)
                .unwrap()
                .verify_sha256(&loaded.data.info.sha256)
                .unwrap_err()
                .contains("mismatch")
        );
    }

    #[test]
    fn changed_input_and_binary_alias_destinations_are_rejected_without_data_loss() {
        let directory = tempfile::tempdir().unwrap();
        let (data, protection) = sample(directory.path());
        let original = fs::read(protection.path()).unwrap();
        assert!(data.save(protection.path(), &protection, true).is_err());
        let alias = directory.path().join("alias.grproj");
        fs::hard_link(protection.path(), &alias).unwrap();
        assert!(data.save(&alias, &protection, true).is_err());
        assert_eq!(fs::read(&alias).unwrap(), original);
        let project = directory.path().join("safe.grproj");
        data.save(&project, &protection, true).unwrap();
        let saved = fs::read(&project).unwrap();
        #[cfg(windows)]
        assert!(fs::write(protection.path(), b"mutated binary").is_err());
        #[cfg(not(windows))]
        {
            fs::write(protection.path(), b"mutated binary").unwrap();
            assert!(
                data.save(&project, &protection, true)
                    .unwrap_err()
                    .contains("changed")
            );
        }
        assert_eq!(fs::read(&project).unwrap(), saved);
    }

    fn discovered(data: &ProjectData) -> DiscoverySnapshot {
        use crate::discovery::Discovery;
        use crate::model::{CallAnalysis, CallReference, DiscoveryBatch, DiscoveryOutcome};
        let mut state = Discovery::new(Some(0x1000), [0x1000], false);
        let Some(crate::model::Request::DiscoverBatch { binding, .. }) = state.begin(1, 1, 0)
        else {
            panic!()
        };
        let batch = DiscoveryBatch {
            binding,
            inventory: crate::model::InventoryChange::Replace {
                revision: 1,
                functions: data.info.functions.clone(),
            },
            truncated: false,
            patterns: None,
            outcomes: vec![DiscoveryOutcome {
                address: 0x1000,
                status: crate::model::DiscoveryStatus::Done,
            }],
            analysis: CallAnalysis {
                references: vec![CallReference {
                    caller: 0x1000,
                    address: 0x1004,
                    target: 0x1008,
                }],
                addresses: Some(Box::new(crate::model::AddressAnalysis {
                    references: vec![crate::model::AddressReference {
                        function: 0x1000,
                        address: 0x1000,
                        target: 0x1008,
                        provenance: crate::model::DataProvenance::InstructionLocal,
                    }],
                    candidates_examined: 1,
                    ..Default::default()
                })),
                functions_examined: 1,
                decode_attempts: 3,
                ..Default::default()
            },
            pointers: None,
            admissions: Vec::new(),
            recovery_records: 0,
        };
        crate::discovery::commit_replacement(&mut state, &data.info, &batch).unwrap();
        state.save()
    }

    #[test]
    fn pre_semantic_version_2_project_retains_notes_and_refreshes_old_caches() {
        let directory = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample(directory.path());
        data.discovery = Some(Arc::new(discovered(&data)));
        let path = directory.path().join("legacy.grproj");
        data.save(&path, &protection, true).unwrap();
        let db = Connection::open(&path).unwrap();
        let bytes = read_blob(&db, "body", MAX_BODY).unwrap().unwrap();
        let mut body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        body.as_object_mut().unwrap().remove("semantics");
        body["engine"] = "ghidra-rust-project-v1-mapping-v1-pe-v1-aarch64-v1-calls-v1-arm64pe-v1-inventory-v2-elfcrt-v1-switch-v1-noreturn-v1:268c3a406d8d964bc00ae2ead4d3e1e1373aaa27".into();
        db.execute(
            "UPDATE project_data SET value=?1 WHERE key='body'",
            [serde_json::to_vec(&body).unwrap()],
        )
        .unwrap();
        let mut notes = serde_json::to_value(&data.session).unwrap();
        notes.as_object_mut().unwrap().remove("local_renames");
        db.execute(
            "UPDATE project_data SET value=?1 WHERE key='annotations'",
            [serde_json::to_vec(&notes).unwrap()],
        )
        .unwrap();
        db.execute_batch("DELETE FROM project_data WHERE key='functions'; PRAGMA user_version=2")
            .unwrap();
        drop(db);
        let reopened = ProjectData::load(&path).unwrap();
        assert!(!reopened.cache_compatible);
        assert_eq!(
            serde_json::to_value(&reopened.data.session.annotations).unwrap(),
            serde_json::to_value(&data.session.annotations).unwrap()
        );
        assert!(reopened.data.view.is_none() && reopened.data.discovery.is_none());
        assert!(reopened.data.decompiled.is_none());
        assert!(reopened.data.semantics.tokens.is_empty());
        assert!(reopened.data.session.local_renames.is_empty());
        assert!(reopened.binary.is_some());
    }

    #[test]
    fn earlier_riscv_projects_refresh_address_evidence_without_losing_manual_work() {
        let dir = tempfile::tempdir().unwrap();
        for arch in [crate::architecture::RV32, crate::architecture::RV64] {
            let (mut data, protection) = sample(dir.path());
            data.info.architecture = arch.into();
            data.discovery = Some(Arc::new(discovered(&data)));
            let path = dir.path().join("legacy-riscv.grproj");
            data.save(&path, &protection, false).unwrap();
            let current = ProjectData::load(&path).unwrap();
            assert!(current.data.discovery.is_some() && current.cache_compatible);
            let db = Connection::open(&path).unwrap();
            rewrite_json(&db, "body", |v| v["engine"] = ENGINE_FINGERPRINT.into());
            drop(db);
            let older = ProjectData::load(&path).unwrap();
            assert!(older.data.discovery.is_none() && older.cache_compatible);
            assert_eq!(older.data.decompiled, data.decompiled);
            assert_eq!(
                older.data.session.annotations[&0x1000].comment,
                "saved note"
            );
        }
    }

    #[test]
    fn saved_discovery_round_trips_and_version_1_projects_still_open() {
        let directory = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample(directory.path());
        let saved = discovered(&data);
        assert_eq!(
            (saved.done.as_slice(), saved.pending.as_slice()),
            (&[0x1000][..], &[0x1008][..])
        );
        data.discovery = Some(Arc::new(saved));
        let path = directory.path().join("discovered.grproj");
        data.save(&path, &protection, true).unwrap();
        let loaded = ProjectData::load(&path).unwrap().data.discovery.unwrap();
        assert_eq!(
            loaded.report.references,
            data.discovery.as_ref().unwrap().report.references
        );
        assert_eq!(loaded.pending, [0x1008]);
        assert_eq!(
            loaded.report.addresses.as_ref().unwrap().references,
            data.discovery
                .as_ref()
                .unwrap()
                .report
                .addresses
                .as_ref()
                .unwrap()
                .references
        );

        // A different discovery format drops only discovery, including the
        // previous release's format, which carries no address evidence.
        for fingerprint in [
            "discovery-v0",
            "discovery-v1-calls-v1-data-v1-switch-v1-patterns-v2-noreturn-v1-pointers-v1-addresses-v1",
            "discovery-v1-calls-v1-data-v1-switch-v1-patterns-v2-noreturn-v1-pointers-v1",
        ] {
            let mut other = (**data.discovery.as_ref().unwrap()).clone();
            other.fingerprint = fingerprint.into();
            other.report.addresses = None;
            let mut older = data.clone();
            older.discovery = Some(Arc::new(other));
            older.save(&path, &protection, true).unwrap();
            let reopened = ProjectData::load(&path).unwrap();
            assert!(reopened.data.discovery.is_none() && reopened.cache_compatible);
            assert_eq!(
                reopened.data.session.annotations[&0x1000].comment,
                "saved note"
            );
        }

        // Version 2 metadata predates semantic tokens; no text fallback is inferred.
        data.save(&path, &protection, true).unwrap();
        let db = Connection::open(&path).unwrap();
        let bytes = read_blob(&db, "body", MAX_BODY).unwrap().unwrap();
        let mut legacy: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        legacy.as_object_mut().unwrap().remove("semantics");
        db.execute(
            "UPDATE project_data SET value=?1 WHERE key='body'",
            [serde_json::to_vec(&legacy).unwrap()],
        )
        .unwrap();
        db.execute_batch("DELETE FROM project_data WHERE key='functions'; PRAGMA user_version=2")
            .unwrap();
        drop(db);
        let reopened = ProjectData::load(&path).unwrap();
        assert!(reopened.data.discovery.is_none());
        assert!(reopened.data.semantics.tokens.is_empty());

        // Existing version 1 files open without discovery.
        let db = Connection::open(&path).unwrap();
        db.execute_batch("DELETE FROM project_data WHERE key='functions'; PRAGMA user_version=1; DELETE FROM project_data WHERE key='discovery'")
            .unwrap();
        drop(db);
        let reopened = ProjectData::load(&path).unwrap();
        assert!(reopened.data.discovery.is_none() && reopened.data.view.is_none());

        // Forged evidence is rejected on save and when written directly.
        let mut forged = (**data.discovery.as_ref().unwrap()).clone();
        forged.report.partial = false;
        let mut hostile = data.clone();
        hostile.discovery = Some(Arc::new(forged.clone()));
        assert!(hostile.save(&path, &protection, true).is_err());
        data.save(&path, &protection, true).unwrap();
        let db = Connection::open(&path).unwrap();
        db.execute(
            "UPDATE project_data SET value=?1 WHERE key='discovery'",
            [serde_json::to_vec(&forged).unwrap()],
        )
        .unwrap();
        drop(db);
        assert!(
            ProjectData::load(&path)
                .unwrap_err()
                .contains("complete coverage")
        );
    }

    #[test]
    fn decompiler_evidence_roundtrips_and_rejects_stale_or_forged_sites() {
        use crate::semantic::{AccessKind, IntegerToken, LocalVariable, RecoveryFact};
        let directory = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample(directory.path());
        data.semantics.locals.push(LocalVariable {
            identity: typed_local(),
            name: "reading".into(),
            signature_parameter: None,
        });
        data.semantics.integers.push(IntegerToken {
            start: 24,
            end: 25,
            bytes: 4,
            value: 0,
        });
        let base = RecoveryFact {
            local: 0,
            kind: AccessKind::FieldRead,
            offset: 0,
            bytes: 1,
            pc: 0x1000,
        };
        data.semantics.recovery.extend([
            base,
            RecoveryFact {
                offset: 4,
                bytes: 4,
                pc: 0x1004,
                ..base
            },
        ]);
        let path = directory.path().join("evidence.grproj");
        data.save(&path, &protection, true).unwrap();
        let restored = ProjectData::load(&path).unwrap();
        assert!(restored.cache_compatible);
        assert_eq!(restored.data.semantics, data.semantics);

        let check = |architecture: &str, pc: u64| {
            let mut code = data.semantics.clone();
            code.recovery[1].pc = pc;
            code.validate_in_image(
                data.decompiled.as_deref().unwrap(),
                0x1000,
                &data.info.sections,
                Some(architecture),
            )
        };
        check("AArch64", 0x1004).unwrap();
        assert!(check("AArch64", 0x1005).is_err()); // unaligned
        assert!(check("AArch64", 0x100c).is_err()); // incomplete instruction
        assert!(check("x86", 0x1004).is_err()); // incompatible pointer width
        for change in [
            ("recovery", "pc", 0x2000),
            ("recovery", "local", 1),
            ("recovery", "bytes", 8),
            ("integers", "value", 1),
            ("integers", "end", 26),
        ] {
            data.save(&path, &protection, true).unwrap();
            let db = Connection::open(&path).unwrap();
            rewrite_json(&db, "body", |v| {
                v["semantics"][change.0][0][change.1] = change.2.into();
            });
            drop(db);
            assert!(ProjectData::load(&path).is_err(), "{change:?}");
        }
    }

    #[test]
    fn indirect_navigation_roundtrips_but_cannot_introduce_code_or_conflicting_edges() {
        use crate::model::{BasicBlock, CallSite, IndirectTarget, Instruction, NoReturnEvidence};
        let directory = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample(directory.path());
        data.info.functions.push(FunctionInfo {
            address: 0x1008,
            name: "destination".into(),
        });
        let view = data.view.as_mut().unwrap();
        view.blocks.push(BasicBlock {
            address: 0x1000,
            instructions: vec![Instruction {
                address: 0x1000,
                bytes: vec![0xff, 0xd0],
                mnemonic: "CALL".into(),
                operands: "RAX".into(),
            }],
        });
        view.calls.push(CallSite {
            address: 0x1000,
            target: None,
            no_return: None,
            inferred: Some(IndirectTarget {
                target: 0x1008,
                pointer_slot: None,
            }),
        });
        let path = directory.path().join("indirect.grproj");
        data.save(&path, &protection, true).unwrap();
        let view = ProjectData::load(&path).unwrap().data.view.unwrap();
        assert_eq!(view.calls[0].navigation_target(), Some(0x1008));
        assert!(view.calls[0].target.is_none());
        let ranges = MappedRanges::new(&data.info.sections).unwrap();
        let invalid = |edit: fn(&mut CallSite)| {
            let mut bad = view.clone();
            edit(&mut bad.calls[0]);
            assert!(validate_view(&bad, &ranges, &data.info).is_err());
        };
        invalid(|call| call.address = 0x1001);
        invalid(|call| call.no_return = Some(NoReturnEvidence::NamedTarget));
        invalid(|call| call.target = Some(0x1008));
        invalid(|call| call.inferred.as_mut().unwrap().target = 0x1007);
        invalid(|call| call.inferred.as_mut().unwrap().pointer_slot = Some(0x1008));
        let mut duplicate = view.clone();
        duplicate.calls.push(view.calls[0].clone());
        assert!(validate_view(&duplicate, &ranges, &data.info).is_err());
    }

    #[test]
    fn no_return_evidence_roundtrips_and_rejects_inconsistent_graphs() {
        use crate::model::{CallSite, NoReturnEvidence};
        let directory = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample(directory.path());
        let view = data.view.as_mut().unwrap();
        view.blocks = vec![crate::model::BasicBlock {
            address: 0x1000,
            instructions: vec![crate::model::Instruction {
                address: 0x1000,
                bytes: vec![0xe8, 3, 0, 0, 0],
                mnemonic: "CALL".into(),
                operands: "0x1008".into(),
            }],
        }];
        view.edges.clear();
        view.calls = vec![CallSite {
            inferred: None,
            address: 0x1000,
            target: Some(0x1008),
            no_return: Some(NoReturnEvidence::NamedTarget),
        }];
        let path = directory.path().join("noreturn.grproj");
        data.save(&path, &protection, true).unwrap();
        let loaded = ProjectData::load(&path).unwrap();
        assert_eq!(
            loaded.data.view.unwrap().calls[0].no_return,
            Some(NoReturnEvidence::NamedTarget)
        );
        // An exception path can leave a throwing call even if normal return
        // is impossible. It must belong to this exact site and local block.
        let mut throwing = data.clone();
        let graph = throwing.view.as_mut().unwrap();
        graph.blocks.push(crate::model::BasicBlock {
            address: 0x1005,
            instructions: vec![crate::model::Instruction {
                address: 0x1005,
                bytes: vec![0xc3],
                mnemonic: "RET".into(),
                operands: String::new(),
            }],
        });
        let exception = crate::model::Edge {
            source: 0x1000,
            target: Some(0x1005),
            kind: EdgeKind::Branch,
            evidence: Some(EdgeEvidence::ExceptionLandingPad { call: 0x1000 }),
        };
        graph.edges.push(exception.clone());
        let mut record = serde_json::to_value(&exception).unwrap();
        assert_eq!(record["exception_call"], 0x1000);
        assert!(record.get("evidence").is_none());
        record["evidence"] = serde_json::json!("EngineJumpTable");
        assert!(serde_json::from_value::<crate::model::Edge>(record).is_err());
        throwing.save(&path, &protection, true).unwrap();
        assert_eq!(
            ProjectData::load(&path).unwrap().data.view.unwrap().edges[0].evidence,
            exception.evidence
        );
        for (format, source, target, kind, pc) in [
            ("PE", 0x1000, Some(0x1005), EdgeKind::Branch, 0x1000),
            ("ELF", 0x1005, Some(0x1005), EdgeKind::Branch, 0x1000),
            ("ELF", 0x1000, None, EdgeKind::Branch, 0x1000),
            ("ELF", 0x1000, Some(0x1006), EdgeKind::Branch, 0x1000),
            ("ELF", 0x1000, Some(0x1005), EdgeKind::True, 0x1000),
            ("ELF", 0x1000, Some(0x1005), EdgeKind::Branch, 0x1001),
        ] {
            let mut forged = throwing.clone();
            forged.info.format = format.into();
            forged.view.as_mut().unwrap().edges[0] = crate::model::Edge {
                source,
                target,
                kind,
                evidence: Some(EdgeEvidence::ExceptionLandingPad { call: pc }),
            };
            assert!(forged.validate().is_err());
        }
        throwing.view.as_mut().unwrap().edges.push(exception);
        assert!(throwing.validate().is_err());
        let mut inferred = data.clone();
        let evidence = NoReturnEvidence::InferredWrapper { callee: 0x100d };
        inferred.view.as_mut().unwrap().calls[0].no_return = Some(evidence);
        inferred.save(&path, &protection, true).unwrap();
        assert_eq!(
            ProjectData::load(&path).unwrap().data.view.unwrap().calls[0].no_return,
            Some(evidence)
        );
        for (format, wrapper, callee) in [
            ("PE", Some(0x1008), 0x100d),
            ("ELF", None, 0x100d),
            ("ELF", Some(0x1008), 0x1008),
            ("ELF", Some(0x1008), 0x100e),
            ("ELF", Some(u64::MAX), 0x100d),
        ] {
            let mut forged = inferred.clone();
            forged.info.format = format.into();
            let call = &mut forged.view.as_mut().unwrap().calls[0];
            call.target = wrapper;
            call.no_return = Some(NoReturnEvidence::InferredWrapper { callee });
            assert!(forged.validate().is_err());
        }
        let legacy: CallSite = serde_json::from_str(r#"{"address":4096,"target":4104}"#).unwrap();
        assert_eq!(legacy.no_return, None);
        let mut invalid = data.clone();
        invalid
            .view
            .as_mut()
            .unwrap()
            .calls
            .push(data.view.as_ref().unwrap().calls[0].clone());
        assert!(invalid.validate().is_err());
        let mut invalid = data.clone();
        invalid.view.as_mut().unwrap().calls[0].address = 0x1001;
        assert!(invalid.validate().is_err());
        let mut invalid = data.clone();
        invalid
            .view
            .as_mut()
            .unwrap()
            .edges
            .push(crate::model::Edge {
                source: 0x1000,
                target: Some(0x1008),
                kind: EdgeKind::Branch,
                evidence: None,
            });
        assert!(invalid.validate().is_err());
        for (slot, valid) in [(0x1006, true), (0x1007, false), (u64::MAX, false)] {
            let mut data = data.clone();
            let call = &mut data.view.as_mut().unwrap().calls[0];
            call.target = None;
            call.no_return = Some(NoReturnEvidence::ImportSlot { slot });
            assert_eq!(data.validate().is_ok(), valid, "slot {slot:#x}");
        }
        let mut invalid = data.clone();
        invalid.info.sections[0].executable = false;
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn project_records_preserve_empty_and_multi_page_blobs_with_nonsequential_rowids() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let value: Vec<_> = (0..=255u8).cycle().take(256 * 1024 + 3).collect();
        db.execute(
            "INSERT INTO project_data(rowid,key,value) VALUES (-7,'body',?1),(131071,'decompiled',X'')",
            [&value],
        )
        .unwrap();
        assert_eq!(read_blob(&db, "discovery", 0).unwrap(), None);
        assert_eq!(read_blob(&db, "decompiled", 0).unwrap(), Some(Vec::new()));
        assert!(read_blob(&db, "body", value.len() - 1).is_err());
        assert_eq!(read_blob(&db, "body", value.len()).unwrap(), Some(value));
    }

    #[test]
    fn rejects_hostile_schema_versions_types_and_tampered_embedded_bytes() {
        let directory = tempfile::tempdir().unwrap();
        let (data, protection) = sample(directory.path());
        let path = directory.path().join("test.grproj");
        for mutation in [
            "PRAGMA user_version=0",
            "PRAGMA user_version=9",
            "PRAGMA user_version=10",
            // Version 1 never had discovery records.
            "DELETE FROM project_data WHERE key='functions'; PRAGMA user_version=1; INSERT INTO project_data VALUES ('discovery',x'7b7d')",
            "INSERT INTO project_data VALUES ('discovery',x'7b7d')",
            "INSERT INTO project_data VALUES ('discovery','{}')",
            // Metadata and discovery share one 48 MiB budget.
            "INSERT INTO project_data VALUES ('discovery',zeroblob(50331000))",
            "UPDATE project_data SET key=zeroblob(1048576) WHERE key='binary'",
            "UPDATE project_data SET key=printf('%1048576s','x') WHERE key='binary'",
            "PRAGMA application_id=0",
            "CREATE VIEW extra AS SELECT * FROM project_data",
            "UPDATE project_data SET value='not a blob' WHERE key='body'",
            "UPDATE project_data SET value=x'00' WHERE key='binary'",
            "INSERT INTO project_data VALUES ('unsupported',x'00')",
            "INSERT INTO project_data SELECT key,value FROM project_data WHERE key='body'",
            "CREATE TRIGGER bad AFTER UPDATE ON project_data BEGIN DELETE FROM project_data; END",
            "UPDATE project_data SET value=zeroblob(2097153) WHERE key='decompiled'",
        ] {
            data.save(&path, &protection, true).unwrap();
            let db = Connection::open(&path).unwrap();
            db.execute_batch(mutation).unwrap();
            drop(db);
            assert!(ProjectData::load(&path).is_err(), "accepted {mutation}");
        }
        fs::write(&path, b"not a database").unwrap();
        assert!(ProjectData::load(&path).is_err());
        assert!(
            ProjectData::load(directory.path())
                .unwrap_err()
                .contains("regular")
        );
    }

    #[test]
    fn embedded_reopen_cannot_overwrite_original_path_or_matching_alias() {
        let directory = tempfile::tempdir().unwrap();
        let (data, protection) = sample(directory.path());
        let project = directory.path().join("saved.grproj");
        data.save(&project, &protection, true).unwrap();
        let loaded = ProjectData::load(&project).unwrap();
        let alias = directory.path().join("original-copy");
        fs::copy(protection.path(), &alias).unwrap();
        assert!(
            protect_binary_destination(&alias, &loaded.data.info)
                .unwrap_err()
                .contains("original input binary")
        );
        assert!(
            protect_binary_destination(protection.path(), &loaded.data.info)
                .unwrap_err()
                .contains("pathname")
        );
        assert_eq!(fs::read(&alias).unwrap(), b"example binary");
    }

    #[test]
    fn live_exits_into_unmapped_gaps_are_saved_as_unresolved() {
        use crate::model::{BasicBlock, CallSite, Edge, EdgeKind, Instruction};
        let directory = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample(directory.path());
        let view = data.view.as_mut().unwrap();
        view.blocks = vec![BasicBlock {
            address: 0x1000,
            instructions: vec![Instruction {
                address: 0x1000,
                bytes: vec![0xe8, 0, 0, 0, 0],
                mnemonic: "CALL".into(),
                operands: "0x9000".into(),
            }],
        }];
        // The section ends at 0x100e: a fallthrough past it and a call outside
        // every section are live-only targets.
        view.edges = vec![
            Edge {
                source: 0x1000,
                target: Some(0x100e),
                kind: EdgeKind::Branch,
                evidence: None,
            },
            Edge {
                source: 0x1000,
                target: Some(0x1005),
                kind: EdgeKind::True,
                evidence: None,
            },
        ];
        view.calls = vec![
            CallSite {
                inferred: None,
                address: 0x1000,
                target: Some(0x9000),
                no_return: None,
            },
            CallSite {
                inferred: None,
                address: 0x1000,
                target: Some(0x1008),
                no_return: None,
            },
        ];
        let project = directory.path().join("gaps.grproj");
        assert!(
            data.save(&project, &protection, true)
                .unwrap_err()
                .contains("unmapped")
        );
        let live = data.view.take().unwrap();
        data.view = Some(persistable_view(&live, &data.info.sections));
        data.save(&project, &protection, true).unwrap();
        let view = ProjectData::load(&project).unwrap().data.view.unwrap();
        let edges: Vec<_> = view
            .edges
            .iter()
            .map(|edge| (edge.target, edge.kind))
            .collect();
        assert_eq!(
            edges,
            [(None, EdgeKind::Branch), (Some(0x1005), EdgeKind::True)]
        );
        let calls: Vec<_> = view.calls.iter().map(|call| call.target).collect();
        assert_eq!(calls, [None, Some(0x1008)]);
    }

    #[test]
    fn forged_ranges_graph_duplicates_and_metadata_mismatch_are_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let (original, _) = sample(directory.path());
        let mut data = original.clone();
        data.info.sections[0].file_size += 1;
        assert!(data.validate_against(&original.info).is_err());
        let mut data = original.clone();
        data.selected_address = Some(0x9000);
        assert!(data.validate().unwrap_err().contains("unmapped"));
        let mut data = original.clone();
        data.info.functions[0].address = 0x9000;
        assert!(data.validate().unwrap_err().contains("unmapped"));
        let mut data = original.clone();
        data.view.as_mut().unwrap().blocks = vec![
            crate::model::BasicBlock {
                address: 0x1000,
                instructions: vec![]
            };
            2
        ];
        assert!(data.validate().unwrap_err().contains("duplicate"));
        let mut data = original.clone();
        data.view.as_mut().unwrap().edges.push(crate::model::Edge {
            source: 0x1000,
            target: None,
            kind: crate::model::EdgeKind::Unknown,
            evidence: None,
        });
        assert!(data.validate().unwrap_err().contains("not a basic block"));
        // Switch evidence must name aligned executable file-backed code. The
        // same validator handles untrusted worker replies and cached projects.
        let switch = |target, kind| {
            let mut data = original.clone();
            data.info.architecture = "AArch64".into();
            data.info.file_len = 18;
            data.info.sections[0].size = 0x20;
            data.info.sections.push(SectionInfo {
                arm_mode: None,
                name: ".data".into(),
                address: 0x2000,
                size: 8,
                file_offset: 14,
                file_size: 4,
                executable: false,
            });
            let view = data.view.as_mut().unwrap();
            view.blocks.push(crate::model::BasicBlock {
                address: 0x1000,
                instructions: vec![],
            });
            view.edges.push(crate::model::Edge {
                source: 0x1000,
                target,
                kind,
                evidence: Some(crate::model::EdgeEvidence::EngineJumpTable),
            });
            let ranges = MappedRanges::new(&data.info.sections).unwrap();
            let reply = validate_view(view, &ranges, &data.info);
            (reply, data.validate())
        };
        for (target, kind, error) in [
            (None, EdgeKind::Branch, "lacks a branch destination"),
            (Some(0x1000), EdgeKind::True, "lacks a branch destination"),
            (Some(0x9000), EdgeKind::Branch, "executable file-backed"),
            (Some(0x1001), EdgeKind::Branch, "aligned executable"),
            (Some(0x2000), EdgeKind::Branch, "executable file-backed"),
            (Some(0x1010), EdgeKind::Branch, "executable file-backed"),
        ] {
            let (reply, cached) = switch(target, kind);
            assert!(reply.unwrap_err().contains(error));
            assert!(cached.unwrap_err().contains(error));
        }
        let (reply, cached) = switch(Some(0x1000), EdgeKind::Branch);
        reply.unwrap();
        cached.unwrap();
        // Ordinary cached control-flow targets retain the longstanding mapped
        // rule; only engine jump-table evidence receives the stronger check.
        for target in [0x1001, 0x1010, 0x2000] {
            let mut ordinary = original.clone();
            ordinary.info.architecture = "AArch64".into();
            ordinary.info.file_len = 18;
            ordinary.info.sections[0].size = 0x20;
            ordinary.info.sections.push(SectionInfo {
                arm_mode: None,
                name: ".data".into(),
                address: 0x2000,
                size: 8,
                file_offset: 14,
                file_size: 4,
                executable: false,
            });
            ordinary
                .view
                .as_mut()
                .unwrap()
                .blocks
                .push(crate::model::BasicBlock {
                    address: 0x1000,
                    instructions: vec![],
                });
            ordinary
                .view
                .as_mut()
                .unwrap()
                .edges
                .push(crate::model::Edge {
                    source: 0x1000,
                    target: Some(target),
                    kind: EdgeKind::Branch,
                    evidence: None,
                });
            ordinary.validate().unwrap();
        }
        // Graphs saved before switch recovery carry no evidence field.
        let legacy: crate::model::Edge =
            serde_json::from_str(r#"{"source":4096,"target":4101,"kind":"Branch"}"#).unwrap();
        assert_eq!(legacy.evidence, None);
        let mut data = original.clone();
        data.view
            .as_mut()
            .unwrap()
            .calls
            .push(crate::model::CallSite {
                inferred: None,
                address: 0x1000,
                target: Some(0x9000),
                no_return: None,
            });
        assert!(data.validate().unwrap_err().contains("unmapped"));
        let mut data = original.clone();
        data.crypto.push(CryptoMatch {
            address: 0x100d,
            algorithm: "test".into(),
            signature: "test".into(),
            length: 2,
        });
        assert!(data.validate().unwrap_err().contains("unmapped"));
        let mut data = original.clone();
        data.info.warnings.push("a".repeat(4097));
        assert!(data.validate().unwrap_err().contains("Warning text"));
    }

    #[test]
    fn incompatible_engine_discards_cached_analysis_but_keeps_annotations() {
        let directory = tempfile::tempdir().unwrap();
        let (data, protection) = sample(directory.path());
        let path = directory.path().join("old.grproj");
        data.save(&path, &protection, false).unwrap();
        let db = Connection::open(&path).unwrap();
        let bytes = read_blob(&db, "body", MAX_BODY).unwrap().unwrap();
        let mut body: Body = serde_json::from_slice(&bytes).unwrap();
        body.engine =
            "ghidra-rust-project-v1-mapping-v1-pe-v1:268c3a406d8d964bc00ae2ead4d3e1e1373aaa27"
                .into();
        db.execute(
            "UPDATE project_data SET value=?1 WHERE key='body'",
            [encode(&body, MAX_BODY).unwrap()],
        )
        .unwrap();
        drop(db);
        let loaded = ProjectData::load(&path).unwrap();
        assert!(!loaded.cache_compatible);
        assert!(loaded.data.view.is_none());
        assert!(loaded.data.decompiled.is_none());
        assert_eq!(loaded.data.session.annotations[&0x1000].label, "entry");
    }

    #[test]
    fn excess_collections_fail_while_deserializing_and_sections_must_be_ordered() {
        let directory = tempfile::tempdir().unwrap();
        let (data, protection) = sample(directory.path());
        let path = directory.path().join("warnings.grproj");
        data.save(&path, &protection, false).unwrap();
        let db = Connection::open(&path).unwrap();
        let bytes = read_blob(&db, "body", MAX_BODY).unwrap().unwrap();
        let mut body: Body = serde_json::from_slice(&bytes).unwrap();
        body.info.warnings = vec![String::new(); MAX_WARNINGS + 1];
        db.execute(
            "UPDATE project_data SET value=?1 WHERE key='body'",
            [encode(&body, MAX_BODY).unwrap()],
        )
        .unwrap();
        drop(db);
        let error = ProjectData::load(&path).unwrap_err();
        assert!(error.contains("128-element limit"), "{error}");

        let mut unordered = data.clone();
        unordered.info.sections = vec![
            SectionInfo {
                arm_mode: None,
                name: ".b".into(),
                address: 0x1008,
                size: 8,
                file_offset: 0,
                file_size: 0,
                executable: false,
            },
            unordered.info.sections[0].clone(),
        ];
        assert!(unordered.validate().unwrap_err().contains("unordered"));

        // Legacy projects keep their larger per-name bound.
        let mut legacy = data;
        legacy.info.functions[0].name = "n".repeat(4096);
        legacy.validate().unwrap();
        legacy.info.functions[0].name.push('n');
        assert!(legacy.validate().is_err());
    }

    #[test]
    fn bounded_records_and_collection_preflight_preserve_previous_project() {
        let directory = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample(directory.path());
        let path = directory.path().join("bounded.grproj");
        data.save(&path, &protection, true).unwrap();
        let original = fs::read(&path).unwrap();
        data.decompiled = Some("a".repeat(MAX_DECOMPILED_BYTES + 1));
        assert!(data.save(&path, &protection, true).is_err());
        assert_eq!(fs::read(&path).unwrap(), original);
        assert!(
            check_json_budget(format!("[{}]", vec!["0"; MAX_JSON_NODES + 1].join(",")).as_bytes())
                .unwrap_err()
                .contains("budget")
        );
        let oversized = directory.path().join("large.grproj");
        File::create(&oversized)
            .unwrap()
            .set_len(MAX_PROJECT + 1)
            .unwrap();
        assert!(
            ProjectData::load(&oversized)
                .unwrap_err()
                .contains("size limit")
        );
    }

    #[test]
    fn aarch64_instruction_and_annotation_keys_require_alignment() {
        let directory = tempfile::tempdir().unwrap();
        let (mut data, _) = sample(directory.path());
        data.info.architecture = "AArch64".into();
        data.decompiled = None;
        data.mappings.clear();
        data.view.as_mut().unwrap().blocks = vec![crate::model::BasicBlock {
            address: 0x1000,
            instructions: [0x1000, 0x1002]
                .into_iter()
                .map(|address| crate::model::Instruction {
                    address,
                    bytes: vec![0; 4],
                    mnemonic: "nop".into(),
                    operands: String::new(),
                })
                .collect(),
        }];
        assert!(data.validate().unwrap_err().contains("Code entry 0x1002"));
        data.view.as_mut().unwrap().blocks[0].instructions[1].address = 0x1004;
        data.validate().unwrap();
        data.session.signatures = vec![signature(0x1002)];
        data.session.upgrade_version();
        assert!(data.validate().unwrap_err().contains("Signature function"));
        assert!(
            data.session
                .validate_ranges(&data.info.sections, "AArch64")
                .is_err()
        );
        data.session.signatures[0].function = 0x1004;
        data.validate().unwrap();
        data.session
            .validate_ranges(&data.info.sections, "AArch64")
            .unwrap();
        data.session.local_renames.push(
            serde_json::from_value(serde_json::json!({
            "identity": {"function": 0x1002, "engine": crate::semantic::LOCAL_FINGERPRINT,
                "storage": "stack", "offset": 0, "size": 4, "verification": "a".repeat(64)},
            "name": "saved_local" }))
            .unwrap(),
        );
        data.session.upgrade_version();
        assert!(
            data.validate()
                .unwrap_err()
                .contains("Local rename function")
        );
        assert!(
            data.session
                .validate_ranges(&data.info.sections, "AArch64")
                .is_err()
        );
    }

    #[test]
    fn macho_legacy_reply_rejects_reordered_out_of_bounds_or_noncode_additions() {
        let directory = tempfile::tempdir().unwrap();
        let (mut data, _) = sample(directory.path());
        data.info.format = "Mach-O".into();
        let legacy = crate::model::MachoLegacySections {
            indices: vec![0],
            entry: data.info.entry,
        };
        let mut stub = data.info.sections[0].clone();
        stub.name = "__stubs".into();
        stub.address = 0x2000;
        data.info.sections.push(stub);
        validate_macho_legacy(&data.info, &legacy).unwrap();
        data.info.sections[1].executable = false;
        assert!(
            validate_macho_legacy(&data.info, &legacy)
                .unwrap_err()
                .contains("exact executable section additions")
        );
        for indices in [vec![1, 0], vec![0, 0], vec![0, 2], vec![usize::MAX]] {
            assert!(
                validate_macho_legacy(
                    &data.info,
                    &crate::model::MachoLegacySections {
                        indices,
                        entry: data.info.entry
                    }
                )
                .is_err()
            );
        }
    }

    #[test]
    fn previous_fingerprints_invalidate_older_graphs_but_preserve_notes() {
        // Future engine upgrades must review these compatibility exceptions.
        assert_eq!(
            ENGINE_FINGERPRINT.replace("-x64-flow-v3", ""),
            INDIRECT_ENGINE_FINGERPRINT
        );
        assert_eq!(
            INDIRECT_ENGINE_FINGERPRINT.replace("-indirect-flow-v1", ""),
            ARM64_ARGS_ENGINE_FINGERPRINT
        );
        assert_eq!(
            ARM64_ARGS_ENGINE_FINGERPRINT.replace("-arm64-args-v1", ""),
            RAX_ENGINE_FINGERPRINT
        );
        assert_eq!(
            RAX_ENGINE_FINGERPRINT.replace("-preserved-rax-v1", ""),
            PREVIOUS_ENGINE_FINGERPRINT
        );
        assert_eq!(
            PREVIOUS_ENGINE_FINGERPRINT
                .replace("switch-v2-noreturn-v2", "switch-v1-noreturn-v1")
                .replace("-symbols-v2", ""),
            FLOW_V1_ENGINE_FINGERPRINT
        );
        assert_eq!(
            FLOW_V1_ENGINE_FINGERPRINT.replace("-macho-sections-v1", ""),
            LEGACY_ENGINE_FINGERPRINT
        );
        let directory = tempfile::tempdir().unwrap();
        for (engine, format, architecture) in [
            (LEGACY_ENGINE_FINGERPRINT, "ELF", "x86-64"),
            (FLOW_V1_ENGINE_FINGERPRINT, "ELF", "x86-64"),
            (LEGACY_ENGINE_FINGERPRINT, "PE", "x86"),
            (FLOW_V1_ENGINE_FINGERPRINT, "PE", "x86"),
            (FLOW_V1_ENGINE_FINGERPRINT, "Mach-O", "x86-64"),
            (LEGACY_ENGINE_FINGERPRINT, "Mach-O", "x86-64"),
        ] {
            let (mut data, protection) = sample(directory.path());
            data.info.format = format.into();
            data.info.architecture = architecture.into();
            data.function_results.push(additional_function());
            data.discovery = Some(Arc::new(discovered(&data)));
            data.crypto.push(CryptoMatch {
                address: 0x1000,
                algorithm: "sample".into(),
                signature: "cached".into(),
                length: 4,
            });
            let path = directory.path().join("previous.grproj");
            data.save(&path, &protection, true).unwrap();
            let db = Connection::open(&path).unwrap();
            rewrite_json(&db, "body", |body| body["engine"] = engine.into());
            drop(db);
            let loaded = ProjectData::load(&path).unwrap();
            assert!(!loaded.cache_compatible);
            assert!(loaded.data.view.is_none());
            assert!(loaded.data.decompiled.is_none() && loaded.data.mappings.is_empty());
            assert!(loaded.data.function_results.is_empty() && loaded.data.discovery.is_none());
            assert_eq!(
                loaded.data.crypto.is_empty(),
                engine == LEGACY_ENGINE_FINGERPRINT && format == "Mach-O"
            );
            assert_eq!(
                loaded.data.session.annotations[&0x1000].comment,
                "saved note"
            );
        }
    }

    #[test]
    fn older_indirect_graphs_refresh_and_retire_stale_elf_flow() {
        use crate::model::{BasicBlock, CallSite, Instruction};
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("legacy-calls.grproj");
        for format in ["PE", "ELF"] {
            let (mut data, protection) = sample(directory.path());
            data.info.format = format.into();
            data.discovery = Some(Arc::new(discovered(&data)));
            let view = data.view.as_mut().unwrap();
            view.blocks = [0x1000, 0x1002]
                .map(|address| BasicBlock {
                    address,
                    instructions: vec![Instruction {
                        address,
                        bytes: if address == 0x1000 {
                            vec![0xeb, 0]
                        } else {
                            vec![0xff, 0xd0]
                        },
                        mnemonic: if address == 0x1000 { "JMP" } else { "CALL" }.into(),
                        operands: String::new(),
                    }],
                })
                .into();
            view.calls.push(CallSite {
                address: 0x1002,
                target: None,
                inferred: None,
                no_return: None,
            });
            data.function_results.push(additional_function());
            data.save(&path, &protection, false).unwrap();
            let db = Connection::open(&path).unwrap();
            rewrite_json(&db, "body", |v| {
                v["engine"] = ARM64_ARGS_ENGINE_FINGERPRINT.into()
            });
            drop(db);
            let loaded = ProjectData::load(&path).unwrap().data;
            assert!(loaded.view.is_none() && loaded.decompiled.is_none());
            assert!(loaded.discovery.is_none());
            assert_eq!(loaded.function_results.len(), usize::from(format == "PE"));
            assert_eq!(loaded.session.annotations[&0x1000].comment, "saved note");
        }
    }

    #[test]
    fn previous_engines_keep_graphs_and_refresh_only_affected_call_renders() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("previous.grproj");
        for (format, architecture, engine, refresh) in [
            ("ELF", "x86-64", ENGINE_FINGERPRINT, false),
            ("PE", "x86-64", PREVIOUS_ENGINE_FINGERPRINT, true),
            ("ELF", "x86", PREVIOUS_ENGINE_FINGERPRINT, false),
            ("PE", "x86", PREVIOUS_ENGINE_FINGERPRINT, false),
            ("PE", "x86-64", RAX_ENGINE_FINGERPRINT, false),
            ("ELF", "AArch64", PREVIOUS_ENGINE_FINGERPRINT, true),
            ("PE", "AArch64", RAX_ENGINE_FINGERPRINT, true),
            ("PE", "AArch64", ENGINE_FINGERPRINT, false),
        ] {
            let (mut data, protection) = sample(directory.path());
            data.info.format = format.into();
            data.info.architecture = architecture.into();
            data.function_results.push(additional_function());
            if architecture == "AArch64" {
                data.function_results[0].view.blocks[0].instructions[0].bytes =
                    0xd65f03c0u32.to_le_bytes().to_vec();
            }
            data.semantics.warnings.push("old output".into());
            data.function_results[0]
                .semantics
                .warnings
                .push("also old".into());
            data.discovery = Some(Arc::new(discovered(&data)));
            for embed in [false, true] {
                data.save(&path, &protection, embed).unwrap();
                let db = Connection::open(&path).unwrap();
                rewrite_json(&db, "body", |body| body["engine"] = engine.into());
                drop(db);
                let mut loaded = ProjectData::load(&path).unwrap();
                assert_eq!(loaded.binary.is_some(), embed);
                loaded.accept_opened(&data.info, None).unwrap();
                assert!(loaded.cache_compatible);
                assert!(loaded.data.view.is_some());
                assert_eq!(
                    loaded.data.discovery.is_some(),
                    engine == ENGINE_FINGERPRINT || architecture != "x86-64"
                );
                assert_eq!(
                    loaded.data.session.annotations[&0x1000].comment,
                    "saved note"
                );
                assert_eq!(loaded.data.selected_address, Some(0x1000));
                let other = &loaded.data.function_results[0];
                assert_eq!(other.view.address, 0x1008);
                assert_eq!(loaded.data.decompiled.is_none(), refresh);
                assert_eq!(loaded.data.mappings.is_empty(), refresh);
                assert_eq!(other.decompiled.is_none(), refresh);
                assert_eq!(other.mappings.is_empty(), refresh);
                assert_eq!(loaded.data.semantics.warnings.is_empty(), refresh);
                assert_eq!(other.semantics.warnings.is_empty(), refresh);
            }
        }
    }

    #[test]
    fn compatible_project_rejects_non_code_inventory_and_graph_cache() {
        let directory = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample(directory.path());
        data.info.sections[0].size = 32;
        data.info.sections.push(SectionInfo {
            arm_mode: None,
            name: ".data".into(),
            address: 0x2000,
            size: 14,
            file_offset: 0,
            file_size: 14,
            executable: false,
        });
        data.decompiled = None;
        data.mappings.clear();
        let path = directory.path().join("forged.grproj");
        for address in [0x100e, 0x2000] {
            for kind in ["function", "view", "block", "instruction", "span"] {
                data.save(&path, &protection, true).unwrap();
                let db = Connection::open(&path).unwrap();
                rewrite_json(&db, "body", |body| match kind {
                    "function" => body["info"]["functions"][0]["address"] = address.into(),
                    "view" => body["view"]["address"] = address.into(),
                    _ => {
                        let (block, instruction, length) = match kind {
                            "block" => (address, address, 1),
                            "instruction" => (0x1000, 0x1000, 1),
                            _ => (0x100c, 0x100c, 4),
                        };
                        body["view"]["blocks"] = serde_json::json!([{
                            "address": block, "instructions": [{ "address": instruction,
                                "bytes": vec![0; length], "mnemonic": "nop", "operands": "" }]
                        }]);
                        if kind == "instruction" {
                            body["view"]["blocks"][0]["instructions"]
                                .as_array_mut()
                                .unwrap()
                                .push(serde_json::json!({"address": address, "bytes": [0],
                                    "mnemonic": "nop", "operands": ""}));
                        }
                    }
                });
                drop(db);
                let error = ProjectData::load(&path).unwrap_err();
                assert!(
                    error.contains(if kind == "span" {
                        "Code instruction span"
                    } else {
                        "Code entry"
                    }),
                    "{kind}: {error}"
                );
            }
        }
    }

    #[test]
    fn graph_budget_is_aggregate() {
        let directory = tempfile::tempdir().unwrap();
        let (mut data, _protection) = sample(directory.path());
        data.info.sections[0].size = (MAX_GRAPH_INSTRUCTIONS as u64 + 4) * 2;
        data.info.sections[0].file_size = data.info.sections[0].size;
        data.info.file_len = data.info.sections[0].size;
        let ranges = MappedRanges::new(&data.info.sections).unwrap();
        let view = |sizes: &[usize]| {
            let mut address = 0x1000;
            let blocks = sizes
                .iter()
                .map(|&size| {
                    let block = address;
                    let instructions = (0..size)
                        .map(|_| {
                            address += 2;
                            crate::model::Instruction {
                                address: address - 2,
                                bytes: vec![0x90, 0x90],
                                mnemonic: "nop".into(),
                                operands: String::new(),
                            }
                        })
                        .collect();
                    crate::model::BasicBlock {
                        address: block,
                        instructions,
                    }
                })
                .collect();
            FunctionView {
                address: 0x1000,
                blocks,
                edges: vec![],
                calls: vec![],
                warnings: vec![],
            }
        };
        let quarter = MAX_GRAPH_INSTRUCTIONS / 4;
        validate_view(&view(&[MAX_GRAPH_INSTRUCTIONS]), &ranges, &data.info).unwrap();
        validate_view(&view(&[quarter; 4]), &ranges, &data.info).unwrap();
        // Every block fits alone; their sum does not.
        let over = view(&[quarter, quarter, quarter, quarter + 1]);
        assert!(
            over.blocks
                .iter()
                .all(|b| b.instructions.len() < MAX_GRAPH_INSTRUCTIONS)
        );
        let error = validate_view(&over, &ranges, &data.info).unwrap_err();
        assert!(error.contains("Instruction count"), "{error}");
        // Projects apply the same aggregate rule.
        data.view = Some(over);
        assert!(data.validate().unwrap_err().contains("Instruction count"));
    }
    #[test]
    fn schema_five_migrates_debug_state_and_invalidates_only_pseudocode() {
        let directory = tempfile::tempdir().unwrap();
        // Reuse the independently populated project fixture, retaining its graph,
        // strings and annotations while varying only the new debug binding.
        let (mut data, protection) = sample(directory.path());
        data.function_results.push(additional_function());
        let path = directory.path().join("debug-migration.grproj");
        data.save(&path, &protection, true).unwrap();
        let db = Connection::open(&path).unwrap();
        let body: Vec<u8> = db
            .query_row("SELECT value FROM project_data WHERE key='body'", [], |r| {
                r.get(0)
            })
            .unwrap();
        let mut json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        for key in ["debug_state", "use_debug_info", "debug_source"] {
            json.as_object_mut().unwrap().remove(key);
        }
        db.execute(
            "UPDATE project_data SET value=?1 WHERE key='body'",
            [serde_json::to_vec(&json).unwrap()],
        )
        .unwrap();
        db.pragma_update(None, "user_version", 5).unwrap();
        drop(db);
        let mut loaded = ProjectData::load(&path).unwrap();
        assert!(loaded.data.debug_state.is_empty() && loaded.data.use_debug_info);
        let graph = loaded.data.view.as_ref().unwrap().address;
        let strings = loaded.data.strings.len();
        let notes = serde_json::to_vec(&loaded.data.session.annotations).unwrap();
        loaded.accept_debug(crate::debug_info::DEBUG_FINGERPRINT);
        assert!(loaded.data.decompiled.is_none() && loaded.data.mappings.is_empty());
        assert_eq!(loaded.data.function_results.len(), 1);
        let additional = &loaded.data.function_results[0];
        assert_eq!(additional.view.address, 0x1008);
        assert!(
            additional.decompiled.is_none()
                && additional.mappings.is_empty()
                && additional.semantics.prototype.is_none()
        );
        assert_eq!(loaded.data.view.as_ref().unwrap().address, graph);
        assert_eq!(loaded.data.strings.len(), strings);
        assert_eq!(
            serde_json::to_vec(&loaded.data.session.annotations).unwrap(),
            notes
        );
        assert!(loaded.cache_compatible);
    }
    #[test]
    fn previous_dwarf_fingerprint_invalidates_only_pseudocode() {
        let directory = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample(directory.path());
        data.function_results.push(additional_function());
        // A project saved by the previous DWARF prototype rules.
        let previous = crate::debug_info::DEBUG_FINGERPRINT.replacen("-v8:", "-v7:", 1);
        assert_ne!(previous, crate::debug_info::DEBUG_FINGERPRINT);
        data.debug_state = previous.clone();
        let path = directory.path().join("previous-dwarf.grproj");
        data.save(&path, &protection, true).unwrap();
        let mut loaded = ProjectData::load(&path).unwrap();
        assert_eq!(loaded.data.debug_state, previous);
        assert!(loaded.data.decompiled.is_some());
        let graph = loaded.data.view.as_ref().unwrap().address;
        let notes = serde_json::to_vec(&loaded.data.session.annotations).unwrap();
        loaded.accept_debug(crate::debug_info::DEBUG_FINGERPRINT);
        assert!(loaded.data.decompiled.is_none() && loaded.data.mappings.is_empty());
        assert!(loaded.data.function_results[0].decompiled.is_none());
        assert_eq!(loaded.data.view.as_ref().unwrap().address, graph);
        assert_eq!(loaded.data.function_results[0].view.address, 0x1008);
        assert_eq!(
            serde_json::to_vec(&loaded.data.session.annotations).unwrap(),
            notes
        );
        assert_eq!(
            loaded.data.debug_state,
            crate::debug_info::DEBUG_FINGERPRINT
        );
    }
    #[test]
    fn fallback_setting_and_warning_survive_project_roundtrip() {
        let directory = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample(directory.path());
        data.use_debug_info = false;
        crate::debug_info::record_open_fallback(&mut data.info);
        let path = directory.path().join("fallback.grproj");
        data.save(&path, &protection, true).unwrap();
        let loaded = ProjectData::load(&path).unwrap();
        assert!(!loaded.data.use_debug_info);
        assert!(crate::debug_info::has_open_fallback(&loaded.data.info));
        assert_eq!(
            crate::debug_info::DebugUseStatus::of(loaded.data.use_debug_info, &loaded.data.info),
            crate::debug_info::DebugUseStatus::DisabledAfterOpenFailure
        );
    }
    #[test]
    fn debug_skip_lists_roundtrip_and_reject_unsorted_or_oversized_lists() {
        let directory = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample(directory.path());
        data.debug_skip = vec![0x1000, 0x1008];
        let path = directory.path().join("skip.grproj");
        data.save(&path, &protection, true).unwrap();
        let loaded = ProjectData::load(&path).unwrap();
        assert_eq!(loaded.data.debug_skip, [0x1000, 0x1008]);
        assert!(loaded.data.use_debug_info);
        for invalid in [
            vec![0x1008, 0x1000],
            vec![0x1000, 0x1000],
            (0..=crate::debug_info::MAX_SKIPPED_FUNCTIONS as u64).collect(),
        ] {
            data.debug_skip = invalid;
            assert!(data.validate().is_err());
        }
    }
}
