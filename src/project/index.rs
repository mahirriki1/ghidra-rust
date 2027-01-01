//! Opt-in disk analysis for a fixed, replayed program inventory. Only complete
//! pages are published. The portable project, editable annotations and worker
//! discovery queue are independent of this disposable saved evidence.
mod pages;
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) use pages::read_isolated;
mod references;
mod search;
#[cfg(test)]
mod tests;

pub(crate) use pages::{OWNERS, Publication, Rendered};

pub use references::{Direction, Reference, ReferenceKind, ReferencePage};
pub use search::{Hit, Search, SearchResult, Source};

use super::{BinaryInfo, MappedRanges, ProjectTypes, SavedFunction};
use crate::function_results::FunctionResults;
use crate::headless::CancellationToken;
use crate::listing_edits::Definitions;
use crate::model::{FunctionInfo, Instruction, MAX_INSTRUCTION_BYTES};
use crate::session::BinaryProtection;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// The two modes have separate continuation points.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub enum Mode {
    Listing,
    #[default]
    ListingAndCode,
}

/// Expensive inventory and local projections are computed on the existing
/// context preparation thread. This key never includes an untrusted pathname.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct Key([u8; 32]);

/// Projection of worker-verified loader metadata. Keep all section fields,
/// including any per-section instruction mode. Paths and live file handles
/// are deliberately absent so a verified project remains relocatable.
pub(crate) fn layout_digest(info: &BinaryInfo) -> Result<[u8; 32], String> {
    let mut digest = Sha256::new();
    serde_json::to_writer(
        &mut digest,
        &(
            super::image_engine(info)?,
            &info.loader,
            &info.architecture,
            &info.format,
            info.entry,
            info.file_len,
            &info.sections,
        ),
    )
    .map_err(|e| e.to_string())?;
    Ok(digest.finalize().into())
}

impl Key {
    pub(crate) fn capture(
        results: &FunctionResults,
        types: &ProjectTypes,
        debug: bool,
        skip: &[u64],
        mode: Mode,
        layout: [u8; 32],
        truncated: bool,
    ) -> Option<Self> {
        let context = results.current_context()?;
        if context.inventory_state.is_empty() {
            return None;
        }
        let encoded = serde_json::to_vec(&(
            "ghidra-rust/project-index/v1",
            context.engine_fingerprint,
            crate::discovery::DISCOVERY_FINGERPRINT,
            context.signature_fingerprint,
            (&context.binary_sha256, layout, truncated),
            &context.signature_state,
            &context.inventory_state,
            &context.function_name_state,
            &context.listing_state,
            &context.debug_state,
            debug,
            skip,
            results.local_digest(),
            types.replay(true).map(|(_, digest)| digest),
            mode,
        ))
        .ok()?;
        Some(Self(Sha256::digest(encoded).into()))
    }

    fn prefix(&self) -> String {
        use std::fmt::Write;
        let mut out = String::with_capacity(64);
        for byte in self.0 {
            write!(out, "{byte:02x}").expect("string");
        }
        out
    }
}

/// Counts committed owners only. Reaching the end of the inventory means
/// every known owner was attempted, not that every analysis succeeded.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Progress {
    /// Work on this owner has not yet been committed. It can be repeated if
    /// the page is cancelled or needs to be split to fit the byte budget.
    pub active: Option<u64>,
    pub total: usize,
    pub committed: usize,
    pub restored: usize,
    pub graphs: usize,
    pub decompiled: usize,
    pub failed: usize,
    pub limited: usize,
    pub references: u64,
    pub partial_references: bool,
    pub truncated_inventory: bool,
    pub bytes: u64,
}

/// A compact copy of the verified inputs needed by a reader. Names and
/// disassembly strings are already covered by the key or fresh manual bytes.
pub(crate) struct Program {
    key: Key,
    mode: Mode,
    info: BinaryInfo,
    definitions: Definitions,
    addresses: Vec<u64>,
    manual: Vec<VerifiedBytes>,
    fingerprint: &'static str,
    ranges: MappedRanges,
    executable: super::ExecutableRanges,
}

struct VerifiedBytes {
    address: u64,
    bytes: [u8; MAX_INSTRUCTION_BYTES],
    len: usize,
}

fn owner(address: u64) -> FunctionInfo {
    FunctionInfo {
        address,
        name: String::new(),
    }
}

/// The desktop snapshots only contiguous addresses and instruction bytes.
/// Expansion into the validator's data structures runs on the index thread.
pub(crate) struct Projection {
    key: Key,
    mode: Mode,
    info: BinaryInfo,
    addresses: Vec<u64>,
    definitions: Definitions,
    manual: Vec<VerifiedBytes>,
    signatures: bool,
}

impl Projection {
    pub(crate) fn capture(
        key: Key,
        mode: Mode,
        info: &BinaryInfo,
        definitions: &Definitions,
        manual: &[Instruction],
        signatures: bool,
    ) -> Result<Self, String> {
        if info.functions.is_empty() || info.functions.len() > crate::model::MAX_FUNCTIONS {
            return Err("A saved function inventory is required for indexing".into());
        }
        let addresses = info.functions.iter().map(|f| f.address).collect();
        let info = BinaryInfo {
            loader: info.loader.clone(),
            path: info.path.clone(),
            architecture: info.architecture.clone(),
            format: info.format.clone(),
            entry: info.entry,
            file_len: info.file_len,
            sha256: info.sha256.clone(),
            source_identity: None,
            sections: info.sections.clone(),
            functions: Vec::new(),
            functions_truncated: info.functions_truncated,
            warnings: Vec::new(),
        };
        if manual.len() > crate::listing_edits::MAX_INSTRUCTIONS
            || manual
                .windows(2)
                .any(|rows| rows[0].address >= rows[1].address)
        {
            return Err("Invalid indexed manual instruction count or order".into());
        }
        let mut bytes = Vec::with_capacity(manual.len());
        for instruction in manual {
            let mut encoded = [0; MAX_INSTRUCTION_BYTES];
            let len = instruction.bytes.len();
            if len == 0 || len > encoded.len() {
                return Err("Invalid manual instruction for index".into());
            }
            encoded[..len].copy_from_slice(&instruction.bytes);
            bytes.push(VerifiedBytes {
                address: instruction.address,
                bytes: encoded,
                len,
            });
        }
        Ok(Self {
            key,
            mode,
            info,
            addresses,
            definitions: definitions.clone(),
            manual: bytes,
            signatures,
        })
    }

    pub(crate) fn prepare(self) -> Result<Program, String> {
        let info = self.info;
        // Validate the inventory once using the normal owner checks, then
        // discard the empty name slots. Subsequent pages need only a bounded
        // set of owner records and binary searches over the compact addresses.
        let functions: Vec<_> = self.addresses.iter().copied().map(owner).collect();
        crate::call_analysis::validate_inventory(&info, &functions, true)?;
        self.definitions.validate_inventory(&functions)?;
        drop(functions);
        Ok(Program {
            key: self.key,
            mode: self.mode,
            ranges: MappedRanges::new(&info.sections)?,
            executable: super::ExecutableRanges::new(&info.sections)?,
            info,
            addresses: self.addresses,
            definitions: self.definitions,
            manual: self.manual,
            fingerprint: crate::semantic::local_fingerprint_for_signatures(self.signatures),
        })
    }
}

impl Program {
    fn validate(&self, address: u64, saved: &SavedFunction) -> Result<(), String> {
        if saved.view.address != address
            || self.mode == Mode::Listing && saved.decompiled.is_some()
            || saved
                .semantics
                .locals
                .iter()
                .any(|value| value.identity.engine != self.fingerprint)
        {
            return Err("Indexed function address or semantic context mismatch".into());
        }
        self.definitions
            .validate_live_bytes(&saved.view, |instruction| {
                self.manual
                    .binary_search_by_key(&instruction.address, |unit| unit.address)
                    .is_ok_and(|n| {
                        let unit = &self.manual[n];
                        unit.bytes[..unit.len] == instruction.bytes[..]
                    })
            })?;
        self.definitions
            .validate_mappings(address, &saved.mappings)?;
        super::validate_function(
            Some(&saved.view),
            &saved.decompiled,
            &saved.mappings,
            &saved.semantics,
            &super::GraphChecks {
                info: &self.info,
                ranges: &self.ranges,
                executable: &self.executable,
                known: &|pc| self.addresses.binary_search(&pc).is_ok(),
            },
        )
    }
}

pub(crate) struct Destination<'a> {
    pub protection: &'a BinaryProtection,
    pub guards: &'a crate::save_guards::Guards,
}

/// An open index stores the page directory and the incoming/outgoing
/// reference lookup. Graphs, text and mappings remain on disk until read.
pub struct ProjectIndex {
    #[cfg(all(windows, target_arch = "x86_64"))]
    worker: PathBuf,
    program: Program,
    directory: PathBuf,
    prefix: String,
    pages: Vec<pages::Page>,
    refs: references::Lookup,
    progress: Progress,
    expanded: u64,
    occupied: u64,
    file_count: usize,
    budget: u64,
}

impl ProjectIndex {
    pub fn progress(&self) -> Progress {
        self.progress
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    pub(crate) fn key(&self) -> &Key {
        &self.program.key
    }

    /// Has this exact owner been attempted and checkpointed? A failed
    /// attempt is present in the coverage counts but has no graph to load.
    pub fn contains(&self, entry: u64) -> bool {
        self.ordinal(entry).is_some()
    }

    pub(crate) fn ordinal(&self, entry: u64) -> Option<usize> {
        self.program.addresses[..self.progress.committed]
            .binary_search(&entry)
            .ok()
    }

    /// Fetch exactly one verified function. No inferred instruction or
    /// nearest-address lookup is performed. Results always have saved origin.
    pub fn load(&self, entry: u64) -> Result<Option<SavedFunction>, String> {
        let Some(ordinal) = self.ordinal(entry) else {
            return Ok(None);
        };
        let page_index = self.pages.partition_point(|page| page.start <= ordinal) - 1;
        let page = &self.pages[page_index];
        let token = CancellationToken::default();
        let mut decoder = pages::Decoder::new(self, &token);
        let mut file = self.open_page(page, &mut decoder)?;
        file.read_function(&self.program, ordinal - page.start, &mut decoder)
    }
}

/// Recheck the opened image from its retained handle. The existing streaming
/// verifier writes once per bounded read, including when only hashing the input.
pub(crate) fn verify_snapshot(
    protection: &BinaryProtection,
    length: u64,
    token: &CancellationToken,
) -> Result<(), String> {
    struct Check<'a>(&'a CancellationToken);
    impl std::io::Write for Check<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            cancelled(self.0).map_err(std::io::Error::other)?;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    cancelled(token)?;
    protection.copy_verified_snapshot(&mut Check(token), length)
}

fn cancelled(token: &CancellationToken) -> Result<(), String> {
    if token.is_cancelled() {
        Err("Index operation cancelled".into())
    } else {
        Ok(())
    }
}
