//! Immutable, independently seekable pages. The trailer binds a bounded table
//! of contents to the context and exact contiguous inventory prefix. Offsets
//! are derived from lengths; no stored path, SQL or cursor is ever followed.
use super::{
    Destination, Key, Program, Progress, ProjectIndex, SavedFunction, cancelled, references, search,
};
use crate::bounded::IndexRecord;
use crate::headless::CancellationToken;
use crate::model::{
    CallAnalysis, DiscoveryOutcome, DiscoveryStatus, MAX_ANALYSIS_FUNCTIONS, MAX_FUNCTIONS,
};
use crate::project::{Capped, MAX_FUNCTION_RESULTS, encode, protect_binary_destination};
use crate::session::{open_regular_file, safe_destination};
use flate2::{Compression, Decompress, FlushDecompress, Status, write::ZlibEncoder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"GRINDEX1";
const FOOTER: u64 = 32 + 4 + MAGIC.len() as u64;
const MAX_TABLE: usize = 128 * 1024;

#[cfg(all(windows, target_arch = "x86_64"))]
mod isolated;
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) use isolated::read_isolated;

/// A traversal shares one disposable decoder. Nothing lives on an idle tab.
pub(super) struct Decoder<'a> {
    token: &'a CancellationToken,
    #[cfg(all(windows, target_arch = "x86_64"))]
    worker: PathBuf,
    #[cfg(all(windows, target_arch = "x86_64"))]
    session: Option<isolated::Session>,
}

impl<'a> Decoder<'a> {
    pub(super) fn new(_index: &ProjectIndex, token: &'a CancellationToken) -> Self {
        Self {
            token,
            #[cfg(all(windows, target_arch = "x86_64"))]
            worker: _index.worker.clone(),
            #[cfg(all(windows, target_arch = "x86_64"))]
            session: None,
        }
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    fn parse(
        &mut self,
        kind: Option<IndexRecord>,
        bytes: Vec<u8>,
        length: usize,
    ) -> Result<Vec<u8>, String> {
        cancelled(self.token)?;
        if self.session.is_none() {
            self.session = Some(isolated::Session::start(&self.worker)?);
        }
        self.session
            .as_mut()
            .unwrap()
            .request(kind, bytes, length, self.token)
    }
}
const MAX_PAGE: u64 = 64 * 1024 * 1024;
const MAX_FILES: usize = MAX_FUNCTIONS / 4;
pub(crate) const OWNERS: usize = 32;
const _: () = assert!(OWNERS <= MAX_ANALYSIS_FUNCTIONS);

pub(crate) struct Rendered {
    pub saved: Option<SavedFunction>,
    /// An interrupted decompile can still leave a valid graph.
    pub worker_stopped: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Publication {
    Committed,
    /// Re-run discovery for the shorter exact prefix. Reference costs are
    /// aggregate evidence, so slicing rows out of a batch is not sound.
    Retry(usize),
}

impl Publication {
    fn insufficient(owners: usize) -> Result<Self, String> {
        if owners <= 1 {
            return Err("Project index budget reached. Completed pages are still usable.".into());
        }
        Ok(Self::Retry(owners / 2))
    }
}

fn io(error: std::io::Error) -> String {
    format!("Project index I/O: {error}")
}

fn plain(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            return false;
        }
    }
    !metadata.file_type().is_symlink()
}

fn check_directory(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(io)?;
    if !meta.is_dir() || !plain(&meta) || path.canonicalize().map_err(io)? != path {
        return Err(
            "Project index must be a local, non-linked directory beside the project".into(),
        );
    }
    Ok(())
}

fn directory(project: &Path, create: bool) -> Result<PathBuf, String> {
    #[cfg(windows)]
    crate::windows::validate_local_path(project).map_err(io)?;
    let mut name = project
        .file_name()
        .ok_or("Invalid project index path")?
        .to_owned();
    name.push(".grindex");
    let root = project
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()
        .map_err(io)?
        .join(name);
    #[cfg(windows)]
    crate::windows::validate_local_path(&root).map_err(io)?;
    if create {
        let builder = fs::DirBuilder::new();
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = builder;
            builder.mode(0o700);
            builder
        };
        if let Err(e) = builder.create(&root)
            && e.kind() != std::io::ErrorKind::AlreadyExists
        {
            return Err(io(e));
        }
    }
    check_directory(&root)?;
    Ok(root)
}

impl Destination<'_> {
    /// Reserve directory capacity for one writer, across both modes and
    /// different program contexts. Readers only observe immutable pages.
    pub(crate) fn lock(
        &self,
        project: &Path,
        info: &crate::model::BinaryInfo,
    ) -> Result<File, String> {
        let root = directory(project, true)?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_OPEN_REPARSE_POINT,
            };
            let path = root.join(".writer.lock");
            if safe_destination(&path, self.protection)? != path {
                return Err("Index lock destination changed".into());
            }
            protect_binary_destination(&path, info)?;
            self.guards.check(&path)?;
            // Only a file we create can be deleted. Windows releases this
            // marker if the indexing process exits unexpectedly.
            fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .share_mode(0)
                .custom_flags(FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)
                .map_err(|e| format!("Cannot reserve the project index for writing: {e}"))
        }
        #[cfg(not(windows))]
        {
            let _ = info;
            let lease = File::open(root).map_err(io)?;
            lease
                .try_lock()
                .map_err(|e| format!("Cannot reserve the project index for writing: {e}"))?;
            Ok(lease)
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Chunk {
    encoded: u32,
    raw: u32,
    digest: [u8; 32],
}

struct Packed {
    raw: u32,
    bytes: Vec<u8>,
}

impl Packed {
    fn new<T: Serialize>(record: &T, kind: IndexRecord) -> std::io::Result<Self> {
        let raw = Capped::json(record, MAX_FUNCTION_RESULTS)?;
        kind.check(&raw).map_err(std::io::Error::other)?;
        let mut encoder = ZlibEncoder::new(
            Capped {
                bytes: Vec::new(),
                maximum: MAX_FUNCTION_RESULTS,
            },
            Compression::fast(),
        );
        encoder.write_all(&raw)?;
        Ok(Self {
            raw: raw.len() as u32,
            bytes: encoder.finish()?.bytes,
        })
    }

    /// Graph and code arrive in separate, bounded replies. Together they
    /// can exceed the per-record cap. Keep the verified graph if possible,
    /// and never treat a write error or malformed record as an omission.
    fn function(saved: &mut SavedFunction) -> Result<Option<Self>, String> {
        loop {
            match Self::new(saved, IndexRecord::Function) {
                Ok(packed) => return Ok(Some(packed)),
                Err(e) if e.kind() == std::io::ErrorKind::FileTooLarge => {
                    if saved.decompiled.take().is_none() {
                        return Ok(None);
                    }
                    saved.mappings = Vec::new();
                    saved.semantics = Default::default();
                }
                Err(e) => return Err(io(e)),
            }
        }
    }

    fn write(self, file: &mut File, available: u64) -> Result<Option<Chunk>, String> {
        if self.bytes.len() as u64 > available {
            return Ok(None);
        }
        file.write_all(&self.bytes).map_err(io)?;
        Ok(Some(Chunk {
            raw: self.raw,
            encoded: self.bytes.len() as u32,
            digest: Sha256::digest(&self.bytes).into(),
        }))
    }
}

impl Chunk {
    fn checked(&self) -> Result<u64, String> {
        if self.encoded == 0
            || self.raw == 0
            || self.encoded as usize > MAX_FUNCTION_RESULTS
            || self.raw as usize > MAX_FUNCTION_RESULTS
        {
            return Err("Invalid index record size".into());
        }
        Ok(u64::from(self.encoded))
    }

    fn read(
        &self,
        file: &mut File,
        position: u64,
        kind: IndexRecord,
        decoder: &mut Decoder<'_>,
    ) -> Result<Vec<u8>, String> {
        cancelled(decoder.token)?;
        file.seek(SeekFrom::Start(position)).map_err(io)?;
        let mut bytes = vec![0; self.checked()? as usize];
        file.read_exact(&mut bytes).map_err(io)?;
        if <[u8; 32]>::from(Sha256::digest(&bytes)) != self.digest {
            return Err("Index record checksum mismatch".into());
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        let raw = decoder.parse(Some(kind), bytes, self.raw as usize)?;
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        let raw = Self::inflate(&bytes, self.raw as usize)?;
        kind.check(&raw)?;
        Ok(raw)
    }

    fn inflate(bytes: &[u8], length: usize) -> Result<Vec<u8>, String> {
        if length == 0
            || length > MAX_FUNCTION_RESULTS
            || bytes.is_empty()
            || bytes.len() > MAX_FUNCTION_RESULTS
        {
            return Err("Invalid compressed index record size".into());
        }
        let mut decoded = Decompress::new(true);
        let mut raw = vec![0; length + 1];
        let status = decoded
            .decompress(bytes, &mut raw, FlushDecompress::Finish)
            .map_err(|e| format!("Invalid compressed index record: {e}"))?;
        if status != Status::StreamEnd
            || decoded.total_out() != length as u64
            || decoded.total_in() != bytes.len() as u64
        {
            return Err("Invalid compressed index record length".into());
        }
        raw.truncate(length);
        Ok(raw)
    }

    fn verify(&self, file: &mut File) -> Result<(), String> {
        let mut reader = file.take(self.checked()?);
        let mut buf = [0u8; 32 * 1024];
        let mut hash = Sha256::new();
        while reader.limit() != 0 {
            let n = reader.read(&mut buf).map_err(io)?;
            if n == 0 {
                return Err("Truncated index record".into());
            }
            hash.update(&buf[..n]);
        }
        if <[u8; 32]>::from(hash.finalize()) != self.digest {
            return Err("Damaged index page. Move the index aside to rebuild.".into());
        }
        Ok(())
    }
}

#[test]
fn rechecks_encoded_framing_and_bounded_json_even_with_a_matching_checksum() {
    fn encoded(bytes: &[u8]) -> Vec<u8> {
        let mut z = ZlibEncoder::new(Vec::new(), Compression::fast());
        z.write_all(bytes).unwrap();
        z.finish().unwrap()
    }
    fn check(payload: &[u8], raw: usize) -> Result<Vec<u8>, String> {
        let bytes = Chunk::inflate(payload, raw)?;
        IndexRecord::References.check(&bytes)?;
        Ok(bytes)
    }
    let raw = br#"{"references":[]}"#;
    let payload = encoded(raw);
    assert_eq!(check(&payload, raw.len()).unwrap(), raw);
    for size in [raw.len() - 1, raw.len() + 1, MAX_FUNCTION_RESULTS + 1] {
        assert!(check(&payload, size).is_err());
    }
    assert!(check(&payload[..payload.len() - 1], raw.len()).is_err());
    assert!(check(&[payload.clone(), payload].concat(), raw.len()).is_err());
    for forged in [
        format!("{}0{}", "[".repeat(180), "]".repeat(180)),
        format!("{{\"note\":\"{}\"}}", "a".repeat(129)),
    ] {
        assert!(check(&encoded(forged.as_bytes()), forged.len()).is_err());
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Row {
    pub address: u64,
    status: DiscoveryStatus,
    result: Option<Chunk>,
    pub code: bool,
    pub filter: search::Filter,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Table {
    key: Key,
    start: usize,
    evidence: Chunk,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, OWNERS>")]
    rows: Vec<Row>,
}

impl Table {
    fn write(&self, file: &mut File, available: u64) -> Result<Option<[u8; 32]>, String> {
        let bytes = encode(self, MAX_TABLE)?;
        if bytes.len() as u64 + FOOTER > available {
            return Ok(None);
        }
        let seal: [u8; 32] = Sha256::digest(&bytes).into();
        file.write_all(&bytes).map_err(io)?;
        file.write_all(&seal).map_err(io)?;
        file.write_all(&(bytes.len() as u32).to_le_bytes())
            .map_err(io)?;
        file.write_all(MAGIC).map_err(io)?;
        file.sync_all().map_err(io)?;
        Ok(Some(seal))
    }

    fn read(
        file: &mut File,
        program: &Program,
        start: usize,
        decoder: &mut Decoder<'_>,
    ) -> Result<(Self, [u8; 32], u64), String> {
        cancelled(decoder.token)?;
        let size = file.metadata().map_err(io)?.len();
        let offset = size.checked_sub(FOOTER).ok_or("Missing index footer")?;
        file.seek(SeekFrom::Start(offset)).map_err(io)?;
        let mut seal = [0; 32];
        let mut length = [0; 4];
        let mut magic = [0; 8];
        file.read_exact(&mut seal).map_err(io)?;
        file.read_exact(&mut length).map_err(io)?;
        file.read_exact(&mut magic).map_err(io)?;
        let length = u32::from_le_bytes(length) as usize;
        if &magic != MAGIC || length > MAX_TABLE || length as u64 > offset {
            return Err("Invalid project index format or directory length".into());
        }
        let end = offset - length as u64;
        file.seek(SeekFrom::Start(end)).map_err(io)?;
        let mut bytes = vec![0; length];
        file.read_exact(&mut bytes).map_err(io)?;
        if <[u8; 32]>::from(Sha256::digest(&bytes)) != seal {
            return Err("Index page directory is damaged".into());
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        let bytes = {
            let reply = decoder.parse(None, bytes, length)?;
            if <[u8; 32]>::from(Sha256::digest(&reply)) != seal {
                return Err("Index directory changed in transit".into());
            }
            reply
        };
        let table: Self =
            serde_json::from_slice(&bytes).map_err(|e| format!("Invalid index directory: {e}"))?;
        if table.key != program.key || table.start != start || table.rows.is_empty() {
            return Err("Index page has a stale or invalid binding".into());
        }
        let owners = program
            .addresses
            .get(start..start + table.rows.len())
            .ok_or("Index exceeds inventory")?;
        let mut sum = table.evidence.checked()?;
        for (row, owner) in table.rows.iter().zip(owners) {
            if row.address != *owner
                || row.code && (row.result.is_none() || program.mode == super::Mode::Listing)
                || row.status == DiscoveryStatus::Failed && row.result.is_some()
            {
                return Err("Index rows do not match the active inventory".into());
            }
            if let Some(chunk) = &row.result {
                sum += chunk.checked()?;
            }
        }
        if sum != end {
            return Err("Index page payload length mismatch".into());
        }
        Ok((table, seal, size))
    }

    fn expanded(&self) -> u64 {
        u64::from(self.evidence.raw)
            + self
                .rows
                .iter()
                .filter_map(|r| r.result.as_ref())
                .map(|c| u64::from(c.raw))
                .sum::<u64>()
    }
}

pub(super) struct Page {
    pub start: usize,
    seal: [u8; 32],
}

pub(super) struct OpenPage {
    file: File,
    table: Table,
}

impl OpenPage {
    pub fn rows(&self) -> &[Row] {
        &self.table.rows
    }

    pub fn read_function(
        &mut self,
        program: &Program,
        index: usize,
        decoder: &mut Decoder<'_>,
    ) -> Result<Option<SavedFunction>, String> {
        let row = self
            .table
            .rows
            .get(index)
            .ok_or("Index function unavailable")?;
        let Some(chunk) = &row.result else {
            return Ok(None);
        };
        let position = u64::from(self.table.evidence.encoded)
            + self.table.rows[..index]
                .iter()
                .filter_map(|r| r.result.as_ref())
                .map(|c| u64::from(c.encoded))
                .sum::<u64>();
        let bytes = chunk.read(&mut self.file, position, IndexRecord::Function, decoder)?;
        let saved: SavedFunction =
            serde_json::from_slice(&bytes).map_err(|e| format!("Invalid indexed function: {e}"))?;
        if row.code != saved.decompiled.is_some() {
            return Err("Index pseudocode status differs from record".into());
        }
        program.validate(row.address, &saved)?;
        Ok(Some(saved))
    }
}

impl ProjectIndex {
    fn path(&self, start: usize) -> PathBuf {
        self.directory
            .join(format!("{}-{start:06x}.gri", self.prefix))
    }

    pub(super) fn open_page(
        &self,
        page: &Page,
        decoder: &mut Decoder<'_>,
    ) -> Result<OpenPage, String> {
        check_directory(&self.directory)?;
        let mut file = open_regular_file(&self.path(page.start), MAX_PAGE)?;
        let (table, seal, _) = Table::read(&mut file, &self.program, page.start, decoder)?;
        if page.seal != seal {
            return Err("Index page changed since attachment".into());
        }
        Ok(OpenPage { file, table })
    }

    pub(crate) fn open(
        project: &Path,
        #[cfg(all(windows, target_arch = "x86_64"))] worker: &Path,
        program: Program,
        resume: bool,
        token: &CancellationToken,
        mut notify: impl FnMut(Progress),
    ) -> Result<Self, String> {
        cancelled(token)?;
        let root = directory(project, resume)?;
        let budget = crate::resources::budgets().index;
        let mut occupied = 0u64;
        let mut file_count = 0;
        for entry in fs::read_dir(&root).map_err(io)? {
            cancelled(token)?;
            file_count += 1;
            if file_count > MAX_FILES {
                return Err("Project index file limit reached".into());
            }
            let metadata = entry.map_err(io)?.metadata().map_err(io)?;
            if !metadata.is_file() || !plain(&metadata) {
                return Err("Unexpected directory or link in the project index".into());
            }
            occupied = occupied
                .checked_add(metadata.len())
                .ok_or("Index size overflow")?;
        }
        let mut index = Self {
            #[cfg(all(windows, target_arch = "x86_64"))]
            worker: worker.to_owned(),
            prefix: program.key.prefix(),
            progress: Progress {
                total: program.addresses.len(),
                truncated_inventory: program.info.functions_truncated,
                ..Default::default()
            },
            program,
            pages: Vec::new(),
            directory: root,
            refs: references::Lookup::new(budget)?,
            expanded: 0,
            occupied,
            file_count,
            budget,
        };
        let mut decoder = Decoder::new(&index, token);
        while index.progress.committed < index.progress.total {
            cancelled(token)?;
            let start = index.progress.committed;
            let path = index.path(start);
            if !path.try_exists().map_err(io)? {
                break;
            }
            let mut file = open_regular_file(&path, MAX_PAGE)?;
            let (table, seal, size) = Table::read(&mut file, &index.program, start, &mut decoder)?;
            index.check_budget(&table, size)?;
            let evidence: CallAnalysis = serde_json::from_slice(&table.evidence.read(
                &mut file,
                0,
                IndexRecord::References,
                &mut decoder,
            )?)
            .map_err(|e| format!("Invalid indexed references: {e}"))?;
            if resume {
                // Never skip a torn batch. Verify compressed bytes without
                // preparing any of the function results on a resumed run.
                for chunk in table.rows.iter().filter_map(|row| row.result.as_ref()) {
                    cancelled(token)?;
                    chunk.verify(&mut file)?;
                }
            }
            index.adopt(&table, seal, size, &evidence, token, |_| Ok(()))?;
            index.progress.restored = index.progress.committed;
            notify(index.progress);
        }
        Ok(index)
    }

    fn check_budget(&self, table: &Table, size: u64) -> Result<(), String> {
        if self.pages.len() >= MAX_FILES
            || size > MAX_PAGE
            || size + self.progress.bytes > self.budget
            || self.expanded + table.expanded() > self.budget * 16
        {
            return Err("Project index exceeds its stored or expanded byte budget".into());
        }
        Ok(())
    }

    fn adopt(
        &mut self,
        table: &Table,
        seal: [u8; 32],
        size: u64,
        evidence: &CallAnalysis,
        token: &CancellationToken,
        publish: impl FnOnce(&Self) -> Result<(), String>,
    ) -> Result<(), String> {
        let start = self.progress.committed;
        let owners: Vec<_> = self.program.addresses[start..start + table.rows.len()]
            .iter()
            .zip(&table.rows)
            .filter(|(_, row)| row.status != DiscoveryStatus::Failed)
            .map(|(&address, _)| super::owner(address))
            .collect();
        evidence.validate_evidence(&self.program.info, &owners)?;
        self.program.definitions.validate_evidence(evidence)?;
        if table.rows.len() != evidence.functions_examined
            || table
                .rows
                .iter()
                .filter(|r| r.status == DiscoveryStatus::Failed)
                .count()
                != evidence.failed_functions
            || table
                .rows
                .iter()
                .any(|r| r.status == DiscoveryStatus::PartialByOwnLimit)
                && !evidence.partial
        {
            return Err("Indexed coverage does not match reference accounting".into());
        }
        self.progress.references += self.refs.extend(evidence, token, || publish(self))?;
        self.progress.partial_references |= evidence.partial
            || evidence.failed_functions != 0
            || evidence.data.as_ref().is_none_or(|d| d.partial)
            || evidence.addresses.as_ref().is_none_or(|a| a.partial);
        self.pages.push(Page { start, seal });
        self.progress.committed += table.rows.len();
        self.progress.bytes += size;
        self.expanded += table.expanded();
        for row in &table.rows {
            self.progress.graphs += usize::from(row.result.is_some());
            self.progress.decompiled += usize::from(row.code);
            self.progress.failed += usize::from(row.result.is_none());
            self.progress.limited += usize::from(row.status == DiscoveryStatus::PartialByOwnLimit);
        }
        Ok(())
    }

    fn check_output(&self, destination: &Destination<'_>, path: &Path) -> Result<(), String> {
        check_directory(&self.directory)?;
        if safe_destination(path, destination.protection)? != path
            || path.try_exists().map_err(io)?
        {
            return Err("Index page already exists or destination changed".into());
        }
        protect_binary_destination(path, &self.program.info)?;
        destination.guards.check(path)
    }

    pub(crate) fn append(
        &mut self,
        destination: &Destination<'_>,
        outcomes: &[DiscoveryOutcome],
        evidence: &CallAnalysis,
        token: &CancellationToken,
        mut render: impl FnMut(u64) -> Result<Rendered, String>,
    ) -> Result<Publication, String> {
        cancelled(token)?;
        if self.file_count >= MAX_FILES || self.occupied >= self.budget {
            return Err("Project index is full. Move obsolete pages aside or increase GHIDRA_RUST_INDEX_MIB.".into());
        }
        let start = self.progress.committed;
        if outcomes.is_empty()
            || outcomes.len() > OWNERS
            || start + outcomes.len() > self.progress.total
        {
            return Err("Invalid index batch size".into());
        }
        let path = self.path(start);
        self.check_output(destination, &path)?;
        let mut staging = tempfile::Builder::new()
            .prefix(".partial-")
            .tempfile_in(&self.directory)
            .map_err(io)?;
        let file = staging.as_file_mut();
        let available = (self.budget - self.occupied).min(MAX_PAGE);
        let references = Packed::new(evidence, IndexRecord::References).map_err(io)?;
        let Some(references) = references.write(file, available)? else {
            return Publication::insufficient(outcomes.len());
        };
        let mut table = Table {
            key: self.program.key.clone(),
            start,
            evidence: references,
            rows: Vec::new(),
        };
        for (offset, outcome) in outcomes.iter().enumerate() {
            cancelled(token)?;
            let address = self.program.addresses[start + offset];
            if outcome.address != address {
                return Err("Index batch changed owner order".into());
            }
            let mut row = Row {
                address,
                status: outcome.status,
                code: false,
                filter: Default::default(),
                result: None,
            };
            let result = if outcome.status == DiscoveryStatus::Failed {
                None
            } else {
                let rendered = render(address)?;
                cancelled(token)?;
                if rendered.worker_stopped && offset + 1 < outcomes.len() {
                    // A second worker loss in this page could repeatedly
                    // exhaust the restart allowance before anything commits.
                    // Retry through the interrupted owner with exact evidence
                    // for that shorter range, never an aggregate for its tail.
                    return Ok(Publication::Retry(offset + 1));
                }
                rendered.saved
            };
            if let Some(mut saved) = result {
                self.program.validate(address, &saved)?;
                if let Some(packed) = Packed::function(&mut saved)? {
                    row.code = saved.decompiled.is_some();
                    row.filter = search::Filter::for_function(&saved);
                    let left = available.saturating_sub(file.stream_position().map_err(io)?);
                    row.result = packed.write(file, left)?;
                    if row.result.is_none() {
                        return Publication::insufficient(outcomes.len());
                    }
                }
            }
            table.rows.push(row);
        }
        let left = available.saturating_sub(file.stream_position().map_err(io)?);
        let Some(seal) = table.write(file, left)? else {
            return Publication::insufficient(outcomes.len());
        };
        let size = file.metadata().map_err(io)?.len();
        if self.check_budget(&table, size).is_err() {
            return Publication::insufficient(outcomes.len());
        }
        // A cancelled or conflicting publish rolls back the temporary lookup
        // and leaves the last visible prefix unchanged.
        self.adopt(&table, seal, size, evidence, token, |index| {
            index.check_output(destination, &path)?;
            staging.persist_noclobber(&path).map_err(|e| io(e.error))?;
            if let Ok(dir) = File::open(&index.directory) {
                let _ = dir.sync_all();
            }
            Ok(())
        })?;
        self.occupied += size;
        self.file_count += 1;
        Ok(Publication::Committed)
    }
}
