//! GUI-side search orchestration: one logical search at a time, bounded
//! per-frame capture of mutable text sources, source epochs that make text
//! results stale, and the exact destination resolver. Matching and page
//! validation live in `search`/`search_text`; this module only drives them.
use std::collections::BTreeMap;
use std::ops::Bound;
use std::time::{Duration, Instant};

use crate::model::{BinaryInfo, FunctionInfo, StringEntry, function_at};
use crate::result_store::TransientReservation;
use crate::search::{MemoryHit, MemorySearchSession, SearchState};
use crate::search_text::{
    MAX_SEARCH_CAPTURE_FIELD_BYTES, MAX_SEARCH_CAPTURE_RECORDS, SourceStatus, TextBinding,
    TextCorpusBuilder, TextHit, TextJob, TextProvenance, TextSearchResult, TextSearchSpec,
    TextSourceKey, TextSources,
};
use crate::session::{Annotation, CommentKind};

/// Explicit revisions of the GUI's mutable text sources. Selection is not a
/// source: moving it never makes a text search stale.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SourceEpochs {
    /// Inventory names, labels applied to them, or the name table changed.
    pub inventory: u64,
    /// The adopted import/export table was replaced, failed or cleared.
    pub linkage: u64,
    /// Loaded string previews were replaced.
    pub strings: u64,
}

impl SourceEpochs {
    pub fn bump_inventory(&mut self) {
        self.inventory = self.inventory.wrapping_add(1);
    }
    pub fn bump_linkage(&mut self) {
        self.linkage = self.linkage.wrapping_add(1);
    }
    pub fn bump_strings(&mut self) {
        self.strings = self.strings.wrapping_add(1);
    }
}

/// How the memory dialog encodes its literal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum MemoryMode {
    #[default]
    Hex,
    Ascii,
    Utf16Le,
    Utf16Be,
}

impl MemoryMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Hex => "Hex",
            Self::Ascii => "ASCII",
            Self::Utf16Le => "UTF-16LE",
            Self::Utf16Be => "UTF-16BE",
        }
    }
}

/// One memory query. `session` is absent when its fixed reservation or
/// domain could not be admitted: the search is Unavailable before any work.
pub(crate) struct MemorySearch {
    pub session: Option<MemorySearchSession>,
    pub mode: MemoryMode,
    /// The submitted pattern's canonical spelling, cached for every row.
    pub pattern: String,
    /// The in-flight page was lost with a worker replacement that has not yet
    /// verified the same source; nothing is dispatched until it has.
    pub interrupted: bool,
}

impl MemorySearch {
    pub fn state(&self) -> SearchState {
        self.session
            .as_ref()
            .map_or(SearchState::Unavailable, MemorySearchSession::state)
    }

    pub fn hits(&self) -> &[MemoryHit] {
        self.session.as_ref().map_or(&[], MemorySearchSession::hits)
    }
}

pub(crate) enum TextPhase {
    /// Waiting for an earlier query's canceled job to exit before capture.
    Queued,
    Capturing(Box<Capture>),
    Running(TextJob),
    Done,
}

/// One program-text query over loaded sources.
pub(crate) struct TextSearch {
    pub spec: TextSearchSpec,
    /// Source revisions at submission; table digests are set at job start.
    pub binding: TextBinding,
    pub phase: TextPhase,
    /// The adopted result keeps its reservation for as long as it is shown.
    pub result: Option<TextSearchResult>,
    pub state: SearchState,
}

impl TextSearch {
    pub fn new(spec: TextSearchSpec, binding: TextBinding) -> Self {
        Self {
            spec,
            binding,
            phase: TextPhase::Queued,
            result: None,
            state: SearchState::Searching,
        }
    }

    pub fn hits(&self) -> &[TextHit] {
        self.result.as_ref().map_or(&[], |result| &result.hits)
    }

    /// Names/Imports/Exports/Labels/Comments/Strings readiness and omissions.
    pub fn sources(&self) -> Option<[SourceStatus; 6]> {
        self.result.as_ref().map(|result| result.sources)
    }

    pub fn saved(&self) -> bool {
        self.hits()
            .iter()
            .any(|hit| hit.provenance == TextProvenance::Saved)
    }
}

pub(crate) enum SearchKind {
    Memory(MemorySearch),
    Text(TextSearch),
}

/// The displayed logical search.
pub(crate) struct SearchView {
    pub id: u64,
    pub kind: SearchKind,
}

/// Local result-table state; single clicks never navigate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ResultTable {
    pub selected: Option<usize>,
    /// The table was clicked last; Enter then opens the selection.
    pub focus: bool,
}

impl SearchView {
    pub fn state(&self) -> SearchState {
        match &self.kind {
            SearchKind::Memory(memory) => memory.state(),
            SearchKind::Text(text) => text.state,
        }
    }

    pub fn count(&self) -> usize {
        match &self.kind {
            SearchKind::Memory(memory) => memory.hits().len(),
            SearchKind::Text(text) => text.hits().len(),
        }
    }

    /// Searching: pages, capture or matching may still change the results.
    pub fn active(&self) -> bool {
        self.state() == SearchState::Searching
    }
}

/// Search state owned by the desktop; every field is transient and binary-scoped.
#[derive(Default)]
pub(crate) struct Searches {
    pub current: Option<SearchView>,
    pub table: ResultTable,
    /// A canceled text job that still owns its corpus and reservation. At most
    /// one exists; the next text capture waits for it.
    pub retiring: Option<TextJob>,
    next_id: u64,
    /// Whether the next idle worker turn belongs to a memory page rather than
    /// maintenance (symbol names, linkage, discovery).
    pub search_turn: bool,
    /// Round-robin position among maintenance candidates while searching.
    pub maintenance_turn: usize,
}

impl Searches {
    /// Every new search gets a fresh identity; old replies can never match it.
    pub fn next_id(&mut self) -> u64 {
        self.next_id = self.next_id.checked_add(1).expect("search id exhausted");
        self.next_id
    }

    /// Replaces the displayed search. A running text job is canceled and kept
    /// until it exits so its corpus is never duplicated by the next capture.
    pub fn replace(&mut self, view: Option<SearchView>) {
        if let Some(SearchView {
            kind: SearchKind::Text(text),
            ..
        }) = &mut self.current
        {
            Self::retire(&mut self.retiring, text);
        }
        self.current = view;
        self.table = ResultTable::default();
        self.search_turn = true;
    }

    /// Close/new binary/project: drop every result and binding. A retiring
    /// job keeps its corpus and reservation until its thread exits.
    pub fn clear(&mut self) {
        self.replace(None);
        self.maintenance_turn = 0;
    }

    fn retire(retiring: &mut Option<TextJob>, text: &mut TextSearch) {
        if let TextPhase::Running(job) = std::mem::replace(&mut text.phase, TextPhase::Done) {
            job.cancel();
            // Dropping a second retiring job moves its join to a reaper thread.
            *retiring = Some(job);
        }
    }

    /// Cancel the displayed text query's capture or job, keeping its hits.
    pub fn cancel_text(&mut self) {
        if let Some(SearchView {
            kind: SearchKind::Text(text),
            ..
        }) = &mut self.current
            && text.state == SearchState::Searching
        {
            Self::retire(&mut self.retiring, text);
            text.phase = TextPhase::Done;
            text.state = SearchState::Canceled;
        }
    }

    /// Source revisions changed under the displayed text query.
    pub fn stale_text(&mut self) {
        if let Some(SearchView {
            kind: SearchKind::Text(text),
            ..
        }) = &mut self.current
            && matches!(
                text.state,
                SearchState::Searching | SearchState::Complete | SearchState::Partial
            )
        {
            Self::retire(&mut self.retiring, text);
            text.phase = TextPhase::Done;
            text.state = SearchState::Stale;
        }
    }

    /// Joins a finished retiring job without waiting; returns whether none remains.
    pub fn reap(&mut self) -> bool {
        if let Some(job) = &mut self.retiring
            && job.is_finished()
        {
            let _ = job.try_finish();
            self.retiring = None;
        }
        self.retiring.is_none()
    }

    /// The memory query that wants another page dispatched.
    pub fn memory_page(&mut self) -> Option<(u64, &mut MemorySearch)> {
        match &mut self.current {
            Some(SearchView {
                id,
                kind: SearchKind::Memory(memory),
                ..
            }) if memory.state() == SearchState::Searching && !memory.interrupted => {
                Some((*id, memory))
            }
            _ => None,
        }
    }

    /// The displayed memory query, if it is the one with identity `id`.
    pub fn memory(&mut self, id: u64) -> Option<&mut MemorySearch> {
        match &mut self.current {
            Some(SearchView {
                id: current,
                kind: SearchKind::Memory(memory),
                ..
            }) if *current == id => Some(memory),
            _ => None,
        }
    }

    pub fn memory_searching(&self) -> bool {
        matches!(
            &self.current,
            Some(SearchView { kind: SearchKind::Memory(memory), .. })
                if memory.state() == SearchState::Searching
        )
    }
}

/// Where a capture resumes. Vectors use indices; annotations resume after the
/// last captured address through `BTreeMap::range`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cursor {
    Names(usize),
    Labels(Option<u64>),
    Comments(Option<u64>),
    PreComments(Option<u64>),
    PostComments(Option<u64>),
    PlateComments(Option<u64>),
    FunctionNotes(Option<u64>),
    Strings(usize),
    Done,
}

/// Borrowed mutable sources for one capture slice.
pub(crate) struct CaptureInput<'a> {
    pub functions: &'a [FunctionInfo],
    /// Where each inventory name came from.
    pub names: &'a dyn Fn(&FunctionInfo) -> TextProvenance,
    pub annotations: Option<&'a BTreeMap<u64, Annotation>>,
    pub strings: &'a [StringEntry],
    pub strings_provenance: TextProvenance,
}

/// Bounded copying of the enabled mutable sources into a charged corpus.
/// No matching, folding or sorting happens here.
pub(crate) struct Capture {
    builder: TextCorpusBuilder,
    cursor: Cursor,
    sources: TextSources,
}

impl Capture {
    pub fn new(lease: TransientReservation, sources: TextSources) -> Result<Self, String> {
        let mut capture = Self {
            builder: TextCorpusBuilder::new(lease)?,
            cursor: Cursor::Names(0),
            sources,
        };
        capture.skip_disabled();
        Ok(capture)
    }

    fn skip_disabled(&mut self) {
        loop {
            let source = match self.cursor {
                Cursor::Names(_) => TextSources::NAMES,
                Cursor::Labels(_) => TextSources::LABELS,
                Cursor::Comments(_)
                | Cursor::PreComments(_)
                | Cursor::PostComments(_)
                | Cursor::PlateComments(_)
                | Cursor::FunctionNotes(_) => TextSources::COMMENTS,
                Cursor::Strings(_) => TextSources::STRINGS,
                Cursor::Done => return,
            };
            if self.sources.contains(source) {
                return;
            }
            self.advance();
        }
    }

    fn advance(&mut self) {
        self.cursor = match self.cursor {
            Cursor::Names(_) => Cursor::Labels(None),
            Cursor::Labels(_) => Cursor::Comments(None),
            Cursor::Comments(_) => Cursor::PreComments(None),
            Cursor::PreComments(_) => Cursor::PostComments(None),
            Cursor::PostComments(_) => Cursor::PlateComments(None),
            Cursor::PlateComments(_) => Cursor::FunctionNotes(None),
            Cursor::FunctionNotes(_) => Cursor::Strings(0),
            Cursor::Strings(_) | Cursor::Done => Cursor::Done,
        };
        self.skip_disabled();
    }

    pub fn finished(&self) -> bool {
        self.cursor == Cursor::Done
    }

    /// Copies whole records until the first of `budget`, the per-frame record
    /// count or the per-frame copied-field bytes. A field that does not fit
    /// the rest of this slice waits for the next one. `admit` must grow the
    /// given reservation before the builder allocates. Returns `finished()`.
    pub fn step(
        &mut self,
        input: &CaptureInput<'_>,
        budget: Duration,
        admit: &mut dyn FnMut(&TransientReservation, usize) -> bool,
    ) -> bool {
        let started = Instant::now();
        let token = self.builder.reservation().clone();
        let (mut records, mut bytes) = (0usize, 0usize);
        while self.cursor != Cursor::Done {
            if records == MAX_SEARCH_CAPTURE_RECORDS
                || (records % 64 == 63 && started.elapsed() >= budget)
            {
                break;
            }
            let Some((key, address, text, provenance)) = self.peek(input) else {
                self.advance();
                continue;
            };
            if records != 0 && bytes + text.len() > MAX_SEARCH_CAPTURE_FIELD_BYTES {
                break;
            }
            match self
                .builder
                .push(key, address, text, provenance, |n| admit(&token, n))
            {
                Ok(true) => {}
                Ok(false) => {
                    // Corpus or store admission refused a whole record.
                    self.cursor = Cursor::Done;
                    break;
                }
                // An out-of-order or over-limit record is omitted, never reordered.
                Err(_) => self.builder.mark_partial(),
            }
            records += 1;
            bytes += text.len();
            self.next_record(key);
        }
        self.finished()
    }

    /// The record at the cursor, or `None` when its source is exhausted.
    fn peek<'a>(
        &self,
        input: &CaptureInput<'a>,
    ) -> Option<(TextSourceKey, u64, &'a str, TextProvenance)> {
        // `None` reads the label; otherwise the given comment kind.
        let annotation = |after: Option<u64>, kind: Option<CommentKind>| {
            let range = (
                after.map_or(Bound::Unbounded, Bound::Excluded),
                Bound::Unbounded,
            );
            input
                .annotations?
                .range(range)
                .map(|(&address, note)| {
                    let text = kind.map_or(note.label.as_str(), |kind| kind.field(note));
                    (address, text)
                })
                .find(|(_, text)| !text.is_empty())
        };
        match self.cursor {
            Cursor::Names(index) => input.functions.get(index).map(|function| {
                (
                    TextSourceKey::Name(function.address),
                    function.address,
                    function.name.as_str(),
                    (input.names)(function),
                )
            }),
            Cursor::Labels(after) => annotation(after, None).map(|(address, text)| {
                (
                    TextSourceKey::Label(address),
                    address,
                    text,
                    TextProvenance::Live,
                )
            }),
            Cursor::Comments(after) => {
                annotation(after, Some(CommentKind::EndOfLine)).map(|(address, text)| {
                    (
                        TextSourceKey::Comment(address),
                        address,
                        text,
                        TextProvenance::Live,
                    )
                })
            }
            Cursor::PreComments(after) => {
                annotation(after, Some(CommentKind::Pre)).map(|(address, text)| {
                    (
                        TextSourceKey::PreComment(address),
                        address,
                        text,
                        TextProvenance::Live,
                    )
                })
            }
            Cursor::PostComments(after) => {
                annotation(after, Some(CommentKind::Post)).map(|(address, text)| {
                    (
                        TextSourceKey::PostComment(address),
                        address,
                        text,
                        TextProvenance::Live,
                    )
                })
            }
            Cursor::FunctionNotes(after) => {
                annotation(after, Some(CommentKind::Function)).map(|(address, text)| {
                    (
                        TextSourceKey::FunctionNote(address),
                        address,
                        text,
                        TextProvenance::Live,
                    )
                })
            }
            Cursor::PlateComments(after) => {
                annotation(after, Some(CommentKind::Plate)).map(|(address, text)| {
                    (
                        TextSourceKey::PlateComment(address),
                        address,
                        text,
                        TextProvenance::Live,
                    )
                })
            }
            Cursor::Strings(index) => input.strings.get(index).map(|string| {
                (
                    TextSourceKey::String(index),
                    string.address,
                    string.text.as_str(),
                    input.strings_provenance,
                )
            }),
            Cursor::Done => None,
        }
    }

    fn next_record(&mut self, key: TextSourceKey) {
        self.cursor = match (self.cursor, key) {
            (Cursor::Names(index), _) => Cursor::Names(index + 1),
            (Cursor::Labels(_), TextSourceKey::Label(address)) => Cursor::Labels(Some(address)),
            (Cursor::Comments(_), TextSourceKey::Comment(address)) => {
                Cursor::Comments(Some(address))
            }
            (Cursor::PreComments(_), TextSourceKey::PreComment(address)) => {
                Cursor::PreComments(Some(address))
            }
            (Cursor::PostComments(_), TextSourceKey::PostComment(address)) => {
                Cursor::PostComments(Some(address))
            }
            (Cursor::FunctionNotes(_), TextSourceKey::FunctionNote(address)) => {
                Cursor::FunctionNotes(Some(address))
            }
            (Cursor::PlateComments(_), TextSourceKey::PlateComment(address)) => {
                Cursor::PlateComments(Some(address))
            }
            (Cursor::Strings(index), _) => Cursor::Strings(index + 1),
            (cursor, _) => cursor,
        };
    }

    pub fn into_builder(self) -> TextCorpusBuilder {
        self.builder
    }
}

/// Where activating a result goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Destination {
    /// An instruction whose owner is proved by an inventory entry or an
    /// observed CFG/semantic/history owner.
    Code { address: u64, owner: u64 },
    /// Mapped bytes opened in Hex at exactly `address`.
    Data { address: u64, length: u64 },
}

/// Exact destination for a byte match or address-bearing text record. Code
/// requires file-backed executable membership AND an exact known entry or an
/// observed owner of exactly this PC; nothing else becomes code. Any other
/// mapped address opens Hex, even inside an executable section. No nearest
/// function or symbol extent is ever consulted.
pub(crate) fn resolve(
    info: &BinaryInfo,
    address: u64,
    length: u64,
    observed_owner: impl FnOnce(u64) -> Option<u64>,
) -> Option<Destination> {
    if crate::call_analysis::code_address(info, address) {
        let owner = function_at(&info.functions, address)
            .map(|function| function.address)
            .or_else(|| observed_owner(address));
        if let Some(owner) = owner {
            return Some(Destination::Code { address, owner });
        }
    }
    info.sections
        .iter()
        .any(|section| address >= section.address && address - section.address < section.size)
        .then_some(Destination::Data {
            address,
            length: length.max(1),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::function_results::FunctionResults;
    use crate::model::SectionInfo;

    fn info() -> BinaryInfo {
        BinaryInfo {
            loader: Default::default(),
            path: "fixture".into(),
            architecture: "x86-64".into(),
            format: "ELF".into(),
            entry: 0x1000,
            file_len: 0x3000,
            sha256: "a".repeat(64),
            source_identity: None,
            sections: vec![
                SectionInfo {
                    arm_mode: None,
                    name: ".text".into(),
                    address: 0x1000,
                    size: 0x1000,
                    file_offset: 0,
                    file_size: 0x1000,
                    executable: true,
                },
                SectionInfo {
                    arm_mode: None,
                    name: ".bss".into(),
                    address: 0x4000,
                    size: 0x100,
                    file_offset: 0x1000,
                    file_size: 0,
                    executable: false,
                },
            ],
            functions: vec![FunctionInfo {
                address: 0x1000,
                name: "entry".into(),
            }],
            warnings: Vec::new(),
            functions_truncated: false,
        }
    }

    #[test]
    fn byte_matches_become_code_only_with_an_exact_owner() {
        let info = info();
        // An exact inventory entry owns itself.
        assert_eq!(
            resolve(&info, 0x1000, 4, |_| None),
            Some(Destination::Code {
                address: 0x1000,
                owner: 0x1000
            })
        );
        // Inside an instruction or function body without observed ownership:
        // the exact bytes in Hex, never the nearest function.
        assert_eq!(
            resolve(&info, 0x1003, 6, |_| None),
            Some(Destination::Data {
                address: 0x1003,
                length: 6
            })
        );
        // An observed owner of exactly this PC.
        assert_eq!(
            resolve(&info, 0x1010, 6, |pc| (pc == 0x1010).then_some(0x1000)),
            Some(Destination::Code {
                address: 0x1010,
                owner: 0x1000
            })
        );
        // Zero-fill data stays data; unmapped addresses have no destination.
        assert_eq!(
            resolve(&info, 0x4010, 1, |_| Some(0x1000)),
            Some(Destination::Data {
                address: 0x4010,
                length: 1
            })
        );
        assert_eq!(resolve(&info, 0x9000, 1, |_| Some(0x1000)), None);
    }

    fn reservation(store: &mut FunctionResults, bytes: usize) -> TransientReservation {
        store.reserve_transient(bytes, &[]).unwrap()
    }

    #[test]
    fn capture_copies_enabled_sources_in_key_order_within_frame_limits() {
        let mut store = FunctionResults::default();
        let functions: Vec<_> = (0..20_000u64)
            .map(|i| FunctionInfo {
                address: 0x1000 + i,
                name: format!("f{i}"),
            })
            .collect();
        let mut annotations = BTreeMap::new();
        annotations.insert(
            0x10,
            Annotation {
                label: "lbl".into(),
                comment: String::new(),
                pre_comment: String::new(),
                decoded: Vec::new(),
                ..Default::default()
            },
        );
        annotations.insert(
            0x20,
            Annotation {
                label: String::new(),
                comment: "note".into(),
                pre_comment: String::new(),
                decoded: Vec::new(),
                ..Default::default()
            },
        );
        let strings = vec![StringEntry {
            length: None,
            address: 0x30,
            text: "hello".into(),
            encoding: "ascii".into(),
        }];
        let input = CaptureInput {
            functions: &functions,
            names: &|_| TextProvenance::Live,
            annotations: Some(&annotations),
            strings: &strings,
            strings_provenance: TextProvenance::Saved,
        };
        let lease = reservation(&mut store, crate::search_text::TEXT_CORPUS_BASE_BYTES);
        let mut capture = Capture::new(lease, TextSources::ALL).unwrap();
        let mut admit = |token: &TransientReservation, n| store.grow_transient(token, n, &[]);
        // 20,000 names exceed one frame's 8,192-record slice.
        assert!(!capture.step(&input, Duration::from_secs(60), &mut admit));
        assert_eq!(capture.builder.records(), MAX_SEARCH_CAPTURE_RECORDS);
        let mut frames = 1;
        loop {
            frames += 1;
            if capture.step(&input, Duration::from_secs(60), &mut admit) {
                break;
            }
        }
        assert_eq!(frames, 3);
        // Names, the one nonempty label, the one nonempty comment, one string.
        assert_eq!(capture.builder.records(), 20_003);

        // Disabled sources are skipped without copying.
        let lease = reservation(&mut store, crate::search_text::TEXT_CORPUS_BASE_BYTES);
        let mut capture = Capture::new(
            lease,
            TextSources(TextSources::COMMENTS.0 | TextSources::STRINGS.0),
        )
        .unwrap();
        let mut admit = |token: &TransientReservation, n| store.grow_transient(token, n, &[]);
        assert!(capture.step(&input, Duration::from_secs(60), &mut admit));
        assert_eq!(capture.builder.records(), 2);
    }

    #[test]
    fn capture_records_each_name_with_its_own_provenance() {
        let mut store = FunctionResults::default();
        let functions = [
            FunctionInfo {
                address: 0x1000,
                name: "replayed".into(),
            },
            FunctionInfo {
                address: 0x2000,
                name: "recovered".into(),
            },
        ];
        let input = CaptureInput {
            functions: &functions,
            names: &|f| {
                if f.address == 0x1000 {
                    TextProvenance::Saved
                } else {
                    TextProvenance::Live
                }
            },
            annotations: None,
            strings: &[],
            strings_provenance: TextProvenance::Live,
        };
        let lease = reservation(&mut store, crate::search_text::TEXT_CORPUS_BASE_BYTES);
        let mut capture = Capture::new(lease, TextSources::NAMES).unwrap();
        let mut admit = |token: &TransientReservation, n| store.grow_transient(token, n, &[]);
        assert!(capture.step(&input, Duration::from_secs(60), &mut admit));
        let corpus = capture.into_builder().finish(
            None,
            None,
            [crate::search_text::SourceStatus::Available; 6],
        );
        let spec = crate::search_text::TextSearchSpec {
            query: "re".into(),
            match_case: false,
            sources: TextSources::NAMES,
        };
        let binding = crate::search_text::TextBinding {
            binary_sha256: "a".repeat(64),
            generation: 1,
            search_id: 1,
            annotation_revision: 1,
            inventory_revision: 1,
            symbol_revision: 1,
            linkage_revision: 1,
            strings_revision: 1,
            symbol_digest: None,
            linkage_digest: None,
        };
        let mut job = crate::search_text::TextJob::start(
            corpus,
            spec,
            binding,
            reservation(&mut store, crate::search_text::TEXT_JOB_RESERVATION_BYTES),
        )
        .unwrap();
        let result = loop {
            if let Some(result) = job.try_finish().unwrap() {
                break result;
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        let provenance: Vec<_> = result
            .hits
            .iter()
            .map(|hit| (hit.address, hit.provenance))
            .collect();
        assert_eq!(
            provenance,
            [
                (Some(0x1000), TextProvenance::Saved),
                (Some(0x2000), TextProvenance::Live)
            ]
        );
    }

    #[test]
    fn text_search_finds_all_comment_kinds_in_address_and_kind_order() {
        let mut store = FunctionResults::default();
        // Fill every kind across multiple capture frames. Resuming at a
        // kind boundary must not skip the last address or duplicate hits.
        let max = crate::session::MAX_ANNOTATIONS as u64;
        let annotations: BTreeMap<u64, Annotation> = (0..max)
            .map(|address| {
                let needle = address == 0x10 || address == max - 1;
                let annotation = Annotation {
                    comment: if needle {
                        "é needle".into()
                    } else {
                        format!("c{address}")
                    },
                    pre_comment: if needle {
                        "日 Needle".into()
                    } else {
                        format!("p{address}")
                    },
                    post_comment: if needle {
                        "🎯 NEEDLE".into()
                    } else {
                        format!("after{address}")
                    },
                    plate_comment: if needle {
                        "Needle heading".into()
                    } else {
                        format!("plate{address}")
                    },
                    ..Default::default()
                };
                (address, annotation)
            })
            .collect();
        let input = CaptureInput {
            functions: &[],
            names: &|_| TextProvenance::Live,
            annotations: Some(&annotations),
            strings: &[],
            strings_provenance: TextProvenance::Live,
        };
        let lease = reservation(&mut store, crate::search_text::TEXT_CORPUS_BASE_BYTES);
        let mut capture = Capture::new(lease, TextSources::COMMENTS).unwrap();
        let mut admit = |token: &TransientReservation, n| store.grow_transient(token, n, &[]);
        let mut frames = 0;
        while !capture.step(&input, Duration::from_secs(60), &mut admit) {
            frames += 1;
        }
        let count = 4 * max as usize;
        assert!(frames >= count.div_ceil(MAX_SEARCH_CAPTURE_RECORDS) - 1);
        assert_eq!(capture.builder.records(), count);
        let corpus = capture.into_builder().finish(
            None,
            None,
            [crate::search_text::SourceStatus::Available; 6],
        );
        let spec = crate::search_text::TextSearchSpec {
            query: "needle".into(),
            match_case: false,
            sources: TextSources::COMMENTS,
        };
        let binding = crate::search_text::TextBinding {
            binary_sha256: "a".repeat(64),
            generation: 1,
            search_id: 1,
            annotation_revision: 1,
            inventory_revision: 1,
            symbol_revision: 1,
            linkage_revision: 1,
            strings_revision: 1,
            symbol_digest: None,
            linkage_digest: None,
        };
        let mut job = crate::search_text::TextJob::start(
            corpus,
            spec,
            binding,
            reservation(&mut store, crate::search_text::TEXT_JOB_RESERVATION_BYTES),
        )
        .unwrap();
        let result = loop {
            if let Some(result) = job.try_finish().unwrap() {
                break result;
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        use crate::search_text::TextSourceKey::{Comment, PlateComment, PostComment, PreComment};
        let hits: Vec<_> = result
            .hits
            .iter()
            .map(|hit| (hit.key, hit.address, hit.text_range.clone()))
            .collect();
        assert_eq!(
            hits,
            [
                (Comment(0x10), Some(0x10), 3..9),
                (PreComment(0x10), Some(0x10), 4..10),
                (PostComment(0x10), Some(0x10), 5..11),
                (PlateComment(0x10), Some(0x10), 0..6),
                (Comment(max - 1), Some(max - 1), 3..9),
                (PreComment(max - 1), Some(max - 1), 4..10),
                (PostComment(max - 1), Some(max - 1), 5..11),
                (PlateComment(max - 1), Some(max - 1), 0..6),
            ]
        );
    }

    #[test]
    fn oversized_fields_wait_for_a_fresh_slice_and_refused_admission_stops() {
        let mut store = FunctionResults::default();
        let big = "c".repeat(60 * 1024);
        let annotations: BTreeMap<u64, Annotation> = (0..40u64)
            .map(|address| {
                (
                    address,
                    Annotation {
                        label: String::new(),
                        comment: big.clone(),
                        pre_comment: String::new(),
                        decoded: Vec::new(),
                        ..Default::default()
                    },
                )
            })
            .collect();
        let input = CaptureInput {
            functions: &[],
            names: &|_| TextProvenance::Live,
            annotations: Some(&annotations),
            strings: &[],
            strings_provenance: TextProvenance::Live,
        };
        let lease = reservation(&mut store, crate::search_text::TEXT_CORPUS_BASE_BYTES);
        let mut capture = Capture::new(lease, TextSources::COMMENTS).unwrap();
        let mut admit = |token: &TransientReservation, n| store.grow_transient(token, n, &[]);
        assert!(!capture.step(&input, Duration::from_secs(60), &mut admit));
        // 1 MiB per frame holds 17 whole 60 KiB comments; the 18th waits.
        assert_eq!(capture.builder.records(), 17);
        assert!(!capture.step(&input, Duration::from_secs(60), &mut admit));
        assert_eq!(capture.builder.records(), 34);

        // A refused growth stops capture without copying part of a record.
        let lease = reservation(&mut store, crate::search_text::TEXT_CORPUS_BASE_BYTES);
        let mut capture = Capture::new(lease, TextSources::COMMENTS).unwrap();
        let mut granted = 0;
        let mut admit = |_: &TransientReservation, _| {
            granted += 1;
            granted <= 3
        };
        assert!(capture.step(&input, Duration::from_secs(60), &mut admit));
        assert_eq!(capture.builder.records(), 3);
    }
}
