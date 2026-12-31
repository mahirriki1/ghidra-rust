//! Validated function results with their prepared, reusable presentation data:
//! the ordered listing index, graph geometry, line ranges, and highlighting.
//! Camera, selection, scroll requests and egui ids are deliberately absent.

use sha2::{Digest, Sha256};
use std::sync::Arc;

use crate::graph::GraphGeometry;
use crate::highlight::{Fold, HighlightedCode, MAX_FOLDS};
use crate::model::{CodeMapping, FunctionView, Instruction, MAX_DECOMPILED_BYTES, SectionInfo};
use crate::result_store::{Bytes, Retained};
use crate::semantic::SemanticInfo;

/// Decompiler display rows; longer output stays copyable but is not listed.
const MAX_CODE_LINES: usize = 20_000;

/// Address-ordered, de-duplicated `(block, instruction)` positions into the
/// view's own blocks. The first block containing an address wins.
pub struct ListingIndex(Box<[(u32, u32)]>);

impl ListingIndex {
    pub fn new(view: &FunctionView) -> Self {
        let mut rows: Vec<(u64, u32, u32)> = Vec::new();
        for (block, instructions) in view.blocks.iter().enumerate() {
            let Ok(block) = u32::try_from(block) else {
                break;
            };
            for (index, instruction) in instructions.instructions.iter().enumerate() {
                let Ok(index) = u32::try_from(index) else {
                    break;
                };
                rows.push((instruction.address, block, index));
            }
        }
        // Stable: equal addresses keep block order, so the first one wins.
        rows.sort_by_key(|row| row.0);
        rows.dedup_by_key(|row| row.0);
        Self(rows.into_iter().map(|(_, b, i)| (b, i)).collect())
    }

    /// The listing of `view`, which must be the view this index was built from.
    pub fn listing<'a>(&'a self, view: &'a FunctionView) -> Listing<'a> {
        Listing {
            view,
            index: &self.0,
        }
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The listing of one prepared graph.
#[derive(Clone, Copy)]
pub struct Listing<'a> {
    view: &'a FunctionView,
    index: &'a [(u32, u32)],
}

static EMPTY_VIEW: FunctionView = FunctionView {
    address: 0,
    blocks: Vec::new(),
    edges: Vec::new(),
    calls: Vec::new(),
    warnings: Vec::new(),
};

impl Listing<'static> {
    pub fn empty() -> Self {
        Self {
            view: &EMPTY_VIEW,
            index: &[],
        }
    }
}

impl<'a> Listing<'a> {
    pub fn len(&self) -> usize {
        self.index.len()
    }

    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    pub fn get(&self, row: usize) -> Option<&'a Instruction> {
        let &(block, index) = self.index.get(row)?;
        self.view
            .blocks
            .get(block as usize)?
            .instructions
            .get(index as usize)
    }

    pub fn last(&self) -> Option<&'a Instruction> {
        self.len().checked_sub(1).and_then(|row| self.get(row))
    }

    /// The row of exactly `address`, by binary search.
    pub fn position(&self, address: u64) -> Option<usize> {
        let row = self.partition(address);
        (self.get(row)?.address == address).then_some(row)
    }

    pub fn contains(&self, address: u64) -> bool {
        self.position(address).is_some()
    }

    pub fn iter(&self) -> impl Iterator<Item = &'a Instruction> + 'a {
        let listing = *self;
        (0..listing.len()).filter_map(move |row| listing.get(row))
    }

    fn partition(&self, address: u64) -> usize {
        let (mut low, mut high) = (0, self.len());
        while low < high {
            let middle = low + (high - low) / 2;
            if self.get(middle).is_some_and(|i| i.address < address) {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        low
    }
}

/// The immutable part shared by a graph and the Program listing. Keep the
/// index attached to its exact view, independent of the graph's geometry.
pub(crate) struct IndexedView {
    view: FunctionView,
    index: ListingIndex,
    retained: Option<usize>,
}

impl IndexedView {
    const ALLOCATION: usize = size_of::<Self>() + 2 * size_of::<usize>();

    pub(crate) fn new(view: FunctionView) -> Self {
        let index = ListingIndex::new(&view);
        // Calculate once, on the thread preparing the immutable rows.
        let retained = Bytes::of::<()>()
            .plus(Self::ALLOCATION)
            .add_total(view_bytes(&view))
            .slots::<(u32, u32)>(index.len())
            .total();
        Self {
            view,
            index,
            retained,
        }
    }

    pub(crate) fn view(&self) -> &FunctionView {
        &self.view
    }

    pub(crate) fn listing(&self) -> Listing<'_> {
        self.index.listing(&self.view)
    }
}

impl Retained for IndexedView {
    fn retained_bytes(&self) -> Option<usize> {
        self.retained
    }
}

/// A validated graph reply with its listing index and base geometry.
pub struct PreparedGraph {
    rows: Arc<IndexedView>,
    geometry: Arc<GraphGeometry>,
    x64: Box<[crate::insights::Insight]>,
}

impl PreparedGraph {
    /// Validates a live graph against the verified image before constructing
    /// indexes or reusable geometry. Used by headless clients and profilers.
    pub fn validate(view: FunctionView, info: &crate::model::BinaryInfo) -> Result<Self, String> {
        let ranges = crate::selection::MappedRanges::new(&info.sections)?;
        crate::project::validate_view(&view, &ranges, info)?;
        Ok(Self::new(view))
    }

    /// `view` must already have passed reply or project validation.
    pub fn new(view: FunctionView) -> Self {
        Self::prepare(view, &|| false).expect("never cancelled")
    }

    /// As [`Self::new`], polling `cancelled` between phases; the desktop runs
    /// this on its presentation thread.
    pub fn prepare(view: FunctionView, cancelled: &dyn Fn() -> bool) -> Option<Self> {
        let geometry = crate::performance::span("gui_graph_geometry");
        let rows = Arc::new(IndexedView::new(view));
        if cancelled() {
            return None;
        }
        let empty = std::collections::BTreeMap::new();
        let prepared = Self {
            x64: crate::insights::scan(rows.view()).into_boxed_slice(),
            geometry: Arc::new(GraphGeometry::prepare(
                rows.view(),
                &empty,
                &empty,
                cancelled,
            )?),
            rows,
        };
        geometry.finish(prepared.view().blocks.len() as u64);
        Some(prepared)
    }

    /// A conservative charge for preparing `view`, before any allocation.
    pub fn estimated_bytes(view: &FunctionView) -> usize {
        let instructions = view
            .blocks
            .iter()
            .map(|block| block.instructions.len())
            .fold(0usize, usize::saturating_add);
        view_bytes(view)
            .unwrap_or(usize::MAX)
            .saturating_add(size_of::<Self>() + IndexedView::ALLOCATION)
            .saturating_add(instructions.saturating_mul(size_of::<(u32, u32)>()))
            .saturating_add(
                instructions.min(crate::insights::MAX_ROWS) * size_of::<crate::insights::Insight>(),
            )
            .saturating_add(GraphGeometry::estimated_bytes(view, 0))
    }

    pub fn view(&self) -> &FunctionView {
        self.rows.view()
    }

    pub fn address(&self) -> u64 {
        self.view().address
    }

    pub fn listing(&self) -> Listing<'_> {
        self.rows.listing()
    }

    pub(crate) fn indexed_view(&self) -> Arc<IndexedView> {
        self.rows.clone()
    }

    pub fn insights(&self, architecture: &str) -> &[crate::insights::Insight] {
        if architecture == "x86-64" {
            &self.x64
        } else {
            &[]
        }
    }

    pub fn geometry(&self) -> Arc<GraphGeometry> {
        self.geometry.clone()
    }
}

impl Retained for PreparedGraph {
    fn retained_bytes(&self) -> Option<usize> {
        Bytes::of::<Self>()
            .add_total(self.rows.retained_bytes())
            .slots::<crate::insights::Insight>(self.x64.len())
            .add_total(self.geometry.retained_bytes())
            .total()
    }
}

/// Allocation capacity owned by a function view, excluding itself.
pub fn view_bytes(view: &FunctionView) -> Option<usize> {
    let mut bytes = Bytes::of::<()>()
        .slots::<crate::model::BasicBlock>(view.blocks.capacity())
        .slots::<crate::model::Edge>(view.edges.capacity())
        .slots::<crate::model::CallSite>(view.calls.capacity())
        .slots::<String>(view.warnings.capacity());
    for block in &view.blocks {
        bytes = bytes.slots::<Instruction>(block.instructions.capacity());
        for instruction in &block.instructions {
            bytes = bytes
                .plus(instruction.bytes.capacity())
                .plus(instruction.mnemonic.capacity())
                .plus(instruction.operands.capacity());
        }
    }
    for warning in &view.warnings {
        bytes = bytes.plus(warning.capacity());
    }
    bytes.total()
}

#[cfg(test)]
thread_local! {
    static PREPARED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Test counter: decompilations this thread prepared (lines and
/// highlighting built).
#[cfg(test)]
pub(crate) fn prepared_count() -> usize {
    PREPARED.get()
}

/// One indivisible decompilation: text, mappings, semantic tokens/locals,
/// inferred prototype and warnings, with derived line ranges and highlighting.
/// Text and mappings are never combined from different replies.
pub struct PreparedDecompilation {
    address: u64,
    source: Arc<PreparedSource>,
    mappings: Arc<[CodeMapping]>,
    semantics: SemanticInfo,
}

struct PreparedSource {
    text: String,
    lines: Box<[(usize, usize)]>,
    folds: Box<[Fold]>,
    digest: [u8; 32],
    highlighted: HighlightedCode,
}

impl PreparedDecompilation {
    /// Checks the size budget and exact mapping bounds before preparing.
    /// Semantic metadata is validated by the worker reader and project loader.
    pub fn validate(
        address: u64,
        text: String,
        mappings: Vec<CodeMapping>,
        semantics: SemanticInfo,
        sections: &[SectionInfo],
    ) -> Result<Self, DecompilationError> {
        if text.len() > MAX_DECOMPILED_BYTES {
            return Err(DecompilationError::Oversized);
        }
        crate::selection::validate_mappings(&text, &mappings, sections)
            .map_err(DecompilationError::Mappings)?;
        semantics
            .validate(&text, address, sections)
            .map_err(DecompilationError::Mappings)?;
        Ok(Self::prepare(address, text, mappings, semantics))
    }

    /// Conservative preparation bound, including worst-case syntax spans and
    /// display rows. Call before constructing a batch of restored functions.
    pub fn estimated_bytes(
        text: &String,
        mappings: &[CodeMapping],
        semantics: &SemanticInfo,
    ) -> usize {
        let mut bytes = Bytes::of::<Self>()
            .plus(std::mem::size_of::<PreparedSource>())
            .plus(text.capacity())
            .slots::<CodeMapping>(mappings.len())
            .slots::<(usize, usize)>(text.len().min(MAX_CODE_LINES))
            .slots::<Fold>(text.len().min(MAX_FOLDS))
            .plus(HighlightedCode::estimated_bytes(text))
            .add_total(semantic_bytes(semantics));
        for mapping in mappings {
            bytes = bytes.slots::<u64>(mapping.addresses.capacity());
        }
        bytes.total().unwrap_or(usize::MAX)
    }

    /// Prepares already-validated output.
    pub(crate) fn prepare(
        address: u64,
        text: String,
        mappings: Vec<CodeMapping>,
        semantics: SemanticInfo,
    ) -> Self {
        #[cfg(test)]
        PREPARED.set(PREPARED.get() + 1);
        let highlighting = crate::performance::span("gui_highlighting");
        let highlighted = HighlightedCode::new(&text);
        highlighting.finish(text.len() as u64);
        let mut offset = 0;
        let lines: Box<[_]> = text
            .split_inclusive('\n')
            .take(MAX_CODE_LINES)
            .map(|line| {
                let range = (offset, offset + line.len());
                offset += line.len();
                range
            })
            .collect();
        let folds = highlighted.folds(&text, &lines);
        let digest = Sha256::digest(text.as_bytes()).into();
        Self {
            address,
            source: Arc::new(PreparedSource {
                text,
                lines,
                folds,
                digest,
                highlighted,
            }),
            mappings: mappings.into(),
            semantics,
        }
    }

    /// The same text with other mappings and semantics, validated against
    /// it, reusing its line ranges and highlighting instead of preparing
    /// them again.
    pub(crate) fn rebind(
        &self,
        mappings: Vec<CodeMapping>,
        semantics: SemanticInfo,
        sections: &[SectionInfo],
    ) -> Result<Self, DecompilationError> {
        crate::selection::validate_mappings(self.text(), &mappings, sections)
            .map_err(DecompilationError::Mappings)?;
        semantics
            .validate(self.text(), self.address, sections)
            .map_err(DecompilationError::Mappings)?;
        Ok(Self {
            address: self.address,
            source: Arc::clone(&self.source),
            mappings: mappings.into(),
            semantics,
        })
    }

    pub fn address(&self) -> u64 {
        self.address
    }

    pub fn text(&self) -> &str {
        &self.source.text
    }

    pub fn mappings(&self) -> &Arc<[CodeMapping]> {
        &self.mappings
    }

    pub fn semantics(&self) -> &SemanticInfo {
        &self.semantics
    }

    pub fn lines(&self) -> &[(usize, usize)] {
        &self.source.lines
    }

    pub fn highlighted(&self) -> &HighlightedCode {
        &self.source.highlighted
    }

    pub(crate) fn folds(&self) -> &[Fold] {
        &self.source.folds
    }

    /// Presentation preferences only. Matching text never restores a
    /// selection or supplies a missing instruction or token identity.
    pub(crate) fn display_key(&self) -> (u64, [u8; 32]) {
        (self.address, self.source.digest)
    }
}

impl Retained for PreparedDecompilation {
    fn retained_bytes(&self) -> Option<usize> {
        let mut bytes = Bytes::of::<Self>()
            // Charge each retained result conservatively, even when its
            // source is shared with a display-only baseline.
            .plus(std::mem::size_of::<PreparedSource>())
            .plus(self.source.text.capacity())
            .slots::<CodeMapping>(self.mappings.len())
            .slots::<(usize, usize)>(self.source.lines.len())
            .slots::<Fold>(self.source.folds.len())
            .add_total(self.source.highlighted.retained_bytes())
            .add_total(semantic_bytes(&self.semantics));
        for mapping in self.mappings.iter() {
            bytes = bytes.slots::<u64>(mapping.addresses.capacity());
        }
        bytes.total()
    }
}

/// Heap allocations owned by semantic output, also retained by saved graph jobs.
pub(crate) fn semantic_bytes(semantics: &SemanticInfo) -> Option<usize> {
    let mut bytes = Bytes::of::<()>()
        .slots::<crate::semantic::SemanticToken>(semantics.tokens.capacity())
        .slots::<crate::semantic::GlobalToken>(semantics.globals.capacity())
        .slots::<crate::semantic::IntegerToken>(semantics.integers.capacity())
        .slots::<crate::semantic::RecoveryFact>(semantics.recovery.capacity())
        .slots::<crate::semantic::LocalVariable>(semantics.locals.capacity())
        .slots::<String>(semantics.warnings.capacity());
    for local in &semantics.locals {
        bytes = bytes
            .plus(local.name.capacity())
            .plus(local.identity.engine.capacity())
            .plus(local.identity.verification.capacity());
    }
    for warning in &semantics.warnings {
        bytes = bytes.plus(warning.capacity());
    }
    if let Some(prototype) = &semantics.prototype {
        bytes = bytes
            .slots::<crate::signatures::InferredSignature>(1)
            .slots::<crate::signatures::InferredParameter>(prototype.parameters.capacity())
            .slots::<String>(prototype.unsupported.capacity())
            .plus(prototype.abi.capacity());
        if let crate::signatures::ArgumentMode::Registers(registers) = &prototype.arguments {
            bytes = bytes.slots::<crate::signatures::ArgumentRegister>(registers.capacity());
        }
        for parameter in &prototype.parameters {
            bytes = bytes.plus(parameter.name.capacity());
        }
        for note in &prototype.unsupported {
            bytes = bytes.plus(note.capacity());
        }
    }
    bytes.total()
}

#[derive(Debug)]
pub enum DecompilationError {
    /// The text exceeds the 2 MiB reply limit.
    Oversized,
    Mappings(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::BasicBlock;

    fn instruction(address: u64, mnemonic: &str) -> Instruction {
        Instruction {
            address,
            bytes: vec![0x90],
            mnemonic: mnemonic.into(),
            operands: String::new(),
        }
    }

    #[test]
    fn listing_index_orders_blocks_and_keeps_the_first_duplicate() {
        let view = FunctionView {
            address: 0x1000,
            blocks: vec![
                BasicBlock {
                    address: 0x1008,
                    instructions: vec![instruction(0x1008, "first"), instruction(0x100c, "ret")],
                },
                BasicBlock {
                    address: 0x1000,
                    instructions: vec![instruction(0x1000, "push"), instruction(0x1008, "second")],
                },
            ],
            edges: vec![],
            calls: vec![],
            warnings: vec![],
        };
        let graph = PreparedGraph::new(view);
        let listing = graph.listing();
        let rows: Vec<_> = listing
            .iter()
            .map(|i| (i.address, i.mnemonic.as_str()))
            .collect();
        assert_eq!(rows, [(0x1000, "push"), (0x1008, "first"), (0x100c, "ret")]);
        assert_eq!(listing.position(0x1008), Some(1));
        assert_eq!(listing.position(0x1004), None);
        assert_eq!(listing.position(0x2000), None);
        assert_eq!(listing.last().unwrap().address, 0x100c);
        assert!(graph.retained_bytes().unwrap() > size_of::<PreparedGraph>());
    }

    #[test]
    fn decompilation_is_validated_as_one_unit() {
        let sections = [SectionInfo {
            arm_mode: None,
            name: ".text".into(),
            address: 0x1000,
            size: 0x100,
            file_size: 0x100,
            file_offset: 0,
            executable: true,
        }];
        let text = "int f() {\n  return 1;\n}\n".to_string();
        let mapping = |address| CodeMapping {
            start: 12,
            end: 21,
            addresses: vec![address],
        };
        let code = PreparedDecompilation::validate(
            0x1000,
            text.clone(),
            vec![mapping(0x1004)],
            SemanticInfo::default(),
            &sections,
        )
        .unwrap();
        assert_eq!(code.lines().len(), 3);
        assert_eq!(code.mappings().len(), 1);
        assert!(code.retained_bytes().unwrap() >= text.len());
        assert!(matches!(
            PreparedDecompilation::validate(
                0x1000,
                text.clone(),
                vec![mapping(0x9000)],
                SemanticInfo::default(),
                &sections,
            ),
            Err(DecompilationError::Mappings(_))
        ));
        assert!(matches!(
            PreparedDecompilation::validate(
                0x1000,
                "x".repeat(MAX_DECOMPILED_BYTES + 1),
                vec![],
                SemanticInfo::default(),
                &sections,
            ),
            Err(DecompilationError::Oversized)
        ));
        // A successful empty result is distinct from a missing one.
        let empty = PreparedDecompilation::validate(
            0x1000,
            String::new(),
            vec![],
            Default::default(),
            &sections,
        )
        .unwrap();
        assert!(empty.text().is_empty() && empty.lines().is_empty());
    }
}
