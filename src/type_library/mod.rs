//! Bounded, data-only type exchange. All decoding, layout, dependency work
//! and file operations here run on a background thread in the desktop.
//! Imported references always resolve to built-ins or project-local records.
mod archive;
mod c;
mod debug;
mod graph;
mod import;
mod standard;

pub use archive::{Export, export, load, read_header};
pub use c::{Header, MAX_HEADER_BYTES, MAX_HEADERS, parse_headers, parse_preprocessed_headers};
pub use import::{Decision, ImportOptions, ImportPlan, ImportRow};
pub use standard::Standard;

use crate::type_store::{
    Abi, CategoryId, TypeId, TypeStore,
    history::ProjectTypes,
    sources::{Provenance, Sources},
};
use std::collections::BTreeMap;

/// A read-only snapshot, independent of the source file. A header may use
/// existing declarations from the exact project snapshot it was parsed with.
#[derive(Debug)]
pub struct Catalog {
    abi: Abi,
    label: String,
    store: TypeStore,
    sources: Sources,
    diagnostics: Vec<String>,
    binding: Option<(ProjectTypes, CategoryId)>,
    // Local dependencies resolved while parsing, never read from a library.
    pinned: BTreeMap<TypeId, TypeId>,
}

impl Catalog {
    pub(crate) fn ghidra(store: TypeStore, abi: Abi, digest: String) -> Result<Self, String> {
        use crate::type_store::sources::{self, Source, SourceKind};
        let source = Source {
            kind: SourceKind::Library,
            name: "Ghidra migration".into(),
            version: Some("1.0.0".into()),
            sha256: digest.clone(),
            line: None,
        };
        let mut sources = Sources::new();
        for record in store.records() {
            sources.insert(
                record.id,
                Provenance::copied(None, 0, source.clone(), record.revision)?,
            );
        }
        sources::encode(&store, &sources, abi)?;
        Ok(Self {
            abi,
            label: format!("Ghidra XML · SHA-256 {digest}"),
            store,
            sources,
            diagnostics: vec![],
            binding: None,
            pinned: Default::default(),
        })
    }

    pub fn abi(&self) -> Abi {
        self.abi
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn diagnostics(&self) -> &[String] {
        &self.diagnostics
    }

    pub fn store(&self) -> &TypeStore {
        &self.store
    }

    pub fn provenance(&self, id: TypeId) -> Option<&Provenance> {
        self.sources.get(&id)
    }

    /// Definitions available for selection, excluding project dependencies.
    pub fn ids(&self) -> impl ExactSizeIterator<Item = TypeId> + '_ {
        self.sources.keys().copied()
    }
}

#[cfg(test)]
mod tests;
