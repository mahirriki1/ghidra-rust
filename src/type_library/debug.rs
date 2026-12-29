//! Accepted debug records are copied into the same reviewable catalog as
//! headers. Location labels are descriptive and never interpreted as paths.
use super::Catalog;
use crate::{
    debug_info::{
        DebugFormat,
        recovery::{Binding, Recovered},
    },
    type_store::{
        Abi,
        sources::{self, Provenance, Source, SourceKind, Sources},
    },
};

impl Catalog {
    pub(super) fn is_debug_source(&self) -> bool {
        self.sources.values().next().is_some_and(|p| {
            p.sources.len() == 1 && matches!(p.sources[0].kind, SourceKind::Dwarf | SourceKind::Pdb)
        })
    }

    pub fn from_debug(reply: Recovered, expected: &Binding, abi: Abi) -> Result<Self, String> {
        let definitions = reply.decode(expected, abi)?;
        let (kind, label, unit) = match expected.format {
            DebugFormat::Dwarf => (SourceKind::Dwarf, "DWARF", "DIE"),
            DebugFormat::Pdb => (SourceKind::Pdb, "PDB", "TPI"),
        };
        let mut sources = Sources::new();
        for (&id, &location) in &definitions.locations {
            let record = definitions
                .store
                .get(id)
                .ok_or("Unknown debug type identity")?;
            let source = Source {
                kind,
                name: format!("{label} {unit} {location:#x}"),
                sha256: expected.source_sha256.clone(),
                version: None,
                line: None,
            };
            source.validate()?;
            sources.insert(id, Provenance::copied(None, 0, source, record.revision)?);
        }
        sources::encode(&definitions.store, &sources, abi)?;
        Ok(Self {
            abi,
            label: format!("{label} · SHA-256 {}", expected.source_sha256),
            store: definitions.store,
            sources,
            diagnostics: definitions.notices,
            binding: None,
            pinned: Default::default(),
        })
    }
}
