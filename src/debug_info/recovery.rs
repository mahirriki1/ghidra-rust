//! Recovery is an explicit read-only operation on a worker's immutable
//! snapshot. The desktop receives a bounded definition store, never DIEs,
//! CodeView records, file paths to follow or assignments to install.
mod dwarf;
pub(super) mod graph;
#[cfg(test)]
mod tests;

use super::{DebugFormat, DebugIndex, DebugStatus, DebugSummary};
use crate::type_store::{Abi, MAX_STORE_BYTES, TypeId, TypeStore};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub(crate) const MAX_CONTENTS: usize = MAX_STORE_BYTES.div_ceil(3) * 4;
pub(crate) const MAX_RECORDS: usize = 2048;
pub(crate) const MAX_NOTICES: usize = 64;
const MAX_NOTICE_BYTES: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Embedded,
    Companion,
}

/// Also checked by the receiver. A binary fingerprint alone does not bind
/// a companion, and a project source hint never authorizes opening a file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    #[serde(deserialize_with = "crate::bounded::string::<_, 64>")]
    pub binary_sha256: String,
    #[serde(deserialize_with = "crate::bounded::string::<_, 96>")]
    pub debug_state: String,
    pub source: Source,
    #[serde(deserialize_with = "crate::bounded::string::<_, 64>")]
    pub source_sha256: String,
    pub format: DebugFormat,
}

impl Binding {
    pub fn new(
        image: &str,
        state: &str,
        companion: Option<&super::companion::DebugSource>,
        source: Source,
    ) -> Result<Self, String> {
        if !crate::search::valid_digest(image) || state.is_empty() || state.len() > 96 {
            return Err("Enable debug info and open a binary with matching debug data".into());
        }
        let (source_sha256, format) = match source {
            Source::Embedded => (image.to_owned(), DebugFormat::Dwarf),
            Source::Companion => {
                let file = companion.ok_or("No verified debug companion is loaded")?;
                file.validate()?;
                (file.sha256.clone(), file.format())
            }
        };
        Ok(Self {
            binary_sha256: image.to_owned(),
            debug_state: state.to_owned(),
            source,
            source_sha256,
            format,
        })
    }

    fn check(&self, image: &str, summary: Option<&DebugSummary>) -> Result<(), String> {
        let summary = summary.ok_or("No debug information is available")?;
        if &Self::new(image, &summary.state, summary.source.as_ref(), self.source)? != self {
            return Err("Debug type request does not match the active binary and source".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recovered {
    binding: Binding,
    #[serde(deserialize_with = "crate::bounded::string::<_, MAX_CONTENTS>")]
    contents: String,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_RECORDS>")]
    locations: Vec<(TypeId, u32)>,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_NOTICES>")]
    notices: Vec<String>,
}

pub(crate) struct Definitions {
    pub store: TypeStore,
    pub locations: BTreeMap<TypeId, u32>,
    pub notices: Vec<String>,
}

impl Recovered {
    fn encode(binding: Binding, abi: Abi, data: Definitions) -> Result<Self, String> {
        if data.store.is_empty() {
            return Err(data.notices.first().cloned().unwrap_or_else(|| {
                "No supported aggregate declarations found in this debug source".into()
            }));
        }
        Ok(Self {
            binding,
            contents: STANDARD.encode(data.store.encode(abi)?),
            locations: data.locations.into_iter().collect(),
            notices: data.notices,
        })
    }

    pub(crate) fn decode(self, expected: &Binding, abi: Abi) -> Result<Definitions, String> {
        if &self.binding != expected
            || self.contents.len() > MAX_CONTENTS
            || self.locations.is_empty()
            || self.locations.len() > MAX_RECORDS
            || self.notices.len() > MAX_NOTICES
            || self
                .notices
                .iter()
                .any(|s| s.is_empty() || s.len() > MAX_NOTICE_BYTES || s.contains(char::is_control))
        {
            return Err("Invalid or stale debug type response".into());
        }
        let bytes = STANDARD
            .decode(self.contents)
            .map_err(|_| "Malformed debug definitions")?;
        let store = TypeStore::decode(&bytes, abi)?;
        // The producer allocates stubs in DIE/TPI order. Do not accept
        // forged aliases, origin overrides or extra categories from IPC.
        if store.has_assignments()
            || store.categories().next().is_some()
            || store.len() != self.locations.len()
            || !self.locations.is_sorted_by(|a, b| a.1 < b.1)
            || !store
                .records()
                .zip(&self.locations)
                .all(|(r, (id, location))| {
                    use crate::type_store::{Kind, Origin, Packing};
                    r.id == *id
                        && r.conflict_base.is_none()
                        && r.origin == Origin::User
                        && r.overrides.is_none()
                        && match self.binding.format {
                            DebugFormat::Pdb => super::pdb::Pdb::valid_type_index(*location),
                            DebugFormat::Dwarf => (1..crate::analysis::MAX_IMAGE_BYTES)
                                .contains(&u64::from(*location)),
                        }
                        && match &r.kind {
                            Kind::Struct(c) | Kind::Union(c) => c.packing == Packing::Disabled,
                            Kind::Enum { .. } | Kind::Opaque(_) => true,
                            _ => false,
                        }
                })
        {
            return Err(
                "Debug source must identify each definition and contain no assignments".into(),
            );
        }
        Ok(Definitions {
            store,
            locations: self.locations.into_iter().collect(),
            notices: self.notices,
        })
    }
}

impl DebugIndex {
    pub(crate) fn recover(
        &self,
        image: &str,
        binding: Binding,
        abi: Abi,
    ) -> Result<Recovered, String> {
        binding.check(image, self.summary.as_ref())?;
        let owner = match binding.source {
            Source::Embedded => self.embedded.as_deref().unwrap_or(self),
            Source::Companion => self,
        };
        let summary = owner
            .summary
            .as_ref()
            .ok_or("No embedded DWARF sections were found")?;
        if summary.format != binding.format || summary.status == DebugStatus::Unsupported {
            return Err("The requested debug format or encoding is unsupported".into());
        }
        let mut graph = graph::Graph::new(abi);
        if summary.status == DebugStatus::Partial {
            graph.notice("Debug indexing was partial. Only verified records are available.".into());
        }
        match summary.format {
            DebugFormat::Dwarf => dwarf::collect(owner, &mut graph)?,
            DebugFormat::Pdb => owner
                .pdb
                .as_ref()
                .ok_or("No PDB type stream")?
                .collect(&mut graph)?,
        }
        Recovered::encode(binding, abi, graph.finish()?)
    }
}
