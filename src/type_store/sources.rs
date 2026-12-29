//! Provenance of project-local copies. Never resolve a filename or archive
//! from these display-only labels. The worker receives only the type store.
use super::{Abi, MAX_TYPE_NAME, MAX_TYPE_RECORDS, TypeId, TypeStore, codec::encode_capped};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub(crate) const MAX_SOURCE_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_LINEAGE: usize = 8;
const VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    Header,
    Standard,
    Library,
    Dwarf,
    Pdb,
    /// Hash of the target ABI and the ordered, explicitly supplied batch.
    Preprocessed,
}

impl SourceKind {
    fn debug_prefix(self) -> Option<&'static str> {
        match self {
            Self::Dwarf => Some("DWARF DIE 0x"),
            Self::Pdb => Some("PDB TPI 0x"),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub kind: SourceKind,
    pub name: String,
    pub version: Option<String>,
    pub sha256: String,
    pub line: Option<u32>,
}

pub(crate) fn check_name(name: &str) -> Result<(), String> {
    if name.trim() != name
        || matches!(name, "" | "." | "..")
        || name.len() > MAX_TYPE_NAME
        || name
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | ':'))
    {
        return Err(format!(
            "A type source needs a name of 1–{MAX_TYPE_NAME} bytes without paths, control characters or edge spaces"
        ));
    }
    Ok(())
}

pub(crate) fn check_release(version: &str) -> Result<(), String> {
    if version.len() > 64 || semver::Version::parse(version).is_err() {
        return Err("Use a semantic library version such as 1.0.0 (up to 64 bytes)".into());
    }
    Ok(())
}

impl Source {
    pub(crate) fn debug(kind: SourceKind, location: u32, sha256: String) -> Result<Self, String> {
        let prefix = kind.debug_prefix().ok_or("Invalid debug source kind")?;
        let source = Self {
            kind,
            name: format!("{prefix}{location:x}"),
            sha256,
            version: None,
            line: None,
        };
        source.validate()?;
        Ok(source)
    }

    pub(crate) fn validate(&self) -> Result<(), String> {
        check_name(&self.name)?;
        // Debug provenance names encode a location. An archive may not
        // relabel an arbitrary filename or a primitive index as that record.
        if let Some(prefix) = self.kind.debug_prefix() {
            let location = self
                .name
                .strip_prefix(prefix)
                .and_then(|s| u32::from_str_radix(s, 16).ok())
                .filter(|&n| n > 0 && (self.kind != SourceKind::Pdb || n >= 0x1000));
            if location.is_none_or(|n| self.name != format!("{prefix}{n:x}")) {
                return Err("Invalid debug type source location".into());
            }
        }
        if self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err("Invalid type source SHA-256".into());
        }
        match (&self.version, self.kind) {
            (
                None,
                SourceKind::Header | SourceKind::Preprocessed | SourceKind::Dwarf | SourceKind::Pdb,
            ) => (),
            (Some(version), SourceKind::Standard | SourceKind::Library) => check_release(version)?,
            _ => return Err("Type source version does not match its kind".into()),
        }
        match (self.kind, self.line) {
            (SourceKind::Library | SourceKind::Dwarf | SourceKind::Pdb, None)
            | (SourceKind::Header | SourceKind::Preprocessed | SourceKind::Standard, Some(1..)) => {
                Ok(())
            }
            _ => Err("Invalid declaration line for type source".into()),
        }
    }

    pub fn label(&self) -> String {
        let mut label = self.name.clone();
        if let Some(version) = &self.version {
            label.push_str(&format!(" v{version}"));
        }
        if let Some(line) = self.line {
            label.push_str(&format!(" · line {line}"));
        }
        label
    }
}

/// Edits stay local. Preserve the revision at import and whether an earlier
/// project changed the definition before re-exporting it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    pub revision: u32,
    pub previously_edited: bool,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_LINEAGE>")]
    pub sources: Vec<Source>,
}

impl Provenance {
    pub(crate) fn copied(
        previous: Option<&Self>,
        old_revision: u32,
        source: Source,
        revision: u32,
    ) -> Result<Self, String> {
        let mut sources = previous.map_or_else(Vec::new, |p| p.sources.clone());
        if sources.len() >= MAX_LINEAGE {
            return Err(format!("Type source history exceeds {MAX_LINEAGE} imports"));
        }
        sources.push(source);
        Ok(Self {
            revision,
            previously_edited: previous
                .is_some_and(|p| p.previously_edited || p.revision != old_revision),
            sources,
        })
    }
}

pub(crate) type Sources = BTreeMap<TypeId, Provenance>;

#[derive(Serialize)]
struct DocumentRef<'a> {
    version: u32,
    abi: Abi,
    entries: Vec<(&'a TypeId, &'a Provenance)>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u32,
    abi: Abi,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_TYPE_RECORDS>")]
    entries: Vec<(TypeId, Provenance)>,
}

fn validate(store: &TypeStore, id: TypeId, entry: &Provenance) -> Result<(), String> {
    let record = store.get(id).ok_or("Source refers to an unknown type")?;
    if entry.revision > record.revision || !(1..=MAX_LINEAGE).contains(&entry.sources.len()) {
        return Err(format!("Invalid type source history for {}", record.name));
    }
    for (i, source) in entry.sources.iter().enumerate() {
        if i != 0 && source.kind != SourceKind::Library {
            return Err("Only a type library can extend an import history".into());
        }
        source.validate()?;
    }
    Ok(())
}

pub(crate) fn encode(
    store: &TypeStore,
    sources: &Sources,
    abi: Abi,
) -> Result<Option<Vec<u8>>, String> {
    if sources.is_empty() {
        return Ok(None);
    }
    for (&id, entry) in sources {
        validate(store, id, entry)?;
    }
    let doc = DocumentRef {
        version: VERSION,
        abi,
        entries: sources.iter().collect(),
    };
    encode_capped(&doc, MAX_SOURCE_BYTES, "type sources").map(Some)
}

pub(crate) fn decode(bytes: &[u8], store: &TypeStore, abi: Abi) -> Result<Sources, String> {
    if bytes.len() > MAX_SOURCE_BYTES {
        return Err("Type sources exceed the byte budget".into());
    }
    crate::bounded::check_json(bytes, MAX_SOURCE_BYTES / 2, MAX_TYPE_NAME)?;
    let doc: Document =
        serde_json::from_slice(bytes).map_err(|e| format!("Invalid type sources: {e}"))?;
    if doc.version != VERSION || doc.abi != abi || doc.entries.is_empty() {
        return Err(
            "Type sources have an unsupported version, mismatched ABI or no entries".into(),
        );
    }
    let mut sources = Sources::new();
    for (id, entry) in doc.entries {
        validate(store, id, &entry)?;
        if sources.insert(id, entry).is_some() {
            return Err("Duplicate type source entry".into());
        }
    }
    Ok(sources)
}
