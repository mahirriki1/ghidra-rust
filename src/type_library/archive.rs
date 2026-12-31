//! A small JSON manifest followed by a bounded definitions document and an
//! optional provenance document. Length framing lets the normal store codec
//! preflight the original bytes, without deserializing a generic JSON tree.
use super::{Catalog, Header, MAX_HEADER_BYTES, graph};
use crate::{
    project::protect_original_path,
    session::{self, BinaryProtection},
    type_store::{
        Abi, CategoryId, MAX_STORE_BYTES, TypeId, TypeStore,
        history::ProjectTypes,
        sources::{self, MAX_LINEAGE, MAX_SOURCE_BYTES, Provenance, Source, SourceKind, Sources},
    },
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

const FORMAT: &str = "ghidra-rust-types";
const VERSION: u32 = 1;
const MAX_MANIFEST: usize = 2048;
const MAX_FILE: usize = MAX_MANIFEST + 1 + MAX_STORE_BYTES + MAX_SOURCE_BYTES;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: String,
    version: u32,
    name: String,
    release: String,
    abi: Abi,
    store_bytes: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    manifest: Manifest,
    sha256: String,
}

impl Manifest {
    fn source(&self, bytes: &[u8]) -> Source {
        Source {
            kind: SourceKind::Library,
            name: self.name.clone(),
            version: Some(self.release.clone()),
            sha256: format!("{:x}", Sha256::digest(bytes)),
            line: None,
        }
    }

    fn check(&self) -> Result<(), String> {
        if self.format != FORMAT || self.version != VERSION {
            return Err(format!(
                "Unsupported type library format or version (expected {FORMAT} v{VERSION})"
            ));
        }
        sources::check_name(&self.name)?;
        sources::check_release(&self.release)?;
        if !(1..=MAX_STORE_BYTES).contains(&self.store_bytes) {
            return Err("Invalid type library payload length".into());
        }
        Ok(())
    }

    // Covers the ABI and version as well as the two documents. This detects
    // accidental corruption; it does not authenticate the author.
    fn digest(&self, store: &[u8], sources: &[u8]) -> Result<String, String> {
        let mut hash = Sha256::new();
        hash.update(serde_json::to_vec(self).map_err(|e| e.to_string())?);
        hash.update(b"\n");
        hash.update(store);
        hash.update(sources);
        Ok(format!("{:x}", hash.finalize()))
    }
}

/// A complete export prepared on a worker. The exact bytes reviewed are
/// published, even if the source file or selection later changes.
#[derive(Debug)]
pub struct Export {
    pub definitions: usize,
    pub dependencies: usize,
    pub(crate) included: Vec<(TypeId, bool)>,
    bytes: Vec<u8>,
}

impl Export {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Publish to an unused name. Hold the original image, debug companions,
    /// project and annotation guards until the final no-clobber operation.
    pub fn save(
        &self,
        path: &Path,
        binary: &BinaryProtection,
        original_hint: &Path,
        guards: &[BinaryProtection],
    ) -> Result<(), String> {
        self.save_with_guards(path, binary, original_hint, guards, &Default::default())
    }

    pub(crate) fn save_with_guards(
        &self,
        path: &Path,
        binary: &BinaryProtection,
        original_hint: &Path,
        guards: &[BinaryProtection],
        other: &crate::save_guards::Guards,
    ) -> Result<(), String> {
        binary.verify_current_snapshot()?;
        let destination = || -> Result<PathBuf, String> {
            let target = session::safe_destination(path, binary)?;
            protect_original_path(&target, original_hint)?;
            for guard in guards {
                if session::safe_destination(&target, guard)? != target {
                    return Err("Library destination changed during validation".into());
                }
            }
            other.check(&target)?;
            match fs::symlink_metadata(&target) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(target),
                Err(e) => Err(io_error(e)),
                Ok(_) => {
                    Err("Choose a new filename. A library cannot replace an existing file.".into())
                }
            }
        };
        let target = destination()?;
        let parent = target.parent().ok_or("Missing library directory")?;
        let mut builder = tempfile::Builder::new();
        builder.prefix(".grtypes-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        let staging = builder.tempdir_in(parent).map_err(io_error)?;
        let mut file = NamedTempFile::new_in(staging.path()).map_err(io_error)?;
        file.write_all(&self.bytes).map_err(io_error)?;
        file.as_file().sync_all().map_err(io_error)?;
        if destination()? != target {
            return Err("Library destination changed while saving".into());
        }
        file.persist_noclobber(&target)
            .map_err(|e| io_error(e.error))?;
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    }
}

fn io_error(e: io::Error) -> String {
    format!("Type file error: {e}")
}

fn read(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    let file = session::open_regular_file(path, limit as u64)?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    if bytes.len() > limit {
        return Err(format!("Type file exceeds {limit} bytes"));
    }
    Ok(bytes)
}

pub fn read_header(path: &Path) -> Result<Header, String> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("Expected a UTF-8 header filename")?;
    sources::check_name(name)?;
    let text = String::from_utf8(read(path, MAX_HEADER_BYTES)?)
        .map_err(|_| format!("{name} is not a UTF-8 header"))?;
    Ok(Header {
        name: name.into(),
        text,
    })
}

pub fn load(path: &Path, abi: Abi) -> Result<Catalog, String> {
    Catalog::decode(&read(path, MAX_FILE)?, abi)
}

impl Catalog {
    pub fn decode(bytes: &[u8], abi: Abi) -> Result<Self, String> {
        if bytes.len() > MAX_FILE {
            return Err("Type library exceeds the file size limit".into());
        }
        let end = bytes
            .iter()
            .take(MAX_MANIFEST + 1)
            .position(|&b| b == b'\n')
            .ok_or("Missing or oversized .grtypes manifest")?;
        let envelope: Envelope = serde_json::from_slice(&bytes[..end])
            .map_err(|e| format!("Invalid .grtypes manifest: {e}"))?;
        let meta = envelope.manifest;
        meta.check()?;
        if meta.abi != abi {
            return Err(format!(
                "ABI mismatch. Library requires {:?}, project uses {abi:?}",
                meta.abi
            ));
        }
        let (definitions, history) = bytes[end + 1..]
            .split_at_checked(meta.store_bytes)
            .ok_or("Truncated type library")?;
        if history.len() > MAX_SOURCE_BYTES
            || envelope.sha256 != meta.digest(definitions, history)?
        {
            return Err("Library checksum or payload length does not match the manifest".into());
        }
        let store = TypeStore::decode(definitions, abi)?;
        if store.has_assignments() || store.is_empty() {
            return Err("A library must contain definitions and no project assignments".into());
        }
        let mut sources = if history.is_empty() {
            Sources::new()
        } else {
            sources::decode(history, &store, abi)?
        };
        let source = meta.source(bytes);
        append_library(&store, &mut sources, &source)?;
        Ok(Self {
            abi,
            label: source.label(),
            store,
            sources,
            diagnostics: vec![],
            pinned: BTreeMap::new(),
            binding: None,
        })
    }
}

fn append_library(store: &TypeStore, sources: &mut Sources, source: &Source) -> Result<(), String> {
    for record in store.records() {
        let entry = Provenance::copied(
            sources.get(&record.id),
            record.revision,
            source.clone(),
            record.revision,
        )?;
        sources.insert(record.id, entry);
    }
    Ok(())
}

/// Copy exactly the selected closure to a fresh ID space. No assignments,
/// program addresses, empty unrelated folders, or stale ID counters leave.
pub fn export(
    project: &ProjectTypes,
    abi: Abi,
    roots: &BTreeSet<TypeId>,
    name: &str,
    release: &str,
) -> Result<Export, String> {
    project.check_abi(abi)?;
    sources::check_name(name)?;
    sources::check_release(release)?;
    if roots.is_empty() {
        return Err("Select at least one type to export".into());
    }
    let original = project.store();
    let needed = graph::closure(original, roots)?;
    let mut store = TypeStore::new();
    let mut sources = Sources::new();
    let ids: BTreeMap<_, _> = needed
        .iter()
        .enumerate()
        .map(|(i, &id)| (id, TypeId(i as u32 + 1)))
        .collect();
    let mut folders = BTreeMap::from([(CategoryId::ROOT, CategoryId::ROOT)]);
    for &old in &needed {
        let mut record = original.get(old).expect("validated closure").clone();
        for id in graph::ancestors(original, record.category) {
            if !folders.contains_key(&id) {
                let category = original.category(id).expect("validated category");
                let parent = folders[&category.parent];
                folders.insert(id, store.add_category(parent, &category.name)?);
            }
        }
        record.category = folders[&record.category];
        graph::remap(&mut record.kind, &ids)?;
        let id = store.insert(record)?;
        if let Some(entry) = project.provenance(old) {
            if entry.sources.len() >= MAX_LINEAGE {
                return Err(format!(
                    "A definition has reached the {MAX_LINEAGE}-import provenance limit"
                ));
            }
            sources.insert(id, entry.clone());
        }
    }
    let definitions = store.encode(abi)?;
    let history = sources::encode(&store, &sources, abi)?.unwrap_or_default();
    let manifest = Manifest {
        format: FORMAT.into(),
        version: VERSION,
        name: name.into(),
        release: release.into(),
        abi,
        store_bytes: definitions.len(),
    };
    let sha256 = manifest.digest(&definitions, &history)?;
    let envelope = Envelope { manifest, sha256 };
    let mut bytes = serde_json::to_vec(&envelope).map_err(|e| e.to_string())?;
    if bytes.len() > MAX_MANIFEST {
        return Err("Library manifest is too long".into());
    }
    bytes.push(b'\n');
    bytes.extend(definitions);
    bytes.extend(history);
    // A copy gains an archive entry on every record, even records without
    // prior history. Check that the complete export fits a fresh project.
    append_library(&store, &mut sources, &envelope.manifest.source(&bytes))?;
    sources::encode(&store, &sources, abi).map_err(|e| {
        format!("The exported source history would be too large to import. Select fewer types. {e}")
    })?;
    Ok(Export {
        definitions: needed.len(),
        dependencies: needed.len() - roots.len(),
        included: needed
            .into_iter()
            .map(|id| (id, !roots.contains(&id)))
            .collect(),
        bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::type_store::{BuiltinId, Kind, Ty, TypeRecord};

    #[test]
    fn a_valid_checksum_does_not_authorize_assignments_dangling_types_or_unsafe_labels() {
        let abi = Abi::X64Windows;
        // A producer controls both documents and can recompute the checksum.
        // Deliberately bypass the safe export selection for these inputs.
        let file = |store: &[u8], history: &[u8]| {
            let manifest = Manifest {
                format: FORMAT.into(),
                version: VERSION,
                name: "Fixture".into(),
                release: "1.0.0".into(),
                abi,
                store_bytes: store.len(),
            };
            let sha256 = manifest.digest(store, history).unwrap();
            let mut bytes = serde_json::to_vec(&Envelope { manifest, sha256 }).unwrap();
            bytes.push(b'\n');
            bytes.extend_from_slice(store);
            bytes.extend_from_slice(history);
            bytes
        };
        let mut project = ProjectTypes::default();
        let (id, _) = project
            .commit(abi, |edit| {
                let id = edit.insert(TypeRecord::new(
                    "Number",
                    Kind::typedef(Ty::builtin(BuiltinId::Int)),
                ))?;
                edit.insert(TypeRecord::new(
                    "Reference",
                    Kind::typedef(Ty::pointer(Ty::user(id))),
                ))?;
                Ok(id)
            })
            .unwrap();
        let definitions = project.store().encode(abi).unwrap();
        assert_eq!(
            Catalog::decode(&file(&definitions, &[]), abi)
                .unwrap()
                .ids()
                .len(),
            2
        );
        let mut dangling: serde_json::Value = serde_json::from_slice(&definitions).unwrap();
        dangling["records"].as_array_mut().unwrap().remove(0);
        assert!(Catalog::decode(&file(&serde_json::to_vec(&dangling).unwrap(), &[]), abi).is_err());
        let history = serde_json::to_vec(&serde_json::json!({
            "version": 1, "abi": abi,
            "entries": [[id, {
                "revision": 0, "previously_edited": false, "sources": [{
                    "kind": "header", "name": "../external.h", "version": null,
                    "sha256": "0".repeat(64), "line": 1
                }]
            }]]
        }))
        .unwrap();
        assert!(
            Catalog::decode(&file(&definitions, &history), abi)
                .unwrap_err()
                .contains("without paths")
        );
        project
            .commit(abi, |edit| edit.set_memory_type(0x2000, Some(Ty::user(id))))
            .unwrap();
        let assigned = project.store().encode(abi).unwrap();
        assert!(
            Catalog::decode(&file(&assigned, &[]), abi)
                .unwrap_err()
                .contains("no project assignments")
        );
    }
}
