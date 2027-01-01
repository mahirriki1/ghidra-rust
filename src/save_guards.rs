//! A save job captures the other programs' existing handles and path names
//! on the UI thread. Only the file thread opens additional project/JSON files
//! and checks destinations. Saved source hints never cause a file to be opened.
use crate::{
    model::BinaryInfo,
    project,
    session::{BinaryProtection, safe_destination},
};
use std::path::{Path, PathBuf};

struct Original {
    hint: PathBuf,
    length: u64,
    sha256: String,
}

#[derive(Default)]
pub(crate) struct Capture {
    protected: Guards,
    paths: Vec<PathBuf>,
}

#[derive(Default)]
pub(crate) struct Guards {
    destination: Option<RecoveryDestination>,
    files: Vec<BinaryProtection>,
    originals: Vec<Original>,
}

impl Capture {
    pub fn binary(&mut self, protection: Option<&BinaryProtection>, info: Option<&BinaryInfo>) {
        self.protected.files.extend(protection.cloned());
        if let Some(info) = info {
            self.protected.originals.push(Original {
                hint: PathBuf::from(&info.path),
                length: info.file_len,
                sha256: info.sha256.clone(),
            });
        }
    }

    pub fn path(&mut self, path: Option<&PathBuf>) {
        self.paths.extend(path.cloned());
    }

    /// Fail closed if a path can no longer be pinned. The result stays alive
    /// until after publication, including when a source is renamed meanwhile.
    pub fn resolve(mut self) -> Result<Guards, String> {
        for path in self.paths {
            let file = BinaryProtection::open(&path).map_err(|e| {
                format!("Cannot protect another open file ({}): {e}", path.display())
            })?;
            self.protected.files.push(file);
        }
        Ok(self.protected)
    }
}

/// A background autosave must never adopt an unrelated existing file.
/// Capture only identity and metadata, without opening any path from a project.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileStamp {
    identity: crate::model::FileIdentity,
    length: u64,
    modified: std::time::SystemTime,
}

impl FileStamp {
    pub(crate) fn read(path: &Path) -> Result<Self, String> {
        let file = crate::session::open_regular_file(path, u64::MAX)?;
        Self::from_file(&file)
    }

    pub(crate) fn from_file(file: &std::fs::File) -> Result<Self, String> {
        let metadata = file.metadata().map_err(|e| e.to_string())?;
        Ok(Self {
            identity: crate::model::FileIdentity::from_file(file)
                .ok_or("Cannot identify recovery copy")?,
            length: metadata.len(),
            modified: metadata.modified().map_err(|e| e.to_string())?,
        })
    }
}

struct RecoveryDestination {
    path: PathBuf,
    expected: Option<FileStamp>,
    prepared: std::sync::OnceLock<FileStamp>,
}

impl Guards {
    pub(crate) fn require_destination(&mut self, path: PathBuf, expected: Option<FileStamp>) {
        self.destination = Some(RecoveryDestination {
            path,
            expected,
            prepared: Default::default(),
        });
    }

    /// Identify the file we actually wrote. A foreign file substituted just
    /// after publication must not become the target of the next autosave.
    pub(crate) fn observe_publication(&self, temporary: &Path) -> Result<(), String> {
        if let Some(destination) = &self.destination {
            destination
                .prepared
                .set(FileStamp::read(temporary)?)
                .map_err(|_| "Recovery save has already been prepared")?;
        }
        Ok(())
    }

    pub(crate) fn published_stamp(&self, path: &Path) -> Result<FileStamp, String> {
        let stamp = self
            .destination
            .as_ref()
            .filter(|d| d.path == path)
            .and_then(|d| d.prepared.get())
            .ok_or("Missing recovery publication identity")?;
        if FileStamp::read(path)? != *stamp {
            return Err("Recovery copy changed during publication. Create a fresh copy.".into());
        }
        Ok(*stamp)
    }

    pub fn check(&self, destination: &Path) -> Result<(), String> {
        if let Some(recovery) = &self.destination {
            let unchanged = recovery.path == destination
                && match recovery.expected {
                    Some(previous) => FileStamp::read(destination)? == previous,
                    None => matches!(
                        std::fs::symlink_metadata(destination),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound
                    ),
                };
            if !unchanged {
                return Err("Recovery destination changed. Create a fresh copy.".into());
            }
        }
        for guard in &self.files {
            if safe_destination(destination, guard)? != destination {
                return Err("Save destination changed during validation".into());
            }
        }
        for original in &self.originals {
            project::protect_source(
                destination,
                &original.hint,
                original.length,
                &original.sha256,
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn only_the_prepared_file_can_become_the_next_autosave_target() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("copy.grproj");
        let temp = dir.path().join("prepared");
        fs::write(&temp, b"original").unwrap();
        let mut guards = Guards::default();
        guards.require_destination(path.clone(), None);
        guards.check(&path).unwrap();
        guards.observe_publication(&temp).unwrap();
        assert!(guards.published_stamp(&path).is_err());
        fs::rename(&temp, &path).unwrap();
        let stamp = guards.published_stamp(&path).unwrap();
        assert_eq!(FileStamp::read(&path).unwrap(), stamp);
        fs::rename(&path, &temp).unwrap();
        fs::write(&path, b"stranger").unwrap();
        assert!(guards.published_stamp(&path).is_err());
        assert!(guards.observe_publication(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"stranger");
    }

    #[test]
    fn background_save_rechecks_the_named_destination_and_never_adopts_a_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("copy.grproj");
        let other = dir.path().join("other.grproj");
        let mut guards = Guards::default();
        guards.require_destination(path.clone(), None);
        guards.check(&path).unwrap();
        assert!(guards.check(&other).is_err());
        fs::write(&path, b"original").unwrap();
        assert!(guards.check(&path).is_err());
        guards.require_destination(path.clone(), Some(FileStamp::read(&path).unwrap()));
        guards.check(&path).unwrap();
        fs::rename(&path, &other).unwrap();
        assert!(guards.check(&path).is_err());
        fs::write(&path, b"new file").unwrap();
        assert!(guards.check(&path).is_err());
        assert_eq!(fs::read(other).unwrap(), b"original");
    }

    #[test]
    fn identities_survive_renames_and_embedded_hints_are_never_followed() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let source = root.join("source.exe");
        let renamed = root.join("renamed.exe");
        let project = root.join("other.grproj");
        let alias = root.join("other.json");
        fs::write(&source, b"fixture").unwrap();
        fs::write(&project, b"analysis").unwrap();
        let mut capture = Capture::default();
        capture.binary(Some(&BinaryProtection::open(&source).unwrap()), None);
        capture.path(Some(&project));
        let mut guards = capture.resolve().unwrap();
        let hint = root.join("absent-original.exe");
        guards.originals.push(Original {
            hint: hint.clone(),
            length: 100,
            sha256: "0".repeat(64),
        });
        fs::rename(&source, &renamed).unwrap();
        fs::hard_link(&project, &alias).unwrap();
        for path in [&source, &renamed, &alias, &hint] {
            assert!(guards.check(path).is_err(), "{}", path.display());
        }
        guards.check(&root.join("free")).unwrap();
        assert!(!hint.exists());
    }
}
