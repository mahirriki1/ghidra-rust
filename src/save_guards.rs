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

impl Guards {
    pub fn check(&self, destination: &Path) -> Result<(), String> {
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
