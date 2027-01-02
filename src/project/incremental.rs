//! Logical record deltas with full atomic publication. Only a database this
//! writer just generated is eligible for reuse. Copy and verify all its bytes
//! before opening the private copy for writes. Never edit a caller's SQLite
//! file in place, or use a project-supplied digest to authorize a writable DB.
use super::*;
use crate::model::FileIdentity;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;

type Seal = [u8; 32];
type Fingerprints = BTreeMap<&'static str, Seal>;

#[derive(Default, Clone)]
pub struct ProjectWriter(Arc<Mutex<Option<Basis>>>);

/// Counts logical records, including the image when present. Even a one-row
/// update copies the complete database into a new, separately synced file.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SaveStats {
    pub reused: usize,
    pub written: usize,
    pub removed: usize,
    pub reused_image: bool,
}

pub(super) struct Basis {
    path: PathBuf,
    origin: Origin,
}

enum Origin {
    Opened(Witness, Seal),
    Published(Published),
}

pub(super) struct Published {
    identity: FileIdentity,
    seal: Seal,
    records: Fingerprints,
    image: Option<String>,
}

pub(super) struct Batch<'a> {
    pub(super) records: BTreeMap<&'static str, &'a [u8]>,
    pub(super) image: Option<&'a str>,
}

impl ProjectWriter {
    /// Open a project and guard the first subsequent replacement against a
    /// concurrent save. Loaded bytes are never a basis for a writable copy.
    pub fn load(path: &Path) -> Result<(LoadedProject, Self), String> {
        Self::load_until(path, None)
    }

    pub(crate) fn load_until(
        path: &Path,
        cancelled: Option<&dyn Fn() -> bool>,
    ) -> Result<(LoadedProject, Self), String> {
        Self::open_with(path, cancelled, |snapshot| {
            ProjectData::load_snapshot(snapshot, cancelled)
        })
    }

    /// Use a trusted matching worker executable to read SQLite in a fresh
    /// AppContainer. A worker failure never retries in the calling process.
    #[cfg(all(windows, target_arch = "x86_64"))]
    pub fn load_with_executable(
        path: &Path,
        executable: &Path,
        cancelled: Option<&dyn Fn() -> bool>,
    ) -> Result<(LoadedProject, Self), String> {
        Self::open_with(path, cancelled, |snapshot| {
            isolated::load(snapshot, executable, cancelled)
        })
    }

    fn open_with(
        path: &Path,
        cancelled: Option<&dyn Fn() -> bool>,
        load: impl FnOnce(tempfile::NamedTempFile) -> Result<LoadedProject, String>,
    ) -> Result<(LoadedProject, Self), String> {
        let file = session::open_regular_file(path, MAX_PROJECT)?;
        let witness = Witness::inspect(&file)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let path = parent
            .canonicalize()
            .map_err(|e| e.to_string())?
            .join(path.file_name().ok_or("Missing project filename")?);
        // Bind the first replacement to exactly what SQLite will parse. An
        // in-place edit can preserve length, modified time and file identity.
        let mut snapshot = ProjectData::private_snapshot()?;
        let seal = copy_and_hash(&file, snapshot.as_file_mut(), cancelled)?;
        let project = load(snapshot)?;
        let current = session::open_regular_file(&path, MAX_PROJECT)?;
        if witness != Witness::inspect(&current)? {
            return Err("Project changed while opening. Reopen the project.".into());
        }
        let basis = Basis {
            path,
            origin: Origin::Opened(witness, seal),
        };
        Ok((project, Self(Arc::new(Mutex::new(Some(basis))))))
    }

    pub fn save(
        &self,
        data: &ProjectData,
        path: &Path,
        protection: &BinaryProtection,
        embed: bool,
    ) -> Result<SaveStats, String> {
        self.save_with_guards(data, path, protection, embed, &Default::default())
    }

    pub(crate) fn save_with_guards(
        &self,
        data: &ProjectData,
        path: &Path,
        protection: &BinaryProtection,
        embed: bool,
        guards: &crate::save_guards::Guards,
    ) -> Result<SaveStats, String> {
        let mut basis = self.0.lock().map_err(|_| "Project writer interrupted")?;
        data.write_snapshot(path, protection, embed, guards, Some(&mut *basis))
    }
}

const CHANGED: &str = "The project changed on disk. Save to a new path.";

#[derive(PartialEq, Eq)]
struct Witness {
    identity: FileIdentity,
    length: u64,
    modified: std::time::SystemTime,
}

impl Witness {
    fn inspect(file: &File) -> Result<Self, String> {
        let metadata = file.metadata().map_err(|e| e.to_string())?;
        Ok(Self {
            identity: FileIdentity::from_file(file).ok_or("No checkpoint file identity")?,
            length: metadata.len(),
            modified: metadata.modified().map_err(|e| e.to_string())?,
        })
    }
}

#[derive(Default)]
pub(super) struct Staged<'a> {
    pub(super) base: Option<&'a Published>,
    // Keep the inspected file alive through the final identity check. It
    // denies in-place writes on Windows and prevents file ID reuse.
    source: Option<(File, Witness)>,
}

#[cfg(test)]
std::thread_local! {
    pub(crate) static EXIT_AT_PUBLICATION: std::cell::Cell<Option<i32>> = const { std::cell::Cell::new(None) };
}

impl Staged<'_> {
    // Consume the guard so MoveFileExW can replace the old destination.
    // Even a handle sharing DELETE can block replacement on Windows.
    pub(super) fn verify(self, path: &Path) -> Result<(), String> {
        if let Some((_, witness)) = &self.source {
            let current = session::open_regular_file(path, MAX_PROJECT)?;
            if Witness::inspect(&current)? != *witness {
                return Err(CHANGED.into());
            }
        }
        #[cfg(test)]
        if let Some(status) = EXIT_AT_PUBLICATION.take() {
            std::process::exit(status);
        }
        Ok(())
    }
}

fn copy_and_hash(
    source: &File,
    output: &mut impl Write,
    cancelled: Option<&dyn Fn() -> bool>,
) -> Result<Seal, String> {
    let mut input = source.take(MAX_PROJECT + 1);
    let mut hash = Sha256::new();
    let mut buffer = vec![0; 256 * 1024];
    loop {
        if cancelled.is_some_and(|stop| stop()) {
            return Err("Project open cancelled".into());
        }
        let n = input
            .read(&mut buffer)
            .map_err(|e| format!("Cannot read checkpoint: {e}"))?;
        if n == 0 {
            return Ok(hash.finalize().into());
        }
        if input.limit() == 0 {
            return Err("Checkpoint exceeds the project size limit".into());
        }
        output
            .write_all(&buffer[..n])
            .map_err(|e| format!("Cannot stage checkpoint: {e}"))?;
        hash.update(&buffer[..n]);
    }
}

fn path_identity(path: &Path) -> std::io::Result<FileIdentity> {
    #[cfg(windows)]
    {
        crate::windows::file_identity(&crate::windows::open_for_identity(path)?)
    }
    #[cfg(not(windows))]
    {
        FileIdentity::from_metadata(&fs::symlink_metadata(path)?)
            .ok_or_else(|| std::io::Error::other("Cannot identify project file"))
    }
}

impl Basis {
    /// Save As can name the same checkpoint through a hard link, a renamed
    /// file, or a different spelling on Windows. Check both the observed
    /// identity and the current directory entry after a peer's replacement.
    fn matches(&self, path: &Path) -> Result<bool, String> {
        if self.path == path {
            return Ok(true);
        }
        let target = match path_identity(path) {
            Ok(id) => id,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(format!("Cannot identify project destination: {e}")),
        };
        let original = match &self.origin {
            Origin::Opened(witness, _) => witness.identity,
            Origin::Published(published) => published.identity,
        };
        Ok(target == original || path_identity(&self.path).ok() == Some(target))
    }

    pub(super) fn seal(
        path: &Path,
        temporary: &File,
        records: Fingerprints,
        image: Option<&str>,
    ) -> Result<Self, String> {
        Ok(Self {
            path: path.to_owned(),
            origin: Origin::Published(Published {
                identity: FileIdentity::from_file(temporary)
                    .ok_or("No checkpoint file identity")?,
                seal: copy_and_hash(temporary, &mut std::io::sink(), None)?,
                records,
                image: image.map(str::to_owned),
            }),
        })
    }
}

impl Batch<'_> {
    pub(super) fn stage<'a>(
        &self,
        path: &Path,
        file: &mut File,
        basis: Option<&'a Basis>,
    ) -> Result<Staged<'a>, String> {
        let saved = match basis {
            Some(saved) if saved.matches(path)? => saved,
            _ => return Ok(Staged::default()),
        };
        if !path
            .try_exists()
            .map_err(|e| format!("Cannot inspect checkpoint: {e}"))?
        {
            return Err(CHANGED.into());
        }
        let previous = session::open_regular_file(path, MAX_PROJECT)?;
        let witness = Witness::inspect(&previous)?;
        let saved = match &saved.origin {
            Origin::Opened(expected, seal) => {
                if &witness != expected
                    || copy_and_hash(&previous, &mut std::io::sink(), None)? != *seal
                {
                    return Err(CHANGED.into());
                }
                return Ok(Staged {
                    base: None,
                    source: Some((previous, witness)),
                });
            }
            // A byte-identical copy at this name is a different checkpoint.
            // Renames and hard links to the actual publication still match.
            Origin::Published(checkpoint) if checkpoint.identity == witness.identity => checkpoint,
            Origin::Published(_) => return Err(CHANGED.into()),
        };
        let reusable = saved.image.as_deref() == self.image;
        let seal = if reusable {
            copy_and_hash(&previous, file, None)?
        } else {
            // Changing the embed mode forces a fresh schema but must still
            // detect another writer's checkpoint before replacement.
            copy_and_hash(&previous, &mut std::io::sink(), None)?
        };
        if seal != saved.seal {
            return Err(CHANGED.into());
        }
        Ok(Staged {
            base: reusable.then_some(saved),
            source: Some((previous, witness)),
        })
    }

    pub(super) fn write(
        &self,
        db: &Connection,
        saved: Option<&Published>,
        track: bool,
    ) -> Result<(SaveStats, Fingerprints), String> {
        let mut stats = SaveStats::default();
        let mut fingerprints = Fingerprints::new();
        if let Some(previous) = saved {
            // An absent optional record is a deletion, including on downgrade.
            for &key in previous
                .records
                .keys()
                .filter(|key| !self.records.contains_key(**key))
            {
                if db
                    .execute("DELETE FROM project_data WHERE key=?1", [key])
                    .map_err(sql_error)?
                    != 1
                {
                    return Err("Checkpoint is missing an expected record".into());
                }
                stats.removed += 1;
            }
        }
        for (&key, &value) in &self.records {
            let old = saved.and_then(|base| base.records.get(key));
            if track {
                let digest = Sha256::digest(value).into();
                fingerprints.insert(key, digest);
                if old == Some(&digest) {
                    stats.reused += 1;
                    continue;
                }
            }
            let sql = if old.is_some() {
                "UPDATE project_data SET value=?2 WHERE key=?1"
            } else {
                "INSERT INTO project_data (key,value) VALUES (?1,?2)"
            };
            if db.execute(sql, params![key, value]).map_err(sql_error)? != 1 {
                return Err("Cannot write the expected project record".into());
            }
            stats.written += 1;
        }
        if self.image.is_some() {
            if saved.is_some() {
                stats.reused += 1;
                stats.reused_image = true;
            } else {
                stats.written += 1;
            }
        }
        Ok((stats, fingerprints))
    }
}

#[test]
fn verify_publication_again_after_a_concurrent_checkpoint_replaces_the_source() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("other-writer.grproj");
    fs::write(&path, b"checkpoint").unwrap();
    let basis = Basis::seal(&path, &File::open(&path).unwrap(), Default::default(), None).unwrap();
    let batch = Batch {
        records: Default::default(),
        image: None,
    };
    let staged = batch
        .stage(&path, &mut tempfile::tempfile().unwrap(), Some(&basis))
        .unwrap();
    assert!(staged.base.is_some());
    // A peer can move the opened file aside, then publish at its old name.
    // Identical bytes under a different file identity still indicate a race.
    let replacement = dir.path().join("replacement");
    fs::copy(&path, &replacement).unwrap();
    fs::rename(&path, dir.path().join("previous")).unwrap();
    session::atomic_replace(&replacement, &path).unwrap();
    assert_eq!(staged.verify(&path).unwrap_err(), CHANGED);
    assert_eq!(fs::read(&path).unwrap(), b"checkpoint");
}
