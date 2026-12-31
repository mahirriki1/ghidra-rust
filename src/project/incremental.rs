//! Logical record deltas with full atomic publication. Only a database this
//! writer just generated is eligible for reuse. Copy and verify all its bytes
//! before opening the private copy for writes. Never edit a caller's SQLite
//! file in place, or use a project-supplied digest to authorize a writable DB.
use super::*;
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
    seal: Seal,
    records: Fingerprints,
    image: Option<String>,
}

pub(super) struct Batch<'a> {
    pub(super) records: BTreeMap<&'static str, &'a [u8]>,
    pub(super) image: Option<&'a str>,
}

impl ProjectWriter {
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

fn copy_and_hash(source: &Path, output: &mut impl Write) -> Result<Seal, String> {
    let mut input = session::open_regular_file(source, MAX_PROJECT)?.take(MAX_PROJECT + 1);
    let mut hash = Sha256::new();
    let mut buffer = vec![0; 256 * 1024];
    loop {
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

impl Basis {
    pub(super) fn seal(
        path: &Path,
        temporary: &Path,
        records: Fingerprints,
        image: Option<&str>,
    ) -> Result<Self, String> {
        Ok(Self {
            path: path.to_owned(),
            seal: copy_and_hash(temporary, &mut std::io::sink())?,
            records,
            image: image.map(str::to_owned),
        })
    }
}

impl Batch<'_> {
    pub(super) fn stage<'a>(
        &self,
        path: &Path,
        mut file: File,
        basis: Option<&'a Basis>,
    ) -> Result<Option<&'a Basis>, String> {
        let Some(saved) = basis.filter(|b| b.path == path && b.image.as_deref() == self.image)
        else {
            return Ok(None);
        };
        if !path
            .try_exists()
            .map_err(|e| format!("Cannot inspect checkpoint: {e}"))?
        {
            return Ok(None);
        }
        if copy_and_hash(path, &mut file)? != saved.seal {
            return Err(
                "The project changed on disk since the last save. Save to a new path.".into(),
            );
        }
        Ok(Some(saved))
    }

    pub(super) fn write(
        &self,
        db: &Connection,
        saved: Option<&Basis>,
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
