//! Only bundled language data is written here. The engine reopens files
//! by name, so retain each directory component without delete sharing and
//! every newly created file without write or delete sharing.
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TEMPORARY, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE,
};

const VARIABLE: &str = "GHIDRA_RUST_WORKER_SLA_DIRS";
const PREFIX: &str = "gr-sla-";
const RANDOM: usize = 24;

/// Parent side only. A terminated process can close a directory handle
/// before its children, leaving an empty directory. Keep the sole handles
/// requesting directory deletion in the host until the worker is reaped.
pub(crate) struct Leases(Vec<Directory>);

fn count() -> usize {
    let mut last = None;
    1 + super::EMBEDDED_FILES
        .iter()
        .filter(|f| super::split_before(&mut last, f.path.rsplit('/').next().unwrap_or("")))
        .count()
}

impl Leases {
    pub(crate) fn reserve() -> Option<Self> {
        let root = std::env::temp_dir();
        (0..count())
            .map(|_| Directory::new(&root))
            .collect::<Option<Vec<_>>>()
            .map(Self)
    }

    /// Supply only random leaf names, never paths from a binary or project.
    /// Build a private Unicode block so concurrent launches cannot observe
    /// each other's setting. Clear any inherited value even on fallback.
    pub(crate) fn environment(leases: Option<&Self>) -> Vec<u16> {
        let names = leases
            .into_iter()
            .flat_map(|s| &s.0)
            .filter_map(|dir| dir.path.file_name()?.to_str())
            .collect::<Vec<_>>()
            .join(";");
        let mut vars: Vec<_> = std::env::vars_os()
            .filter(|(key, _)| !key.eq_ignore_ascii_case(OsStr::new(VARIABLE)))
            .collect();
        vars.push((VARIABLE.into(), names.into()));
        vars.sort_by_cached_key(|(key, _)| key.to_string_lossy().to_uppercase());
        let mut block = Vec::new();
        for (key, value) in vars {
            block.extend(key.encode_wide());
            block.push(u16::from(b'='));
            block.extend(value.encode_wide());
            block.push(0);
        }
        block.push(0);
        block
    }

    #[cfg(test)]
    pub(crate) fn paths(&self) -> Vec<PathBuf> {
        self.0.iter().map(|dir| dir.path.clone()).collect()
    }
}

pub(super) fn leased_directories() -> Option<impl FnMut() -> Option<Directory>> {
    let names = std::env::var(VARIABLE).ok()?;
    let parent = std::env::temp_dir();
    let mut dirs = open_leases(&parent, &names)?.into_iter();
    Some(move || dirs.next())
}

fn open_leases(parent: &Path, names: &str) -> Option<Vec<Directory>> {
    if names.split(';').count() != count() {
        return None;
    }
    names
        .split(';')
        .map(|leaf| {
            let suffix = leaf.strip_prefix(PREFIX)?;
            if suffix.len() != RANDOM || !suffix.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return None;
            }
            let (parent, parents) = ancestors(parent)?;
            let path = parent.join(leaf);
            let dir = Directory {
                files: Vec::new(),
                _directory: pin(&path, Pin::Leased)?,
                _parents: parents,
                path,
            };
            dir.complete().then_some(dir)
        })
        .collect()
}

pub(super) struct Directory {
    // Close children before their parent. Never recursively delete by path.
    files: Vec<File>,
    _directory: File,
    _parents: Vec<File>,
    path: PathBuf,
}

enum Pin {
    Ancestor,
    Owner,
    Leased,
}

fn pin(path: &Path, role: Pin) -> Option<File> {
    let mut flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
    let mut share = FILE_SHARE_READ | FILE_SHARE_WRITE;
    match role {
        Pin::Ancestor => {}
        Pin::Owner => flags |= FILE_FLAG_DELETE_ON_CLOSE,
        // The host already denies replacement and requests deletion.
        Pin::Leased => share |= FILE_SHARE_DELETE,
    }
    let file = OpenOptions::new()
        .read(true)
        .share_mode(share)
        .custom_flags(flags)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    (meta.is_dir() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0).then_some(file)
}

fn ancestors(parent: &Path) -> Option<(PathBuf, Vec<File>)> {
    crate::windows::validate_local_path(parent).ok()?;
    let parent = std::path::absolute(parent).ok()?;
    let chain: Vec<_> = parent.ancestors().collect();
    // Avoid unbounded component handles on an unusual TEMP setting.
    if chain.len() > 32 {
        return None;
    }
    let parents = chain
        .into_iter()
        .rev()
        .map(|path| pin(path, Pin::Ancestor))
        .collect::<Option<Vec<_>>>()?;
    Some((parent, parents))
}

impl Directory {
    pub(super) fn new(parent: &Path) -> Option<Self> {
        let (parent, parents) = ancestors(parent)?;
        let path = tempfile::Builder::new()
            .prefix(PREFIX)
            .rand_bytes(RANDOM)
            .tempdir_in(&parent)
            .ok()?
            .keep();
        let Some(directory) = pin(&path, Pin::Owner) else {
            // This newly created directory has no children of ours yet.
            let _ = fs::remove_dir(&path);
            return None;
        };
        Some(Self {
            files: Vec::new(),
            _directory: directory,
            _parents: parents,
            path,
        })
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn create(&mut self, name: &str, data: &[u8]) -> Option<()> {
        let path = self.path.join(name);
        crate::windows::validate_local_path(&path).ok()?;
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .share_mode(FILE_SHARE_READ)
            .attributes(FILE_ATTRIBUTE_TEMPORARY)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_DELETE_ON_CLOSE)
            .open(path)
            .ok()?;
        crate::windows::verify_regular_file(&file).ok()?;
        file.write_all(data).ok()?;
        self.files.push(file);
        Some(())
    }

    pub(super) fn complete(&self) -> bool {
        // Every expected entry is held open. Decline unexpected names or
        // directories before letting the engine enumerate a spec tree.
        let Ok(mut entries) = fs::read_dir(&self.path) else {
            return false;
        };
        for _ in &self.files {
            if !entries
                .next()
                .is_some_and(|e| e.and_then(|e| e.file_type()).is_ok_and(|t| t.is_file()))
            {
                return false;
            }
        }
        entries.next().is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leased_directories_reject_other_locations_and_nonempty_trees() {
        let parent = tempfile::tempdir().unwrap();
        let dirs: Vec<_> = (0..count())
            .map(|_| Directory::new(parent.path()).unwrap())
            .collect();
        let names = dirs
            .iter()
            .map(|dir| dir.path.file_name().unwrap().to_str().unwrap())
            .collect::<Vec<_>>()
            .join(";");
        assert!(open_leases(parent.path(), &names).is_some());
        for invalid in ["", "..", "C:\\other", "gr-sla-../wrong", "gr-sla-short"] {
            assert!(open_leases(parent.path(), invalid).is_none());
        }
        let foreign = dirs[0].path.join("other.ldefs");
        fs::write(&foreign, b"foreign").unwrap();
        assert!(open_leases(parent.path(), &names).is_none());
        drop(dirs);
        assert_eq!(fs::read(foreign).unwrap(), b"foreign");
    }

    #[test]
    fn files_can_be_reread_but_not_rewritten_or_replaced_while_in_use() {
        let parent = tempfile::tempdir().unwrap();
        let mut dir = Directory::new(parent.path()).unwrap();
        let path = dir.path().to_owned();
        let file = path.join("fixture.sla");
        dir.create("fixture.sla", b"original").unwrap();
        assert!(dir.complete());
        assert!(fs::write(&file, b"replaced").is_err());
        assert!(fs::remove_file(&file).is_err());
        assert!(fs::rename(&path, parent.path().join("moved")).is_err());
        assert_eq!(fs::read(&file).unwrap(), b"original");
        drop(dir);
        assert!(!path.exists());
    }

    #[test]
    fn unexpected_resources_are_not_accepted_or_recursively_deleted() {
        let parent = tempfile::tempdir().unwrap();
        let dir = Directory::new(parent.path()).unwrap();
        let extra = dir.path().join("other.ldefs");
        fs::write(&extra, b"foreign").unwrap();
        assert!(!dir.complete());
        drop(dir);
        assert_eq!(fs::read(extra).unwrap(), b"foreign");
    }
}
