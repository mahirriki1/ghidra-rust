//! Only bundled language data is written here. The engine reopens files
//! by name, so retain each directory component without delete sharing and
//! every newly created file without write or delete sharing.
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TEMPORARY, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
};

pub(super) struct Directory {
    // Close children before their parent. Never recursively delete by path.
    files: Vec<File>,
    _directory: File,
    _parents: Vec<File>,
    path: PathBuf,
}

fn pin(path: &Path, temporary: bool) -> Option<File> {
    let mut flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
    if temporary {
        flags |= FILE_FLAG_DELETE_ON_CLOSE;
    }
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(flags)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    (meta.is_dir() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0).then_some(file)
}

impl Directory {
    pub(super) fn new(parent: &Path) -> Option<Self> {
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
            .map(|path| pin(path, false))
            .collect::<Option<Vec<_>>>()?;
        let path = tempfile::Builder::new()
            .prefix("gr-sla-")
            .rand_bytes(24)
            .tempdir_in(&parent)
            .ok()?
            .keep();
        let Some(directory) = pin(&path, true) else {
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
