//! Install only in the dedicated worker. The engine reads the files lazily
//! by path. Linux has a private tmpfs. Windows pins temporary resources with
//! delete-on-close handles and falls back to embedded files on setup failure.
use ghidra_decompiler::{
    embedded_languages::EMBEDDED_FILES,
    sleigh_arch::{LanguageRegistry, global_language_registry, set_global_language_registry},
};
#[cfg(any(test, target_os = "linux"))]
use std::fs;
use std::{path::Path, sync::Arc};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::Directory;

#[cfg(target_os = "linux")]
struct Directory(tempfile::TempDir);
#[cfg(target_os = "linux")]
impl Directory {
    fn new(parent: &Path) -> Option<Self> {
        use std::os::unix::fs::PermissionsExt;
        tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(parent)
            .ok()
            .map(Self)
    }

    fn path(&self) -> &Path {
        self.0.path()
    }

    fn create(&mut self, name: &str, data: &[u8]) -> Option<()> {
        use std::io::Write;
        fs::File::create_new(self.path().join(name))
            .ok()?
            .write_all(data)
            .ok()
    }
}

static REPACKED: &[(&str, &[u8])] = include!(concat!(env!("OUT_DIR"), "/worker_sla.rs"));

pub(super) struct Installation {
    _directory: Directory,
    previous: Arc<LanguageRegistry>,
}

impl Drop for Installation {
    fn drop(&mut self) {
        set_global_language_registry((*self.previous).clone());
    }
}

fn files() -> impl Iterator<Item = (&'static str, &'static [u8])> {
    EMBEDDED_FILES.iter().map(|file| {
        let data = REPACKED
            .iter()
            .find(|(name, _)| *name == file.path)
            .map_or(file.data, |(_, data)| *data);
        (file.path, data)
    })
}

/// The embedded registry indexes each resource by its filename, including
/// old/riscv_deprecated.ldefs. Never join its parent path to the private
/// directory. A filename collision must leave the embedded registry in use.
fn stage<'a>(dir: &mut Directory, path: &'a str, data: &[u8]) -> Option<&'a str> {
    if path.contains(['\\', ':']) || path.split('/').any(|part| matches!(part, "" | "." | "..")) {
        return None;
    }
    let name = path.rsplit('/').next()?;
    dir.create(name, data)?;
    Some(name)
}

fn prepare(parent: &Path, previous: &LanguageRegistry) -> Option<(Directory, LanguageRegistry)> {
    let mut dir = Directory::new(parent)?;
    let mut staged = Vec::with_capacity(EMBEDDED_FILES.len());
    for (path, data) in files() {
        let name = stage(&mut dir, path, data)?;
        staged.push((name, data));
    }
    #[cfg(windows)]
    if !dir.complete() {
        return None;
    }
    let registry = LanguageRegistry::from_directory(dir.path()).ok()?;
    #[cfg(windows)]
    if !dir.complete() {
        return None;
    }
    // The directory API can silently omit unreadable entries. Only publish
    // a complete registry, even if the affected file is not a language index.
    if staged
        .into_iter()
        .any(|(name, bytes)| registry.find_file(name).as_deref() != Some(bytes))
        || registry.get_warnings() != previous.get_warnings()
        || !registry
            .get_descriptions()
            .iter()
            .map(|d| d.get_id())
            .eq(previous.get_descriptions().iter().map(|d| d.get_id()))
    {
        return None;
    }
    Some((dir, registry))
}

pub(super) fn install() -> Option<Installation> {
    let span = crate::performance::span("open_language_registry");
    let previous = global_language_registry();
    #[cfg(target_os = "linux")]
    let (directory, registry) = prepare(Path::new("/tmp"), &previous)?;
    #[cfg(windows)]
    let (directory, registry) = prepare(&std::env::temp_dir(), &previous)?;
    set_global_language_registry(registry);
    span.finish(files().map(|(_, bytes)| bytes.len() as u64).sum());
    Some(Installation {
        _directory: directory,
        previous,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghidra_decompiler::slaformat::decompress_sla;

    #[test]
    fn nested_resources_cannot_escape_or_replace_a_staged_file() {
        let parent = tempfile::tempdir().unwrap();
        let mut dir = Directory::new(parent.path()).unwrap();
        for path in [
            "../other",
            "old/../other",
            "old//other",
            "old\\other",
            "file:stream",
            "/other",
            ".",
        ] {
            assert!(stage(&mut dir, path, b"invalid").is_none());
        }
        assert!(!parent.path().join("other").exists());
        assert_eq!(
            stage(&mut dir, "old/test.ldefs", b"first"),
            Some("test.ldefs")
        );
        assert!(stage(&mut dir, "test.ldefs", b"second").is_none());
        assert_eq!(fs::read(dir.path().join("test.ldefs")).unwrap(), b"first");
    }

    #[test]
    fn missing_staging_parent_leaves_embedded_files_available() {
        let parent = tempfile::tempdir().unwrap();
        let embedded = LanguageRegistry::embedded();
        assert!(prepare(&parent.path().join("missing"), &embedded).is_none());
        assert!(embedded.find_file("x86-64.sla").is_some());
    }

    #[test]
    fn staged_registry_preserves_every_language_and_file() {
        let parent = tempfile::tempdir().unwrap();
        let embedded = LanguageRegistry::embedded();
        let (dir, registry) = prepare(parent.path(), &embedded).unwrap();
        assert!(registry.get_warnings().is_empty());
        let ids = |r: &LanguageRegistry| {
            r.get_descriptions()
                .iter()
                .map(|d| d.get_id().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(&registry), ids(&embedded));
        for file in EMBEDDED_FILES {
            let name = Path::new(file.path).file_name().unwrap().to_str().unwrap();
            let data = registry.find_file(name).unwrap();
            if file.path.ends_with(".sla") {
                assert!(
                    decompress_sla(&data).unwrap() == decompress_sla(file.data).unwrap(),
                    "{}",
                    file.path
                );
            } else {
                assert!(data == file.data, "{}", file.path);
            }
        }
        for name in [
            "x86.sla",
            "x86-64.sla",
            "AARCH64.sla",
            "AARCH64_AppleSilicon.sla",
            "riscv.ilp32d.sla",
            "riscv.lp64d.sla",
        ] {
            assert!(
                registry.find_file(name) != embedded.find_file(name),
                "{name}"
            );
        }
        drop(dir);
        assert_eq!(fs::read_dir(parent.path()).unwrap().count(), 0);
    }
}
