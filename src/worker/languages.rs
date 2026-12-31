//! Install only in the dedicated worker. The engine reads the files lazily
//! by path. Linux has a private tmpfs. On Windows the host owns the temporary
//! directories through worker exit and the worker owns the files. Any staging
//! failure leaves the embedded registry in place.
use ghidra_decompiler::{
    embedded_languages::EMBEDDED_FILES,
    sleigh_arch::{LanguageRegistry, global_language_registry, set_global_language_registry},
};
#[cfg(any(test, target_os = "linux"))]
use std::fs;
#[cfg(any(test, target_os = "linux"))]
use std::path::Path;
use std::sync::Arc;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::Directory;
#[cfg(windows)]
pub(crate) use windows::Leases;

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
    _directories: Vec<Directory>,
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

// The directory API sorts language indexes by filename, while embedded
// groups follow processor order. Split only where the order would change.
fn split_before<'a>(last: &mut Option<&'a str>, leaf: &'a str) -> bool {
    leaf.ends_with(".ldefs") && last.replace(leaf).is_some_and(|previous| previous > leaf)
}

fn load_staged<'a>(
    mut next_directory: impl FnMut() -> Option<Directory>,
    resources: impl IntoIterator<Item = (&'a str, &'a [u8])>,
) -> Option<(Vec<Directory>, LanguageRegistry)> {
    let mut directories = vec![next_directory()?];
    let mut staged = std::collections::BTreeMap::new();
    let mut last_definition = None;
    for (path, data) in resources {
        let leaf = path.rsplit('/').next()?;
        if split_before(&mut last_definition, leaf) {
            directories.push(next_directory()?);
        }
        let name = stage(directories.last_mut()?, path, data)?;
        if staged.insert(name, data).is_some() {
            return None;
        }
    }
    let mut registry = LanguageRegistry::new();
    for dir in &directories {
        #[cfg(windows)]
        if !dir.complete() {
            return None;
        }
        registry.add_directory(dir.path()).ok()?;
        #[cfg(windows)]
        if !dir.complete() {
            return None;
        }
    }
    // The directory API can silently omit unreadable entries. Only publish
    // a complete registry, even if the affected file is not a language index.
    if staged
        .into_iter()
        .any(|(name, bytes)| registry.find_file(name).as_deref() != Some(bytes))
    {
        return None;
    }
    Some((directories, registry))
}

fn prepare(
    next_directory: impl FnMut() -> Option<Directory>,
    previous: &LanguageRegistry,
) -> Option<(Vec<Directory>, LanguageRegistry)> {
    let (directories, registry) = load_staged(next_directory, files())?;
    if registry.get_warnings() != previous.get_warnings()
        || !registry
            .get_descriptions()
            .iter()
            .map(|d| d.get_id())
            .eq(previous.get_descriptions().iter().map(|d| d.get_id()))
    {
        return None;
    }
    Some((directories, registry))
}

pub(super) fn install() -> Option<Installation> {
    let span = crate::performance::span("open_language_registry");
    let previous = global_language_registry();
    #[cfg(target_os = "linux")]
    let next = || Directory::new(Path::new("/tmp"));
    #[cfg(windows)]
    let next = windows::leased_directories()?;
    let (directories, registry) = prepare(next, &previous)?;
    set_global_language_registry(registry);
    span.finish(files().map(|(_, bytes)| bytes.len() as u64).sum());
    Some(Installation {
        _directories: directories,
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
        assert!(prepare(|| Directory::new(&parent.path().join("missing")), &embedded).is_none());
        assert!(embedded.find_file("x86-64.sla").is_some());
    }

    #[test]
    fn mixed_processor_indexes_keep_their_embedded_order_and_reject_aliases() {
        let parent = tempfile::tempdir().unwrap();
        let embedded = LanguageRegistry::embedded();
        let first = embedded.find_file("x86.ldefs").unwrap();
        let second = embedded.find_file("AARCH64.ldefs").unwrap();
        let resources = [
            ("x86.ldefs", first.as_slice()),
            ("AARCH64.ldefs", second.as_slice()),
        ];
        let new = || Directory::new(parent.path());
        let (dirs, registry) = load_staged(new, resources).unwrap();
        let ids: Vec<_> = registry
            .get_descriptions()
            .iter()
            .map(|d| d.get_id())
            .collect();
        assert!(ids.first().unwrap().starts_with("x86:"));
        assert!(ids.iter().any(|id| id.starts_with("AARCH64:")));
        drop(dirs);
        let aliased = [
            resources[0],
            resources[1],
            ("old/x86.ldefs", first.as_slice()),
        ];
        assert!(load_staged(new, aliased).is_none());
        assert_eq!(fs::read_dir(parent.path()).unwrap().count(), 0);
    }

    #[test]
    fn staged_registry_preserves_every_language_and_file() {
        let parent = tempfile::tempdir().unwrap();
        let embedded = LanguageRegistry::embedded();
        let (dir, registry) = prepare(|| Directory::new(parent.path()), &embedded).unwrap();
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
