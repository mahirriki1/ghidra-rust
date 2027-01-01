//! Install only in the dedicated Linux worker. Its /tmp is a fresh private
//! tmpfs, and the engine's directory API reads the files lazily by path.
use ghidra_decompiler::{
    embedded_languages::EMBEDDED_FILES,
    sleigh_arch::{LanguageRegistry, global_language_registry, set_global_language_registry},
};
use std::{fs, io::Write, os::unix::fs::PermissionsExt, path::Path, sync::Arc};

static REPACKED: &[(&str, &[u8])] = include!(concat!(env!("OUT_DIR"), "/worker_sla.rs"));

pub(super) struct Installation {
    _directory: tempfile::TempDir,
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
fn stage<'a>(dir: &Path, path: &'a str, data: &[u8]) -> Option<&'a str> {
    if path.contains('\\') || path.split('/').any(|part| matches!(part, "" | "." | "..")) {
        return None;
    }
    let name = path.rsplit('/').next()?;
    fs::File::create_new(dir.join(name))
        .ok()?
        .write_all(data)
        .ok()?;
    Some(name)
}

fn prepare(
    parent: &Path,
    previous: &LanguageRegistry,
) -> Option<(tempfile::TempDir, LanguageRegistry)> {
    let dir = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)
        .ok()?;
    let mut staged = std::collections::BTreeMap::new();
    let mut last_definition = None;
    let mut group = dir.path().to_owned();
    for (path, data) in files() {
        // The engine reads the root first, then sorted child directories.
        // Within each it sorts by filename. Keep embedded processor order
        // when a later index sorts earlier (e.g. ARM after AppleSilicon).
        let leaf = path.rsplit('/').next()?;
        if leaf.ends_with(".ldefs") && last_definition.replace(leaf).is_some_and(|old| old > leaf) {
            group = dir.path().join(format!("{:08}", staged.len()));
            fs::create_dir(&group).ok()?;
        }
        let name = stage(&group, path, data)?;
        if staged.insert(name, data).is_some() {
            return None;
        }
    }
    let registry = LanguageRegistry::from_directory(dir.path()).ok()?;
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
    let (directory, registry) = prepare(Path::new("/tmp"), &previous)?;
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
        let dir = tempfile::tempdir_in(parent.path()).unwrap();
        for path in [
            "../other",
            "old/../other",
            "old//other",
            "old\\other",
            "/other",
            ".",
        ] {
            assert!(stage(dir.path(), path, b"invalid").is_none());
        }
        assert!(!parent.path().join("other").exists());
        assert_eq!(
            stage(dir.path(), "old/test.ldefs", b"first"),
            Some("test.ldefs")
        );
        assert!(stage(dir.path(), "test.ldefs", b"second").is_none());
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
            "ARM7_le.sla",
            "mips32le.sla",
            "mips32be.sla",
            "ppc_32_be.sla",
            "ppc_64_le.sla",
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
