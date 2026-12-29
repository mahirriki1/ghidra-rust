//! Install only in the dedicated Linux worker. Its /tmp is a fresh private
//! tmpfs, and the engine's directory API reads the files lazily by path.
use ghidra_decompiler::{
    embedded_languages::EMBEDDED_FILES,
    sleigh_arch::{LanguageRegistry, global_language_registry, set_global_language_registry},
};
use std::{fs, os::unix::fs::PermissionsExt, path::Path, sync::Arc};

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

fn prepare(
    parent: &Path,
    previous: &LanguageRegistry,
) -> Option<(tempfile::TempDir, LanguageRegistry)> {
    let dir = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)
        .ok()?;
    for (name, data) in files() {
        fs::write(dir.path().join(name), data).ok()?;
    }
    let registry = LanguageRegistry::from_directory(dir.path()).ok()?;
    // The directory API can silently omit unreadable entries. Only publish
    // a complete registry, even if the affected file is not a language index.
    if files().any(|(name, bytes)| registry.find_file(name).as_deref() != Some(bytes))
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
            let data = registry.find_file(file.path).unwrap();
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
