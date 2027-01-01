//! Install only in the dedicated worker. The engine reads the files lazily
//! by path. Linux has a private tmpfs. On Windows the host holds one
//! directory through worker exit. Its four files live only during engine
//! construction. Any staging failure leaves the embedded registry in place.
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
pub(crate) use windows::Lease;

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

pub(crate) struct Installation {
    _directories: Vec<Directory>,
    previous: Arc<LanguageRegistry>,
}

impl Installation {
    fn publish(
        previous: Arc<LanguageRegistry>,
        directories: Vec<Directory>,
        registry: LanguageRegistry,
    ) -> Self {
        let installation = Self {
            _directories: directories,
            previous,
        };
        set_global_language_registry(registry);
        installation
    }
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

#[cfg(any(test, target_os = "linux"))]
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

#[cfg(target_os = "linux")]
pub(super) fn install() -> Option<Installation> {
    let span = crate::performance::span("open_language_registry");
    let previous = global_language_registry();
    let next = || Directory::new(Path::new("/tmp"));
    let (directories, registry) = prepare(next, &previous)?;
    let installation = Installation::publish(previous, directories, registry);
    span.finish(files().map(|(_, bytes)| bytes.len() as u64).sum());
    Some(installation)
}

// Program::from_image is also used in-process by libraries and tests.
// An environment variable alone must never authorize a global registry
// change there. Only the protocol thread in a dedicated bound worker may
// enter this scope. Drop resets it on errors and unwinding too.
#[cfg(windows)]
thread_local! {
    static BOUND_OPEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(windows)]
pub(super) struct BoundOpen(bool);

#[cfg(windows)]
pub(super) fn bound_open() -> BoundOpen {
    BoundOpen(BOUND_OPEN.replace(true))
}

#[cfg(windows)]
impl Drop for BoundOpen {
    fn drop(&mut self) {
        BOUND_OPEN.set(self.0);
    }
}

#[cfg(any(windows, test))]
fn specs<'a>(registry: &'a LanguageRegistry, target: &str) -> Option<[&'a str; 3]> {
    let (index, id, warnings) = registry.resolve_architecture(target).ok()?;
    if id != target || !warnings.is_empty() {
        return None;
    }
    let description = registry.get_descriptions().get(index)?;
    let (language, compiler) = id.rsplit_once(':')?;
    let tag = description.get_compiler(compiler).ok()?;
    // The engine permits a missing compiler to resolve to a default tag.
    // A subset is usable only for an exact language and compiler match.
    (description.get_id() == language && tag.get_id() == compiler).then(|| {
        [
            description.get_sla_file(),
            description.get_processor_spec(),
            tag.get_spec(),
        ]
    })
}

#[cfg(any(windows, test))]
fn prepare_target(
    directory: Directory,
    previous: &LanguageRegistry,
    target: &str,
) -> Option<(Vec<Directory>, LanguageRegistry, u64)> {
    let names = specs(previous, target)?;
    if !REPACKED.iter().any(|(path, _)| *path == names[0]) {
        return None;
    }
    // Find a candidate index among bundled bytes only. The processor
    // name need not match its filename (e.g. AppleSilicon.ldefs). The
    // engine must independently resolve it to the exact same three files.
    let id = format!(r#""{}""#, target.rsplit_once(':')?.0);
    let selected: Vec<_> = files()
        .filter(|(path, data)| {
            names.contains(path)
                || (path.ends_with(".ldefs") && memchr::memmem::find(data, id.as_bytes()).is_some())
        })
        .collect();
    if selected.len() != 4 {
        return None;
    }
    let bytes = selected.iter().map(|(_, data)| data.len() as u64).sum();
    let mut directory = Some(directory);
    let (dirs, registry) = load_staged(|| directory.take(), selected)?;
    if !registry.get_warnings().is_empty() || specs(&registry, target)? != names {
        return None;
    }
    Some((dirs, registry, bytes))
}

#[cfg(windows)]
pub(crate) fn install_for(target: &str) -> Option<Installation> {
    if !BOUND_OPEN.get() {
        return None;
    }
    let span = crate::performance::span("open_language_registry");
    let previous = global_language_registry();
    let (directories, registry, bytes) =
        prepare_target(windows::leased_directory()?, &previous, target)?;
    let installation = Installation::publish(previous, directories, registry);
    span.finish(bytes);
    Some(installation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghidra_decompiler::slaformat::decompress_sla;

    #[test]
    fn each_target_keeps_its_exact_language_and_compiler_and_only_four_files() {
        let parent = tempfile::tempdir().unwrap();
        let embedded = LanguageRegistry::embedded();
        for target in [
            "x86:LE:64:default:gcc",
            "x86:LE:64:default:windows",
            "x86:LE:32:default:windows",
            "x86:LE:32:default:gcc",
            "AARCH64:LE:64:v8A:windows",
            "AARCH64:LE:64:v8A:default",
            "AARCH64:LE:64:AppleSilicon:default",
            "ARM:LE:32:v8:default",
            "MIPS:LE:32:default:default",
            "MIPS:BE:32:default:default",
            "PowerPC:BE:32:default:default",
            "PowerPC:LE:64:default:default",
            "RISCV:LE:32:default:gcc",
            "RISCV:LE:64:default:gcc",
        ] {
            let dir = Directory::new(parent.path()).unwrap();
            let (directories, registry, bytes) = prepare_target(dir, &embedded, target)
                .unwrap_or_else(|| panic!("cannot stage {target}"));
            assert_eq!(directories.len(), 1);
            let files: Vec<_> = fs::read_dir(directories[0].path())
                .unwrap()
                .map(|e| e.unwrap().metadata().unwrap().len())
                .collect();
            assert_eq!(files.len(), 4, "{target}");
            assert_eq!(files.iter().sum::<u64>(), bytes);
            let [sla, processor, compiler] = specs(&embedded, target).unwrap();
            assert!(
                registry.find_file(sla) != embedded.find_file(sla),
                "{target}"
            );
            for name in [processor, compiler] {
                assert!(
                    registry.find_file(name) == embedded.find_file(name),
                    "{target}"
                );
            }
            drop(directories);
            assert!(fs::read_dir(parent.path()).unwrap().next().is_none());
        }
    }

    #[cfg(windows)]
    #[test]
    fn unknown_compilers_cannot_silently_use_the_first_tag() {
        let parent = tempfile::tempdir().unwrap();
        let embedded = LanguageRegistry::embedded();
        for target in ["x86:LE:64:default:unknown", "invalid"] {
            let dir = Directory::new(parent.path()).unwrap();
            assert!(prepare_target(dir, &embedded, target).is_none());
            assert!(fs::read_dir(parent.path()).unwrap().next().is_none());
        }
        assert!(install_for("x86:LE:64:default:gcc").is_none());
    }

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
