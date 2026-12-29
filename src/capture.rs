//! Developer-only native screenshots, compiled with `--features capture`.
//!
//! `GHIDRA_RUST_CAPTURE_TO=<new.ppm>` writes one frame after the desktop has
//! been idle for `GHIDRA_RUST_CAPTURE_DELAY` seconds (default 6) and exits.
//! `GHIDRA_RUST_CAPTURE_GOTO=<hex>` navigates once the binary is open,
//! `GHIDRA_RUST_CAPTURE_TAB=<graph|strings|crypto|decode|hex|references>`
//! shows that view, and `GHIDRA_RUST_CAPTURE_SELECT=<hex>` then selects one of
//! its instructions. `GHIDRA_RUST_CAPTURE_ANALYZE=1` runs every automatic
//! analysis first; otherwise the first-open prompt is dismissed without
//! analyzing. `GHIDRA_RUST_CAPTURE_SIZE=<width>x<height>` resizes the window.
//! `GHIDRA_RUST_CAPTURE_UPDATES=1` opens the update dialog after analysis/checks.
//! `GHIDRA_RUST_CAPTURE_CACHE_CHECK=A,B` checks cache/history/selection/Refresh
//! for two hex function entries. `GHIDRA_RUST_CAPTURE_PROJECT=<new.grproj>`
//! also saves and reopens a project. On the listing_edits.S fixture use
//! `GHIDRA_RUST_CAPTURE_LISTING_PROJECT=<new.grproj>` for the listing editor.
//! Optionally pass `GHIDRA_RUST_CAPTURE_LISTING_EXTERNAL=<fixture>` to
//! save an external project and explicitly answer the Locate Binary dialog.
//! Use `GHIDRA_RUST_CAPTURE_DECOMPILER=<new.grproj>` with the decompiler
//! fixture to check pseudocode navigation, evidence, edits and project reopen.
//! For the original debug_records.cpp fixture, set GHIDRA_RUST_CAPTURE_PDB_CHECK
//! to its matching PDB and GHIDRA_RUST_CAPTURE_PROJECT to a new project.
//! Listing, PDB and decompiler checks publish a new PPM only after reaping
//! their worker, then close normally to release the reopened project.
use eframe::egui;
use std::io::Write;
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicBool, Ordering},
};

// The normal event-loop exit runs destructors and flushes performance
// events. Report a failed file job to main without aborting that cleanup.
static FAILED: AtomicBool = AtomicBool::new(false);

pub(crate) fn fail(reason: &str) {
    eprintln!("capture failed: {reason}");
    FAILED.store(true, Ordering::Relaxed);
}

pub fn capture_failed() -> bool {
    FAILED.load(Ordering::Relaxed)
}
use std::time::{Duration, Instant};

pub struct Capture {
    path: std::path::PathBuf,
    pub cache_check: Option<CacheCheck>,
    pub listing_check: Option<ListingCheck>,
    pub decompiler_check: Option<DecompilerCheck>,
    fixture_frame: Option<PendingFrame>,
    delay: Duration,
    pub goto: Option<u64>,
    pub select: Option<u64>,
    pub tab: Option<String>,
    pub analyze: bool,
    pub updates: bool,
    pub pdb_check: Option<PdbCheck>,
    pub size: Option<egui::Vec2>,
    idle_since: Option<Instant>,
    requested: bool,
}

impl Capture {
    pub fn from_env() -> Option<Self> {
        let path = std::env::var_os("GHIDRA_RUST_CAPTURE_TO")?.into();
        let delay = std::env::var("GHIDRA_RUST_CAPTURE_DELAY")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(6.0);
        let address = |name| {
            std::env::var(name)
                .ok()
                .and_then(|value| u64::from_str_radix(value.trim_start_matches("0x"), 16).ok())
        };
        let size = std::env::var("GHIDRA_RUST_CAPTURE_SIZE")
            .ok()
            .and_then(|size| {
                let (width, height) = size.split_once('x')?;
                Some(egui::vec2(width.parse().ok()?, height.parse().ok()?))
            });
        Some(Self {
            path,
            listing_check: std::env::var_os("GHIDRA_RUST_CAPTURE_LISTING_PROJECT").map(|path| {
                ListingCheck {
                    project: path.into(),
                    external: std::env::var_os("GHIDRA_RUST_CAPTURE_LISTING_EXTERNAL")
                        .map(Into::into),
                    located: false,
                    step: 0,
                }
            }),
            fixture_frame: None,
            decompiler_check: std::env::var_os("GHIDRA_RUST_CAPTURE_DECOMPILER").map(|project| {
                DecompilerCheck {
                    project: project.into(),
                    step: 0,
                    pc: 0,
                }
            }),
            cache_check: std::env::var("GHIDRA_RUST_CAPTURE_CACHE_CHECK")
                .ok()
                .map(|value| {
                    let (a, b) = value
                        .split_once(',')
                        .expect("Cache check needs A,B hexadecimal function addresses");
                    CacheCheck {
                        a: u64::from_str_radix(a.trim_start_matches("0x"), 16).expect("A"),
                        b: u64::from_str_radix(b.trim_start_matches("0x"), 16).expect("B"),
                        step: 0,
                        epoch: 0,
                        pc: 0,
                        graph: None,
                        code: None,
                        project: std::env::var_os("GHIDRA_RUST_CAPTURE_PROJECT").map(Into::into),
                    }
                }),
            delay: Duration::from_secs_f32(delay),
            goto: address("GHIDRA_RUST_CAPTURE_GOTO"),
            select: address("GHIDRA_RUST_CAPTURE_SELECT"),
            tab: std::env::var("GHIDRA_RUST_CAPTURE_TAB").ok(),
            analyze: std::env::var_os("GHIDRA_RUST_CAPTURE_ANALYZE").is_some(),
            updates: std::env::var_os("GHIDRA_RUST_CAPTURE_UPDATES").is_some(),
            pdb_check: std::env::var_os("GHIDRA_RUST_CAPTURE_PDB_CHECK").map(|pdb| PdbCheck {
                pdb: pdb.into(),
                project: std::env::var_os("GHIDRA_RUST_CAPTURE_PROJECT")
                    .expect("PDB check needs a new GHIDRA_RUST_CAPTURE_PROJECT")
                    .into(),
                ..Default::default()
            }),
            size,
            idle_since: None,
            requested: false,
        })
    }

    pub(crate) fn checked(&mut self, key: FixtureKey) {
        match key.fixture {
            Fixture::Desktop => {}
            Fixture::Cache => self.cache_check = None,
            Fixture::Listing => self.listing_check = None,
            Fixture::Pdb => self.pdb_check = None,
            Fixture::Decompiler => self.decompiler_check = None,
        }
        self.fixture_frame = Some(PendingFrame {
            key,
            image: Arc::default(),
        });
    }

    pub(crate) fn ready_frame(&self) -> Option<ReadyFrame> {
        let frame = self.fixture_frame.as_ref()?;
        Some(ReadyFrame {
            key: frame.key,
            path: self.path.clone(),
            image: frame.image.get()?.clone(),
        })
    }

    /// Hand reopened fixtures back to the desktop for normal shutdown.
    /// A process exit would skip the extracted image's destructor.
    pub fn tick(&mut self, context: &egui::Context, idle: bool, desktop: FixtureKey) {
        context.request_repaint_after(Duration::from_millis(100));
        if !idle {
            self.idle_since = None;
            return;
        }
        let since = *self.idle_since.get_or_insert_with(Instant::now);
        if !self.requested && since.elapsed() >= self.delay {
            self.requested = true;
            let frame = self.fixture_frame.get_or_insert_with(|| PendingFrame {
                key: desktop,
                image: Arc::default(),
            });
            let image_slot = Arc::clone(&frame.image);
            let repaint = context.clone();
            context.send_viewport_cmd(egui::ViewportCommand::Screenshot(
                egui::ScreenshotCallback::new(move |image| {
                    let _ = image_slot.set(image);
                    repaint.request_repaint();
                }),
            ));
        }
    }
}

/// Quitting after an automated check is permitted only for the same
/// displayed function, selection, project and annotation state.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ViewBinding {
    pub(crate) generation: u64,
    pub(crate) selection: u64,
    pub(crate) pc: Option<u64>,
    pub(crate) revision: u64,
    pub(crate) result_revision: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fixture {
    Desktop,
    Cache,
    Listing,
    Pdb,
    Decompiler,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct FixtureKey {
    pub fixture: Fixture,
    pub program: u64,
    pub view: ViewBinding,
}

struct PendingFrame {
    key: FixtureKey,
    image: Arc<OnceLock<Arc<egui::ColorImage>>>,
}

pub(crate) struct ReadyFrame {
    pub key: FixtureKey,
    pub path: std::path::PathBuf,
    pub image: Arc<egui::ColorImage>,
}

pub(crate) fn save_fixture_frame(
    path: &std::path::Path,
    image: &egui::ColorImage,
    guards: &crate::save_guards::Guards,
) -> std::io::Result<()> {
    #[cfg(windows)]
    crate::windows::validate_local_path(path)?;
    let directory = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."))
        .canonicalize()?;
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::other("Missing frame name"))?;
    let destination = directory.join(name);
    #[cfg(windows)]
    crate::windows::validate_local_path(&destination)?;
    let check = || guards.check(&destination).map_err(std::io::Error::other);
    check()?;
    let mut output = tempfile::NamedTempFile::new_in(directory)?;
    write_ppm(output.as_file_mut(), image)?;
    output.as_file().sync_all()?;
    check()?;
    output.persist_noclobber(&destination)?;
    Ok(())
}

fn write_ppm(file: impl Write, image: &egui::ColorImage) -> std::io::Result<()> {
    let [width, height] = image.size;
    let mut file = std::io::BufWriter::new(file);
    write!(file, "P6\n{width} {height}\n255\n")?;
    for pixel in &image.pixels {
        file.write_all(&[pixel.r(), pixel.g(), pixel.b()])?;
    }
    file.flush()
}

/// Developer-only native scenario. Assertions are exercised through the actual
/// desktop's worker/event/render loop, without a user-visible automation flow.
pub struct ListingCheck {
    pub project: std::path::PathBuf,
    pub external: Option<std::path::PathBuf>,
    pub located: bool,
    pub step: u8,
}

pub struct CacheCheck {
    pub a: u64,
    pub b: u64,
    pub step: usize,
    pub epoch: u64,
    pub pc: u64,
    pub graph: Option<crate::result_store::Shared<crate::function_presentation::PreparedGraph>>,
    pub code:
        Option<crate::result_store::Shared<crate::function_presentation::PreparedDecompilation>>,
    pub project: Option<std::path::PathBuf>,
}

/// Original debug_records.cpp fixture. The capture host supplies both paths.
#[derive(Default)]
pub struct PdbCheck {
    pub pdb: std::path::PathBuf,
    pub project: std::path::PathBuf,
    pub submitted: bool,
    pub step: u8,
    pub entry: u64,
    pub pc: u64,
    pub epoch: u64,
    pub digest: String,
}

pub struct DecompilerCheck {
    pub project: std::path::PathBuf,
    pub step: u8,
    pub pc: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixture_capture_never_replaces_an_existing_destination_or_its_alias() {
        let dir = tempfile::tempdir().unwrap();
        let existing = dir.path().join("fixture");
        let alias = dir.path().join("alias");
        std::fs::write(&existing, b"original").unwrap();
        std::fs::hard_link(&existing, &alias).unwrap();
        let pixel = egui::ColorImage::filled([1, 1], egui::Color32::from_rgb(1, 2, 3));
        for path in [&existing, &alias] {
            assert!(save_fixture_frame(path, &pixel, &Default::default()).is_err());
            assert_eq!(std::fs::read(path).unwrap(), b"original");
        }
        // A missing destination can still be the path of a renamed input.
        let source = dir.path().join("renamed");
        let guard = crate::session::BinaryProtection::open(&existing).unwrap();
        let mut sources = crate::save_guards::Capture::default();
        sources.binary(Some(&guard), None);
        std::fs::rename(&existing, &source).unwrap();
        assert!(save_fixture_frame(&existing, &pixel, &sources.resolve().unwrap()).is_err());
        assert!(!existing.exists());
        assert_eq!(std::fs::read(&source).unwrap(), b"original");
        let fresh = dir.path().join("frame.ppm");
        save_fixture_frame(&fresh, &pixel, &Default::default()).unwrap();
        assert_eq!(std::fs::read(fresh).unwrap(), b"P6\n1 1\n255\n\x01\x02\x03");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 3);
    }
}
