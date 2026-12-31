//! Opt-in native desktop scenario for scripts/benchmark-desktop.py. This runs
//! after the ordinary App::ui callback has built the frame. All file and
//! search jobs still go through the desktop's normal dispatch and adoption.
use super::{DesktopApp, Intent, MemoryMode, SearchKind, SearchState, Tab, egui};
use crate::performance::event;
use crate::program_listing::{Position, Rank, Row};
use crate::search::MemorySearchSpec;
use crate::search_text::{TextSearchSpec, TextSourceKey, TextSources};
use eframe::glow::{self, HasContext};
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub(super) fn tick(app: &mut DesktopApp, ctx: &egui::Context, frame: &eframe::Frame) -> bool {
    thread_local! {
        static RUN: RefCell<Option<Scenario>> = RefCell::new(
            std::env::var("GHIDRA_RUST_BENCH_DESKTOP").ok().map(Scenario::new)
        );
    }
    RUN.with_borrow_mut(|run| {
        let Some(run) = run else { return false };
        // An extra layout pass is CPU work, but isn't another submitted frame.
        if !ctx.will_discard() {
            run.advance(app, ctx, frame);
        }
        true
    })
}

enum Stage {
    First,
    Listing,
    Code,
    Navigate,
    ReturnToMain,
    Cached,
    Frames(usize),
    Analysis,
    Text,
    Memory,
    Save,
    Closed,
    Reopen,
    Idle(Instant),
    AfterClose,
    Released(Instant),
    Done,
}

struct Scenario {
    stage: Stage,
    sha256: String,
    branch: u64,
    pcs: [u64; 2],
    project: Option<tempfile::TempDir>,
    evidence: serde_json::Value,
    display: Option<Display>,
}

impl Scenario {
    fn new(sha256: String) -> Self {
        assert_eq!(sha256.len(), 64);
        Self {
            stage: Stage::First,
            sha256,
            branch: 0,
            pcs: [0; 2],
            project: None,
            evidence: json!({}),
            display: None,
        }
    }

    fn project_path(&self) -> PathBuf {
        self.project.as_ref().unwrap().path().join("fixture.grproj")
    }

    fn active_frame(&mut self, app: &mut DesktopApp, ctx: &egui::Context, n: usize) -> Stage {
        assert_eq!(app.view().unwrap().address, self.branch);
        if n == 0 {
            let mut mapped = app
                .semantic
                .mappings
                .iter()
                .flat_map(|m| &m.addresses)
                .copied()
                .filter(|&pc| pc != self.branch && app.listing().contains(pc));
            let a = mapped.next().expect("mapped instruction");
            self.pcs = [
                a,
                mapped
                    .find(|&pc| pc != a)
                    .expect("second mapped instruction"),
            ];
            app.start_auto_analysis();
        }
        event("desktop_active", ctx.cumulative_frame_nr());
        if app.analysis_plan.is_some() {
            event("desktop_analyzing", n as u64);
        }
        if n == 60 {
            Stage::Analysis
        } else {
            app.select_instruction(self.pcs[n % 2]);
            assert!(!app.semantic.ranges.is_empty());
            Stage::Frames(n + 1)
        }
    }

    fn save(&mut self, app: &mut DesktopApp, ctx: &egui::Context) {
        app.tab = Tab::Listing;
        app.select_instruction(self.pcs[0]);
        self.evidence["selected"] = json!(app.selected);
        self.evidence["function"] = json!(self.branch);
        self.evidence["analysis_sha256"] = json!(analysis_hash(app));
        self.evidence["functions"] = json!(app.info.as_ref().unwrap().functions.len());
        self.evidence["analysis_partial"] =
            json!(app.discovery_saved.as_ref().unwrap().report.partial);
        self.project =
            Some(tempfile::tempdir_in(std::env::var_os("GHIDRA_RUST_PERF_DIR").unwrap()).unwrap());
        assert!(app.project_path.is_none() && app.embed_binary && !app.dirty());
        app.project_path = Some(self.project_path());
        event("desktop_save_begin", 0);
        app.save_project(false, ctx);
        assert!(app.file_job.is_some());
    }

    fn advance(&mut self, app: &mut DesktopApp, ctx: &egui::Context, frame: &eframe::Frame) {
        if let Some(display) = &self.display {
            assert_eq!(
                ctx.viewport_rect().size(),
                egui::vec2(display.width, display.height),
                "Desktop resized during benchmark"
            );
            assert_eq!(ctx.pixels_per_point(), display.scale);
        }
        let idle = app.worker_idle()
            && app.file_job.is_none()
            && app.preparing_baseline.is_none()
            && app.upgrade.is_none()
            && !app.graph_preparation.awaits(|_| true)
            && app.deferred_restore.is_none()
            && app.symbol_fetch.is_none();
        self.stage = match self.stage {
            Stage::First => {
                self.display = Some(first_frame(ctx, frame));
                Stage::Listing
            }
            Stage::Listing => {
                if app.analyze_prompt.take().is_some() {
                    // The dialog was still in the frame that just finished.
                    ctx.request_repaint();
                    return;
                }
                if !listed(app) {
                    return;
                }
                let info = app.info.as_ref().unwrap();
                assert_eq!(info.sha256, self.sha256);
                assert_eq!(app.view().unwrap().address, entry(app, "main"));
                event("desktop_listing", 1);
                if app.decompiled().is_empty() {
                    Stage::Code
                } else {
                    // Both replies can be adopted during a single UI pass.
                    event("desktop_code", 1);
                    Stage::Navigate
                }
            }
            Stage::Code if !app.decompiled().is_empty() && listed(app) => {
                event("desktop_code", 1);
                Stage::Navigate
            }
            Stage::Navigate if idle => {
                self.evidence["main_sha256"] = json!(function_hash(app));
                self.branch = entry(app, "branch_loop");
                app.navigate(self.branch, true, ctx);
                Stage::ReturnToMain
            }
            Stage::ReturnToMain if idle && listed(app) && !app.decompiled().is_empty() => {
                assert_eq!(app.view().unwrap().address, self.branch);
                let main = entry(app, "main");
                event("desktop_cached_begin", main);
                app.navigate(main, true, ctx);
                // Both components must be available synchronously. Stop
                // timing only after the following pass has shown the row.
                assert_eq!(app.view().unwrap().address, main);
                assert!(app.worker_idle() && !app.decompiled().is_empty());
                Stage::Cached
            }
            Stage::Cached if listed(app) && !app.decompiled().is_empty() => {
                event("desktop_cached_end", app.view().unwrap().address);
                assert_eq!(function_hash(app), self.evidence["main_sha256"]);
                app.navigate(self.branch, true, ctx);
                assert_eq!(app.view().unwrap().address, self.branch);
                assert!(app.worker_idle() && !app.decompiled().is_empty());
                Stage::Frames(0)
            }
            Stage::Frames(0) if !idle || !listed(app) || app.decompiled().is_empty() => return,
            Stage::Frames(n) => self.active_frame(app, ctx, n),
            Stage::Analysis if idle && app.analysis_plan.is_none() => {
                assert!(app.strings_scanned && app.discovery_saved.is_some());
                assert!(app.search_available());
                event("desktop_text_begin", 0);
                app.start_text_search(TextSearchSpec {
                    query: "branch_loop".into(),
                    match_case: true,
                    sources: TextSources::NAMES,
                });
                Stage::Text
            }
            Stage::Text => {
                let view = app.searches.current.as_ref().unwrap();
                if view.active() {
                    return;
                }
                event("desktop_text_end", view.count() as u64);
                assert!(app.tab == Tab::Search);
                assert_eq!(view.state(), SearchState::Complete);
                let SearchKind::Text(text) = &view.kind else {
                    panic!("Expected program text")
                };
                assert_eq!(text.hits().len(), 1);
                assert_eq!(text.hits()[0].key, TextSourceKey::Name(self.branch));
                assert_eq!(text.hits()[0].address, Some(self.branch));
                self.evidence["name_bytes"] = json!(text.result.as_ref().unwrap().scanned);
                let spec = MemorySearchSpec::hex("D9 6E A5 ?? B7 C8").unwrap();
                event("desktop_memory_begin", 0);
                app.start_memory_search(spec, MemoryMode::Hex, ctx);
                Stage::Memory
            }
            Stage::Memory => {
                let view = app.searches.current.as_ref().unwrap();
                if view.active() {
                    return;
                }
                event("desktop_memory_end", view.count() as u64);
                assert!(app.tab == Tab::Search);
                assert_eq!(view.state(), SearchState::Complete);
                let SearchKind::Memory(memory) = &view.kind else {
                    panic!("Expected memory")
                };
                self.evidence["memory_hits"] = json!(
                    memory
                        .hits()
                        .iter()
                        .map(|h| (h.address, h.length))
                        .collect::<Vec<_>>()
                );
                self.evidence["memory_bytes"] = json!(memory.session.as_ref().unwrap().scanned());
                self.save(app, ctx);
                Stage::Save
            }
            Stage::Save if app.file_job.is_none() => {
                event("desktop_save_end", 1);
                assert!(!app.dirty(), "{}", app.status);
                event(
                    "desktop_project_bytes",
                    self.project_path().metadata().unwrap().len(),
                );
                app.request_intent(Intent::Close, ctx);
                Stage::Closed
            }
            Stage::Closed => {
                assert!(app.info.is_none() && app.view().is_none() && app.client.is_none());
                event("desktop_reopen_begin", 0);
                app.request_intent(Intent::OpenProjectPath(self.project_path()), ctx);
                Stage::Reopen
            }
            Stage::Reopen if listed(app) && !app.decompiled().is_empty() => {
                event("desktop_reopen_end", 1);
                assert!(app.project_binary.is_some() && app.cached_graph && app.saved_analysis);
                assert_eq!(app.project_path.as_ref(), Some(&self.project_path()));
                assert_eq!(app.info.as_ref().unwrap().sha256, self.sha256);
                assert_eq!(app.view().unwrap().address, self.branch);
                assert_eq!(app.selected, Some(self.pcs[0]));
                assert_eq!(analysis_hash(app), self.evidence["analysis_sha256"]);
                assert!(!app.dirty());
                event("desktop_verified", 1);
                // The optional external sampler waits for this complete line
                // before measuring an undisturbed slice of the idle window.
                println!(
                    "{}",
                    json!({"display":self.display, "evidence":self.evidence,
                        "engine_fingerprint": crate::project::ENGINE_FINGERPRINT,
                        "logical_cpus_available": std::thread::available_parallelism().unwrap().get()})
                );
                std::io::Write::flush(&mut std::io::stdout()).unwrap();
                if std::env::var_os("GHIDRA_RUST_BENCH_RESOURCES").is_some() {
                    Stage::Idle(Instant::now() + Duration::from_secs(7))
                } else {
                    app.request_intent(Intent::Quit, ctx);
                    Stage::Done
                }
            }
            Stage::Idle(deadline) | Stage::Released(deadline) if Instant::now() < deadline => {
                // Let eframe sleep or repaint as usual. Polling here would
                // measure the driver's CPU consumption instead of idle cost.
                ctx.request_repaint_after(deadline.saturating_duration_since(Instant::now()));
                return;
            }
            Stage::Idle(_) => {
                assert!(idle && app.client.is_some());
                event("resource_idle_end", 0);
                app.request_intent(Intent::Close, ctx);
                Stage::AfterClose
            }
            Stage::AfterClose => {
                assert!(app.info.is_none() && app.view().is_none() && app.client.is_none());
                event("resource_closed", 0);
                Stage::Released(Instant::now() + Duration::from_secs(1))
            }
            Stage::Released(_) => {
                assert!(app.info.is_none() && app.client.is_none());
                app.request_intent(Intent::Quit, ctx);
                Stage::Done
            }
            _ => return,
        };
        ctx.request_repaint();
    }
}

#[derive(Serialize)]
struct Display {
    renderer: String,
    version: String,
    width: f32,
    height: f32,
    scale: f32,
}

// The parent uses the same system-wide monotonic clock before process creation.
#[cfg(target_os = "linux")]
fn monotonic_ns() -> u64 {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: now is writable for a timespec and CLOCK_MONOTONIC is valid on Linux.
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) },
        0
    );
    now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64
}

#[cfg(windows)]
fn monotonic_ns() -> u64 {
    use windows_sys::Win32::System::Performance::{
        QueryPerformanceCounter, QueryPerformanceFrequency,
    };
    let (mut ticks, mut frequency) = (0, 0);
    // SAFETY: both functions receive live, writable 64-bit counters.
    unsafe {
        assert_ne!(QueryPerformanceCounter(&mut ticks), 0);
        assert_ne!(QueryPerformanceFrequency(&mut frequency), 0);
    }
    assert!(ticks >= 0 && frequency > 0);
    (ticks as u128 * 1_000_000_000 / frequency as u128)
        .try_into()
        .unwrap()
}

fn first_frame(ctx: &egui::Context, frame: &eframe::Frame) -> Display {
    event("desktop_first", monotonic_ns());
    let gl = frame.gl().expect("Native Glow renderer");
    // SAFETY: eframe has made this window's GL context current on
    // this thread. Both constants are valid glGetString queries.
    let (renderer, version) = unsafe {
        (
            gl.get_parameter_string(glow::RENDERER),
            gl.get_parameter_string(glow::VERSION),
        )
    };
    let size = ctx.viewport_rect().size();
    Display {
        renderer,
        version,
        width: size.x,
        height: size.y,
        scale: ctx.pixels_per_point(),
    }
}

// A graph in the result store alone cannot establish that an instruction is
// in view. Check the same generation, layout and fully visible rows as the pane.
fn listed(app: &DesktopApp) -> bool {
    let (Some(info), Some(view), Some(pc), Some((first, last)), Some(rows)) = (
        &app.info,
        app.view(),
        app.selected,
        app.program.shown,
        app.program.current_rows(app.generation),
    ) else {
        return false;
    };
    let position = Position::new(pc, Rank::Body);
    if app.tab != Tab::Listing || !(first..=last).contains(&position) {
        return false;
    }
    let layout = rows
        .layout(&info.functions, &app.program.expanded)
        .with_evidence(&app.program.evidence.index)
        .with_anchor(app.program.anchor);
    matches!(layout.exact(position), Some(Row::Instruction { owner, .. }) if owner == view.address)
}

fn entry(app: &DesktopApp, name: &str) -> u64 {
    app.info
        .as_ref()
        .unwrap()
        .functions
        .iter()
        .find(|f| f.name == name)
        .unwrap()
        .address
}

fn function_hash(app: &DesktopApp) -> String {
    digest(&(
        app.view().unwrap(),
        app.decompiled(),
        app.semantic.mappings.as_ref(),
        app.semantics(),
    ))
}

fn analysis_hash(app: &DesktopApp) -> String {
    let info = app.info.as_ref().unwrap();
    let view = crate::project::persistable_view(app.view().unwrap(), &info.sections);
    let snapshot = app.discovery_saved.as_ref().unwrap();
    let report = &snapshot.report;
    digest(&(
        &info.functions,
        view,
        app.decompiled(),
        app.semantic.mappings.as_ref(),
        app.semantics(),
        &app.strings,
        &snapshot.done,
        &snapshot.pending,
        &snapshot.failed,
        &snapshot.limited,
        &report.references,
        report.partial,
        report
            .data
            .as_ref()
            .map(|data| (&data.references, data.partial)),
        report
            .addresses
            .as_ref()
            .map(|data| (&data.references, data.partial)),
    ))
}

fn digest(value: &impl Serialize) -> String {
    let mut hash = Sha256::new();
    serde_json::to_writer(&mut hash, value).unwrap();
    format!("{:x}", hash.finalize())
}
