//! A separate ignored test since winit permits one event loop per process.
//! Only the private project and the test viewport receive input.
use super::*;
use crate::app::commands::Action;
use crate::headless::{Command, Input};
use crate::project::index::{Search as TextSearch, Source};
use crate::session::Annotation;
use crate::theme;
use std::sync::mpsc;
use std::time::Instant;
use winit::platform::windows::EventLoopBuilderExtWindows;

#[path = "../../../tests/support/index_image.rs"]
mod image;
use image::{ENTRY, STRIDE};

const COUNT: u32 = 35;
const LAST: u64 = ENTRY + (COUNT as u64 - 1) * STRIDE;

#[derive(Clone, Copy, Debug)]
enum Step {
    Open,
    RestartAfterCancel,
    Build,
    Search,
    Navigate,
    ReadReferences,
    Refresh,
    Supersede,
    FirstSave,
    SecondSave,
    Reopen,
    Attach,
    LastRead,
    Done,
}

struct Run {
    app: DesktopApp,
    project: PathBuf,
    step: Step,
    limit: Instant,
    result: Option<mpsc::SyncSender<Result<(), String>>>,
}

impl Run {
    fn advance(&mut self, ctx: &egui::Context) -> Result<(), String> {
        use Step::*;
        let app = &mut self.app;
        if Instant::now() > self.limit {
            return Err("Timed out".into());
        }
        if app.file_dialogs.is_open() {
            return Err("An embedded project unexpectedly requested a file".into());
        }
        app.analyze_prompt = None;
        if app.file_job.is_some()
            || app.opening.is_some()
            || app.opening_project.is_some()
            || app.signature_replay.is_some()
            || app.deferred_restore.is_some()
            || app.pending.is_some()
            || !app.queue.is_empty()
            || app.results.preparing()
            || app.index_tasks.busy()
            || app.index_tasks.navigation.is_some()
        {
            return Ok(());
        }
        self.step = match self.step {
            Open | Reopen => {
                if app.project_path.as_ref() != Some(&self.project) || app.info.is_none() {
                    return Ok(());
                }
                let build = matches!(self.step, Open);
                if !build
                    && app
                        .session
                        .as_ref()
                        .and_then(|s| s.annotations.get(&ENTRY))
                        .is_none_or(|v| v.comment != "saved twice")
                {
                    return Err("Lost comment after reopen".into());
                }
                app.run_action(Action::ProjectIndex, ctx);
                if !app.project_index.open {
                    return Err("Project index command unavailable".into());
                }
                // The checkbox controls the next save, not the attached snapshot.
                app.embed_binary = false;
                app.start_project_index(build, ctx)?;
                app.embed_binary = true;
                if build {
                    let epoch = app.worker_epoch;
                    app.run_action(Action::Cancel, ctx);
                    if !app
                        .index_tasks
                        .task
                        .as_ref()
                        .is_some_and(|t| t.token.is_cancelled())
                        || app.client.is_none()
                        || app.worker_epoch != epoch
                    {
                        return Err(
                            "Background cancel did not preserve the interactive worker".into()
                        );
                    }
                    RestartAfterCancel
                } else {
                    Attach
                }
            }
            RestartAfterCancel => {
                app.start_project_index(true, ctx)?;
                Build
            }
            Build => {
                let progress = app.project_index.progress;
                if progress.decompiled != COUNT as usize {
                    return Err(format!("Incomplete build {progress:?}"));
                }
                app.project_index.search = TextSearch {
                    query: "call".into(),
                    source: Source::Disassembly,
                    case_sensitive: false,
                };
                app.start_index_search(ctx);
                Search
            }
            Search => {
                let hit = app
                    .project_index
                    .hits
                    .as_ref()
                    .and_then(|v| v.hits.last())
                    .ok_or("Missing assembly hit")?;
                if hit.owner != LAST || hit.pc != Some(LAST + 9) {
                    return Err("Wrong hit location".into());
                }
                app.navigate_reference(LAST, LAST + 9, ctx);
                Navigate
            }
            Navigate => {
                if !app.cached_graph || !app.saved_analysis || app.selected != Some(LAST + 9) {
                    return Err("Lazy result lost saved provenance or exact instruction".into());
                }
                let pc = app
                    .semantic
                    .mappings
                    .iter()
                    .flat_map(|m| &m.addresses)
                    .find(|&&pc| app.listing().contains(pc))
                    .copied()
                    .ok_or("No instruction mapping")?;
                app.select_instruction(pc);
                let byte = app
                    .semantic
                    .ranges
                    .first()
                    .ok_or("No linked pseudocode")?
                    .start;
                app.select_decompiled_byte(byte);
                if !app.semantic.addresses.contains(&pc) {
                    return Err("Selection sync lost".into());
                }
                app.project_index.show_references = true;
                app.start_index_references(ENTRY, None, ctx);
                ReadReferences
            }
            ReadReferences => {
                let (_, _, refs) = app
                    .project_index
                    .references
                    .as_ref()
                    .ok_or("Missing saved xrefs")?;
                if !refs
                    .rows
                    .iter()
                    .any(|r| r.owner == LAST && r.site == LAST + 9)
                {
                    return Err("Missing reference from final function".into());
                }
                app.refresh_function(ctx);
                Refresh
            }
            Refresh => {
                if app.view().is_none() || app.code.is_none() {
                    return Ok(());
                }
                if app.saved_analysis || app.cached_graph {
                    return Err("Explicit refresh reused an index record".into());
                }
                app.navigate(ENTRY + STRIDE, true, ctx);
                if app.index_tasks.navigation.is_none() {
                    return Err("No pending cold read".into());
                }
                app.navigate(ENTRY + 2 * STRIDE, true, ctx);
                Supersede
            }
            Supersede => {
                if app.view().is_none() || app.code.is_none() {
                    return Ok(());
                }
                if app.view().unwrap().address != ENTRY + 2 * STRIDE {
                    return Err("Stale selection won".into());
                }
                app.edit_annotation(
                    ENTRY,
                    Annotation {
                        comment: "first save".into(),
                        ..Default::default()
                    },
                )?;
                app.save_project(false, ctx);
                FirstSave
            }
            FirstSave => {
                if app.revision != app.saved_revision || app.project_index.attached.is_some() {
                    return Err("Unsaved revision or stale attachment".into());
                }
                app.edit_annotation(
                    ENTRY,
                    Annotation {
                        comment: "saved twice".into(),
                        ..Default::default()
                    },
                )?;
                app.save_project(false, ctx);
                SecondSave
            }
            SecondSave => {
                if app.revision != app.saved_revision {
                    return Err("Second save failed".into());
                }
                app.clear_binary();
                app.open_project(self.project.clone(), ctx);
                Reopen
            }
            Attach => {
                if app.project_index.progress.restored != COUNT as usize {
                    return Err("Saved pages failed to reattach".into());
                }
                app.navigate(ENTRY + 4 * STRIDE, true, ctx);
                LastRead
            }
            LastRead => {
                if !app.cached_graph
                    || !app.saved_analysis
                    || app.view().is_none_or(|v| v.address != ENTRY + 4 * STRIDE)
                {
                    return Err("Cold navigation after reopen failed".into());
                }
                Done
            }
            Done => Done,
        };
        Ok(())
    }
}

impl eframe::App for Run {
    fn on_exit(&mut self, gl: Option<&eframe::glow::Context>) {
        eframe::App::on_exit(&mut self.app, gl);
    }

    fn raw_input_hook(&mut self, _: &egui::Context, input: &mut egui::RawInput) {
        input.events.clear();
        input.dropped_files.clear();
        input.hovered_files.clear();
    }

    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        if self.result.is_some() {
            self.app.draw(ui);
            let result = self.advance(&ctx).map_err(|error| {
                format!(
                    "{:?}: {error} ({}, {})",
                    self.step, self.app.status, self.app.project_index.status
                )
            });
            if result.is_ok() && !matches!(self.step, Step::Done) {
                ctx.request_repaint_after(Duration::from_millis(20));
                return;
            }
            self.result.take().unwrap().send(result).unwrap();
        }
        self.app.quit_confirmed = true;
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
    }
}

#[test]
#[ignore = "requires a Windows desktop and a separately built native worker"]
fn native_windows_project_index_navigation_and_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let binary = dir.path().join("test.exe");
    let project = dir.path().join("embedded.grproj");
    image::write(&binary, 1, COUNT);
    let mut session = Analyzer::open(
        Input::Binary(binary),
        &worker_executable().unwrap(),
        Options {
            output_project: Some(project.clone()),
            use_debug_info: Some(false),
            ..Default::default()
        },
    )
    .unwrap();
    session
        .execute(Command::SaveProject { embed_binary: true })
        .unwrap();
    drop(session);
    let (sender, receiver) = mpsc::sync_channel(1);
    let native = eframe::NativeOptions {
        viewport: crate::window_chrome::configure_viewport(
            egui::ViewportBuilder::default()
                .with_inner_size([1240., 820.])
                .with_active(false),
        ),
        event_loop_builder: Some(Box::new(|builder| {
            builder.with_any_thread(true);
        })),
        renderer: eframe::Renderer::Glow,
        ..Default::default()
    };
    eframe::run_native(
        "Ghidra Rust · Project index fixture",
        native,
        Box::new(move |cc| {
            theme::install(&cc.egui_ctx);
            Ok(Box::new(Run {
                app: DesktopApp::empty(Some(project.clone())),
                project,
                step: Step::Open,
                limit: Instant::now() + Duration::from_secs(180),
                result: Some(sender),
            }))
        }),
    )
    .unwrap();
    receiver
        .try_recv()
        .expect("Native viewport closed before completion")
        .unwrap();
}
