//! One nonblocking look for a small initial Graph after laying out the
//! first frame of a command-line binary. Its geometry job can run while
//! the renderer presents the window. All replies use normal validation.
use super::{DEADLINE, DesktopApp, FunctionView, PreparedGraph, Request, Response, egui};
use std::time::{Duration, Instant};

pub(super) struct Ticket {
    program: u64,
    frame: u64,
    generation: u64,
    epoch: u64,
    selection: u64,
    revision: u64,
    address: u64,
    deadline: Instant,
}

impl Ticket {
    pub(super) fn new(app: &DesktopApp, ctx: &egui::Context) -> Option<Self> {
        if !app.analyze_prompt.as_ref()?.first_open {
            return None;
        }
        Some(Self {
            program: app.active_program_id(),
            frame: ctx.cumulative_frame_nr(),
            generation: app.generation,
            epoch: app.worker_epoch,
            selection: app.selection_generation,
            revision: app.revision,
            address: app.result_scope?,
            deadline: Instant::now() + Duration::from_millis(12),
        })
    }

    pub(super) fn finish(self, app: &mut DesktopApp, ctx: &egui::Context) {
        let Some(pending) = &app.pending else { return };
        if self.program != app.active_program_id()
            || self.frame != ctx.cumulative_frame_nr()
            || ctx.current_pass_index() != 0
            || ctx.will_discard()
            || self.generation != app.generation
            || self.epoch != app.worker_epoch
            || self.selection != app.selection_generation
            || self.revision != app.revision
            || app.selected != Some(self.address)
            || !app
                .analyze_prompt
                .as_ref()
                .is_some_and(|prompt| prompt.first_open && prompt.generation == self.generation)
            || !matches!(pending.request, Request::Graph {address} if address == self.address)
            || pending.selection != self.selection
            || pending.revision != self.revision
            || !app.results.current(pending.result.as_ref())
            || app.sent_intent.is_some()
            || app.view().is_some()
            || app.opening.is_some()
            || app.intent.is_some()
            || app.file_job.is_some()
            || app.after_save.is_some()
            || app.project_path.is_some()
            || app.quit_confirmed
            || app.workspace.reviewing_quit
            || app.listing_edit.active()
            || app.refreshing_listing()
            || app.updater.installing()
            || app.pending_type_refresh.is_some()
            || app.signature_replay.is_some()
            || app.signature_change.is_some()
            || !app.queue.is_empty()
            || app
                .info
                .as_ref()
                .is_none_or(|info| info.sections.len() > 256)
            || ctx.input(|i| {
                !i.raw.dropped_files.is_empty()
                    || i.viewport().close_requested()
                    || i.viewport().minimized == Some(true)
                    || i.raw
                        .events
                        .iter()
                        .any(|e| !matches!(e, egui::Event::WindowFocused(true)))
            })
        {
            return;
        }
        #[cfg(feature = "capture")]
        if std::env::var_os("GHIDRA_RUST_CAPTURE_TO").is_some()
            || std::env::var_os("EFRAME_SCREENSHOT_TO").is_some()
        {
            return;
        }
        let Some(client) = &mut app.client else {
            return;
        };
        let now = Instant::now();
        if now >= self.deadline || now > pending.started + DEADLINE {
            return;
        }
        if let Some(reply) = client.poll_reply_if(|ready, reply| {
            reply.id == pending.id && ready <= pending.started + DEADLINE
                && matches!(&reply.response, Response::Graph {view} if view.address == self.address && small(view))
        }) {
            crate::performance::event("gui_launch_graph_early", self.address);
            app.receive_worker_reply(*reply, ctx);
            ctx.request_repaint();
        }
    }
}

// Bound the extra pass over counts before asking for the memory estimate.
// A larger graph stays at the front of the queue for the next normal poll.
fn small(view: &FunctionView) -> bool {
    let records = view
        .blocks
        .len()
        .saturating_add(view.edges.len())
        .saturating_add(view.calls.len())
        .saturating_add(view.warnings.len());
    records <= 256
        && view
            .blocks
            .iter()
            .fold(records, |n, b| n.saturating_add(b.instructions.len()))
            <= 256
        && PreparedGraph::estimated_bytes(view) <= 256 * 1024
}

#[cfg(all(test, any(target_os = "linux", windows)))]
mod tests {
    use super::*;

    #[test]
    fn a_ready_initial_graph_keeps_its_binding_and_runs_the_normal_preparation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("launch.elf");
        std::fs::write(&path, crate::analysis::tests::elf_fixture()).unwrap();
        let (ctx, mut app) = DesktopApp::preload_binary(path);
        app.auto_decompile = false;
        let deadline = Instant::now() + DEADLINE;
        while !matches!(
            app.pending.as_ref().map(|p| &p.request),
            Some(Request::Graph { .. })
        ) {
            assert!(Instant::now() < deadline, "{}", app.status);
            std::thread::sleep(Duration::from_millis(2));
            app.poll_worker(&ctx);
        }
        let client = app.client.as_mut().unwrap();
        let mut arrived = None;
        while arrived.is_none() {
            assert!(
                client
                    .poll_reply_if(|when, reply| {
                        assert!(matches!(reply.response, Response::Graph { .. }));
                        arrived = Some((when, reply.id));
                        false
                    })
                    .is_none()
            );
            assert!(Instant::now() < deadline && client.failure().is_none());
            std::thread::sleep(Duration::from_millis(1));
        }
        // A deferred reply owns the front slot. An unrelated result cannot
        // displace it or grant it another timeout interval.
        assert!(!client.can_queue_verified_result());
        assert!(
            client
                .queue_verified_result(Response::Error {
                    message: "unrelated".into(),
                })
                .is_err()
        );
        let mut deferred = None;
        assert!(
            client
                .poll_reply_if(|when, reply| {
                    deferred = Some((when, reply.id));
                    false
                })
                .is_none()
        );
        assert_eq!(deferred, arrived);
        let ticket = |app: &DesktopApp| Ticket {
            // Independently exercise the guard and the successful case.
            deadline,
            ..Ticket::new(app, &ctx).unwrap()
        };
        let id = app.pending.as_ref().unwrap().id;
        let mut different_program = ticket(&app);
        different_program.program = different_program.program.wrapping_add(1);
        different_program.finish(&mut app, &ctx);
        assert_eq!(app.pending.as_ref().unwrap().id, id);
        app.workspace.reviewing_quit = true;
        ticket(&app).finish(&mut app, &ctx);
        assert_eq!(app.pending.as_ref().unwrap().id, id);
        app.workspace.reviewing_quit = false;
        let mut expired = ticket(&app);
        expired.deadline = Instant::now();
        expired.finish(&mut app, &ctx);
        assert_eq!(app.pending.as_ref().unwrap().id, id);
        let mut stale = ticket(&app);
        stale.epoch = stale.epoch.wrapping_add(1);
        stale.finish(&mut app, &ctx);
        assert_eq!(app.pending.as_ref().unwrap().id, id);
        let mut superseded = ticket(&app);
        superseded.selection = superseded.selection.wrapping_add(1);
        superseded.finish(&mut app, &ctx);
        assert_eq!(app.pending.as_ref().unwrap().id, id);

        let entry = app.info.as_ref().unwrap().entry;
        ticket(&app).finish(&mut app, &ctx);
        assert!(app.pending.is_none());
        assert!(app.view().is_none());
        app.settle_graph();
        assert_eq!(app.view().unwrap().address, entry);
        assert!(app.listing().contains(entry));
        app.launch_graph = Some(ticket(&app));
        app.stop_worker();
        assert!(app.launch_graph.is_none());
        app.finish_program_workers();
        app.workspace.workers.ready().unwrap();
    }

    #[test]
    fn a_large_initial_graph_waits_for_the_ordinary_poll() {
        let mut view = FunctionView {
            address: 0x401000,
            blocks: vec![crate::model::BasicBlock {
                address: 0x401000,
                instructions: vec![crate::model::Instruction {
                    address: 0x401000,
                    bytes: vec![0xc3],
                    mnemonic: "ret".into(),
                    operands: String::new(),
                }],
            }],
            calls: vec![],
            edges: vec![],
            warnings: vec![],
        };
        assert!(small(&view));
        let first = view.blocks[0].instructions[0].clone();
        view.blocks[0].instructions.resize(256, first);
        assert!(!small(&view));
        view.blocks[0].instructions.truncate(1);
        view.blocks[0].instructions.shrink_to_fit();
        view.warnings = vec!["x".repeat(4096); 64];
        assert!(!small(&view));
    }
}
