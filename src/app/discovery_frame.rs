//! A discovery reply can start an adoption job at the start of a UI pass.
//! If the job finishes during this pass and the listing declines its turn,
//! give the next batch the time spent presenting this frame.

use super::{DesktopApp, Request, RequestOrigin, egui};
use std::sync::Arc;
use std::time::{Duration, Instant};

// Never wait for a result. Skip optional work on an already expensive pass.
const MAX_DRAW_TIME: Duration = Duration::from_millis(4);

pub(super) struct Pass {
    run: Arc<()>,
    generation: u64,
    epoch: u64,
    origin: RequestOrigin,
    results: u64,
    adopting: bool,
    started: Instant,
}

fn eligible(app: &DesktopApp) -> bool {
    app.discovery_running
        && !app.quit_confirmed
        && !app.workspace.reviewing_quit
        && !app.refreshing_listing()
        && !app.updater.installing()
        && !app.navigation_commands_blocked()
        && app.after_save.is_none()
        && app.pending_type_refresh.is_none()
        && app.signature_replay.is_none()
        && app.queue.is_empty()
        && app.discovery_bytes.is_none()
        && app.deferred_discovery.is_none()
        && !app.managed_preempts_maintenance()
        && !app.searches.memory_searching()
        && !app.results.preparing()
}

impl Pass {
    pub(super) fn begin(app: &DesktopApp, ctx: &egui::Context) -> Option<Self> {
        let adopting = app.discovery_job.is_some();
        if let Some(pending) = &app.pending {
            let Request::DiscoverBatch { binding, .. } = &pending.request else {
                return None;
            };
            if adopting
                || binding.generation != app.generation
                || binding.epoch != app.worker_epoch
                || binding.revision != app.revision
                || pending.selection != app.selection_generation
            {
                return None;
            }
        } else if !adopting {
            return None;
        }
        let activity = app.discovery_activity.as_ref()?;
        if activity.generation != app.generation
            || app.listing_turn_outstanding()
            || !eligible(app)
            || ctx.current_pass_index() != 0
            || ctx.input(|i| {
                !i.raw.events.is_empty()
                    || !i.raw.dropped_files.is_empty()
                    || i.viewport().close_requested()
                    || i.viewport().minimized == Some(true)
            })
        {
            return None;
        }
        #[cfg(feature = "capture")]
        if std::env::var_os("GHIDRA_RUST_CAPTURE_TO").is_some()
            || std::env::var_os("EFRAME_SCREENSHOT_TO").is_some()
        {
            return None;
        }
        Some(Self {
            run: activity.run.clone(),
            generation: app.generation,
            epoch: app.worker_epoch,
            origin: app.request_origin(),
            results: app.result_revision,
            adopting,
            started: Instant::now(),
        })
    }

    pub(super) fn finish(self, app: &mut DesktopApp, ctx: &egui::Context) {
        self.finish_with_budget(app, ctx, MAX_DRAW_TIME);
    }

    pub(super) fn finish_with_budget(
        self,
        app: &mut DesktopApp,
        ctx: &egui::Context,
        budget: Duration,
    ) {
        if (!self.adopting && app.discovery_job.is_none())
            || app.pending.is_some()
            || self.started.elapsed() >= budget
            || !app
                .discovery_activity
                .as_ref()
                .is_some_and(|a| Arc::ptr_eq(&self.run, &a.run))
            || self.generation != app.generation
            || self.epoch != app.worker_epoch
            || self.origin.selection != app.selection_generation
            || self.origin.revision != app.revision
            || self.origin.byte_origin != (app.selected, app.tab)
            || self.results != app.result_revision
            || !eligible(app)
            || ctx.will_discard()
        {
            return;
        }

        // The normal poll may already have adopted the job. Otherwise
        // try once without waiting, keeping its validation and deferrals.
        if app.discovery_job.is_some() {
            app.poll_discovery(ctx);
            if app.discovery_job.is_some() || app.deferred_discovery.is_some() {
                return;
            }
            ctx.request_repaint(); // This pass drew the previous evidence.
        }
        // Publishing a new call index advances result_revision even with
        // an unchanged function inventory. The pre-poll check above rejects
        // unrelated changes. Keep this publication stable through dispatch.
        let published = app.result_revision;
        let idle = |app: &DesktopApp| {
            self.started.elapsed() < budget
                && published == app.result_revision
                && app.worker_idle()
                && eligible(app)
        };
        if !idle(app) {
            return;
        }
        // Follow poll_worker ordering. A newly granted turn holds discovery
        // behind symbol and linkage work, then behind visible listing work.
        // Only the listing can release the turn (including an empty view).
        app.pump_worker_turns(ctx);
        if app.listing_turn_outstanding() && idle(app) {
            app.dispatch_listing();
            if !app.listing_turn_outstanding() && idle(app) {
                app.pump_discovery(ctx);
            }
        }
        if let Some(pending) = &app.pending {
            crate::performance::event("gui_discovery_early_dispatch", 1);
            if matches!(pending.request, Request::DiscoverBatch { .. }) {
                crate::performance::event("gui_discovery_early_batch", 1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        DiscoveryUpdate, Pending, program_listing::ListingScope, tests::keyboard_app,
    };
    use super::*;
    use crate::discovery::Discovery;
    use std::sync::mpsc;

    fn pending() -> DesktopApp {
        let mut app = keyboard_app();
        app.discovery_running = true;
        app.begin_discovery_activity(Instant::now());
        let request = Discovery::new(None, [0x1000], false)
            .begin(app.generation, app.worker_epoch, app.revision)
            .unwrap();
        app.pending = Some(Pending::new(
            1,
            request,
            Instant::now(),
            app.request_origin(),
            None,
        ));
        app
    }

    fn ready(app: &mut DesktopApp) {
        app.pending = None;
        let (tx, rx) = mpsc::sync_channel(1);
        app.discovery_job = Some(rx);
        let state = Discovery::new(None, [0x1040], false);
        tx.send(DiscoveryUpdate {
            budget_exhausted: false,
            partial_index: None,
            generation: app.generation,
            saved: Arc::new(state.save()),
            state,
            publication: Ok(None),
        })
        .unwrap();
    }

    #[test]
    fn a_ready_commit_grants_the_listing_its_turn_before_more_discovery() {
        let ctx = egui::Context::default();
        let mut app = pending();
        app.program.scope = ListingScope::Program;
        let pass = Pass::begin(&app, &ctx).unwrap();
        ready(&mut app);
        pass.finish_with_budget(&mut app, &ctx, Duration::MAX);
        assert!(app.discovery_job.is_none());
        assert!(app.discovery_saved.is_some());
        assert!(app.listing_turn_outstanding());
        assert!(app.pending.is_none());
    }

    #[test]
    fn a_reserved_turn_never_belongs_to_a_new_pass() {
        let ctx = egui::Context::default();
        let mut app = pending();
        app.program.scope = ListingScope::Program;
        app.grant_listing_turn();
        assert!(Pass::begin(&app, &ctx).is_none());
        ready(&mut app);
        assert!(Pass::begin(&app, &ctx).is_none());
        assert!(app.listing_turn_outstanding());
        assert!(app.discovery_job.is_some());
    }

    #[test]
    fn a_new_app_with_identical_counters_cannot_inherit_the_poll() {
        let ctx = egui::Context::default();
        let original = pending();
        let pass = Pass::begin(&original, &ctx).unwrap();
        let mut other = pending();
        ready(&mut other);
        pass.finish_with_budget(&mut other, &ctx, Duration::MAX);
        assert!(other.discovery_saved.is_none());
        other.poll_discovery(&ctx);
        assert!(other.discovery_saved.is_some());
    }

    #[test]
    fn input_refresh_or_a_superseded_request_preserves_the_normal_poll() {
        let ctx = egui::Context::default();
        let input = egui::RawInput {
            events: vec![egui::Event::PointerMoved(egui::Pos2::ZERO)],
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| {
            assert!(Pass::begin(&pending(), ui.ctx()).is_none())
        });
        output.textures_delta.clear();
        let ctx = egui::Context::default();
        for change in 0..9 {
            let mut app = pending();
            let pass = Pass::begin(&app, &ctx).unwrap();
            ready(&mut app);
            let mut budget = Duration::MAX;
            match change {
                0 => app.generation += 1,
                1 => app.worker_epoch += 1,
                2 => app.revision += 1,
                3 => app.selection_generation += 1,
                4 => app.pending_type_refresh = Some(0x1000),
                5 => app.selected = Some(0x1040),
                6 => app.quit_confirmed = true,
                7 => app.result_revision += 1,
                _ => budget = Duration::ZERO,
            }
            pass.finish_with_budget(&mut app, &ctx, budget);
            assert!(app.discovery_job.is_some());
            assert!(app.discovery_saved.is_none());
        }
    }

    #[test]
    fn quit_review_and_edit_specific_discovery_keep_the_normal_poll() {
        use crate::listing_edits::{Change, Impact, Span};

        let ctx = egui::Context::default();
        let mut app = pending();
        let pass = Pass::begin(&app, &ctx).unwrap();
        app.workspace.reviewing_quit = true;
        assert!(Pass::begin(&app, &ctx).is_none());
        ready(&mut app);
        pass.finish_with_budget(&mut app, &ctx, Duration::MAX);
        assert!(app.discovery_job.is_some());
        app.cancel_intent();
        app.poll_discovery(&ctx);
        assert!(app.discovery_saved.is_some());

        let mut app = pending();
        let info = app.info.as_ref().unwrap();
        let mut edit = app
            .definitions
            .prepare(
                info.clone(),
                app.types.clone(),
                Change::Clear(Span::new(0x1080, 1).unwrap()),
                &[],
                std::iter::empty(),
                None,
            )
            .unwrap();
        let mut impact = Impact::default();
        impact.graphs.insert(0x1000);
        edit.prepare_refresh(info, None, None, impact).unwrap();
        let mut targeted = edit.refresh.unwrap().state;
        let request = targeted
            .begin(app.generation, app.worker_epoch, app.revision)
            .unwrap();
        app.pending.as_mut().unwrap().request = request;
        app.discovery = Some(targeted);
        assert!(app.refreshing_listing());
        assert!(Pass::begin(&app, &ctx).is_none());
        assert!(app.pending.is_some());
    }

    #[test]
    fn an_unfinished_job_stays_queued_for_the_next_frame() {
        let ctx = egui::Context::default();
        let mut app = pending();
        let pass = Pass::begin(&app, &ctx).unwrap();
        let (_tx, rx) = mpsc::sync_channel(1);
        app.pending = None;
        app.discovery_job = Some(rx);
        pass.finish_with_budget(&mut app, &ctx, Duration::MAX);
        assert!(app.discovery_job.is_some());
        assert!(app.discovery_saved.is_none());
    }

    #[cfg(target_os = "linux")]
    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn a_real_call_index_commit_can_dispatch_the_next_batch_in_the_same_pass() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("discovery.elf");
        let bytes = crate::analysis::tests::elf_fixture();
        std::fs::write(&path, &bytes).unwrap();
        let (ctx, mut app) = DesktopApp::preload_binary(path.clone());
        crate::theme::install(&ctx);
        app.auto_decompile = false;
        let deadline = Instant::now() + super::super::DEADLINE;
        let wait = |app: &DesktopApp| {
            assert!(Instant::now() < deadline, "{}", app.status);
            std::thread::sleep(Duration::from_millis(2));
        };
        while app.view().is_none() || !app.worker_idle() || app.symbol_fetch.is_some() {
            wait(&app);
            ctx.run_ui(Default::default(), |ui| app.draw(ui))
                .textures_delta
                .clear();
        }
        let entry = app.info.as_ref().unwrap().entry;
        assert_eq!(app.view().unwrap().address, entry);
        app.analyze_prompt = None;
        app.set_listing_scope(ListingScope::Function);
        app.start_discovery(&ctx);
        // The pointer metadata batch first replaces the inventory. Wait
        // for the entry walk, which will reuse its validated inventory.
        let first = loop {
            wait(&app);
            app.poll_graph_preparation(&ctx);
            app.poll_worker(&ctx);
            if let Some(Request::DiscoverBatch {
                binding,
                inventory_base: Some(_),
                seeds,
                patterns: None,
            }) = app.pending.as_ref().map(|p| &p.request)
            {
                assert_eq!(seeds, &[entry]);
                break *binding;
            }
        };
        while app.discovery_job.is_none() {
            wait(&app);
            app.poll_worker(&ctx);
        }
        // Make the real adoption ready deterministically, independent of
        // thread scheduling and the production draw budget.
        let job = app.discovery_job.take().unwrap();
        let update = job.recv_timeout(super::super::DEADLINE).unwrap();
        assert!(matches!(&update.publication, Ok(Some(p)) if p.functions.is_none()));
        let (tx, rx) = mpsc::sync_channel(1);
        app.discovery_job = Some(rx);
        while app.results.preparing() {
            wait(&app);
            app.poll_worker(&ctx);
        }
        let pass = Pass::begin(&app, &ctx).unwrap();
        tx.send(update).unwrap();
        let previous = app.result_revision;
        pass.finish_with_budget(&mut app, &ctx, Duration::MAX);
        assert_ne!(previous, app.result_revision);
        let Some(Request::DiscoverBatch {
            binding,
            seeds,
            patterns: Some(_),
            ..
        }) = app.pending.as_ref().map(|p| &p.request)
        else {
            panic!("Expected another batch after publication: {}", app.status);
        };
        assert_eq!(binding.batch, first.batch + 1);
        assert_eq!(binding.generation, first.generation);
        assert_eq!(binding.epoch, first.epoch);
        assert_eq!(binding.revision, first.revision);
        assert!(seeds.is_empty());
        assert!(app.queue.is_empty());
        while app.discovery_running {
            wait(&app);
            app.poll_graph_preparation(&ctx);
            app.poll_worker(&ctx);
        }
        assert_eq!(app.discovery.as_ref().unwrap().report.functions_examined, 1);
        assert_eq!(app.view().unwrap().address, entry);
        app.client.take().unwrap().stop_and_wait().unwrap();
        assert_eq!(std::fs::read(path).unwrap(), bytes);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_idle_transport_receives_only_the_next_bounded_batch() {
        let ctx = egui::Context::default();
        let mut app = pending();
        app.client = Some(crate::client::WorkerClient::with_events(Vec::new()));
        let pass = Pass::begin(&app, &ctx).unwrap();
        ready(&mut app);
        pass.finish_with_budget(&mut app, &ctx, Duration::MAX);
        assert!(matches!(&app.pending.as_ref().unwrap().request,
                         Request::DiscoverBatch { seeds, .. } if seeds == &[0x1040]));
        assert!(app.queue.is_empty());
        app.client.take().unwrap().stop_and_wait().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_drawn_empty_listing_releases_the_next_batch_in_the_same_pass() {
        for regular_poll in [false, true] {
            let ctx = egui::Context::default();
            crate::theme::install(&ctx);
            let mut app = pending();
            app.program.scope = ListingScope::Program;
            app.info.as_mut().unwrap().sections.clear();
            app.client = Some(crate::client::WorkerClient::with_events(Vec::new()));
            let mut output = ctx.run_ui(Default::default(), |ui| {
                app.program_listing_pane(ui, &ctx);
            });
            output.textures_delta.clear();
            if regular_poll {
                ready(&mut app);
            }
            let pass = Pass::begin(&app, &ctx).unwrap();
            if regular_poll {
                app.poll_discovery(&ctx);
                app.dispatch_listing();
            } else {
                ready(&mut app);
            }
            pass.finish_with_budget(&mut app, &ctx, Duration::MAX);
            assert!(!app.listing_turn_outstanding());
            assert!(matches!(&app.pending.as_ref().unwrap().request,
                             Request::DiscoverBatch { seeds, .. } if seeds == &[0x1040]));
            assert!(app.queue.is_empty());
            app.client.take().unwrap().stop_and_wait().unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_listing_keeps_the_turn_until_its_rows_use_the_current_context() {
        let ctx = egui::Context::default();
        let mut app = pending();
        app.program.scope = ListingScope::Program;
        app.client = Some(crate::client::WorkerClient::with_events(Vec::new()));
        let pass = Pass::begin(&app, &ctx).unwrap();
        ready(&mut app);
        pass.finish_with_budget(&mut app, &ctx, Duration::MAX);
        assert!(app.discovery_saved.is_some());
        assert!(app.listing_turn_outstanding());
        assert!(app.pending.is_none());
        app.client.take().unwrap().stop_and_wait().unwrap();
    }
}
