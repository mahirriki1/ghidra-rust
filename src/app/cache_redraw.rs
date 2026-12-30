//! A complete cache hit can arrive after the old panes were drawn.
//! Let egui replace those shapes before submitting them. All selection,
//! history and result work stays in the ordinary navigation path.

use super::{DesktopApp, Tab, egui};
use std::time::{Duration, Instant};

pub(super) const DRAW_BUDGET: Duration = Duration::from_millis(4);

#[derive(Default)]
pub(super) struct State {
    panes: Option<Panes>,
    last_switch: Option<u64>,
}

// App-owned, not stored in egui's shared context. A different program
// cannot borrow an opportunity, even if its counters happen to match.
struct Panes {
    pass: u64,
    deadline: Instant,
    function: u64,
    generation: u64,
    epoch: u64,
    revision: u64,
    selection: u64,
}

impl DesktopApp {
    pub(super) fn forget_drawn_panes(&mut self) {
        self.cache_redraw.panes = None;
    }

    pub(super) fn mark_function_panes(&mut self, ctx: &egui::Context, deadline: Instant) {
        self.forget_drawn_panes();
        if !matches!(self.tab, Tab::Listing | Tab::Graph)
            || self.workspace.reviewing_quit
            || self.refreshing_listing()
            || self.navigation_commands_blocked()
            || ctx.current_pass_index() != 0
        {
            return;
        }
        if let Some(view) = self.view() {
            self.cache_redraw.panes = Some(Panes {
                pass: ctx.cumulative_pass_nr(),
                deadline,
                function: view.address,
                generation: self.generation,
                epoch: self.worker_epoch,
                revision: self.revision,
                selection: self.selection_generation,
            });
        }
    }

    pub(super) fn redraw_cached_function(&mut self, ctx: &egui::Context) {
        let Some(panes) = self.cache_redraw.panes.take() else {
            return;
        };
        if panes.pass != ctx.cumulative_pass_nr()
            || panes.generation != self.generation
            || panes.epoch != self.worker_epoch
            || panes.revision != self.revision
            || panes.selection.wrapping_add(1) != self.selection_generation
            || ctx.current_pass_index() != 0
        {
            return;
        }
        // A held key or a burst of switches must not turn every frame into
        // two passes. Charge the opportunity even on an expensive frame.
        let frame = ctx.cumulative_frame_nr();
        let previous = self.cache_redraw.last_switch.replace(frame);
        if previous.is_some_and(|last| frame.wrapping_sub(last) <= 1)
            || Instant::now() >= panes.deadline
            || self.quit_confirmed
            || self.updater.installing()
            || self.workspace.reviewing_quit
            || self.refreshing_listing()
            || self.navigation_commands_blocked()
            || self.pending.is_some()
            || !self.queue.is_empty()
            || self.results.preparing()
            || self.decompiled().is_empty()
            || ctx.will_discard()
            || ctx.options(|options| options.max_passes.get() < 2)
            || ctx.input(|i| {
                !i.raw.dropped_files.is_empty()
                    || i.viewport().close_requested()
                    || i.viewport().minimized == Some(true)
                    || i.raw
                        .events
                        .iter()
                        .any(|e| matches!(e, egui::Event::Key { repeat: true, .. }))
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
        if let Some(view) = self.view()
            && view.address != panes.function
        {
            ctx.request_discard("Show the cached function before presenting the old selection");
            if ctx.will_discard() {
                crate::performance::event("gui_cached_redraw", view.address);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{key_event, pointer_events, retained_app};
    use super::*;

    fn fixture(ctx: &egui::Context) -> DesktopApp {
        let mut app = retained_app();
        app.tab = Tab::Listing;
        app.navigate_location(0x1004, Some(0x1000), true, ctx);
        app.navigate(0x1040, true, ctx);
        app
    }

    fn deadline() -> Instant {
        // Exercise decisions independently of debug build and host speed.
        Instant::now() + Duration::from_secs(5)
    }

    fn shortcut(ctx: &egui::Context, app: &mut DesktopApp, event: egui::Event) -> Vec<u64> {
        let mut painted = Vec::new();
        let input = egui::RawInput {
            events: vec![event],
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| {
            app.mark_function_panes(ui.ctx(), deadline());
            painted.push(app.selected.unwrap());
            app.handle_shortcuts(ui.ctx());
        });
        output.textures_delta.clear();
        painted
    }

    #[test]
    fn history_redraw_uses_the_exact_instruction_without_replaying_keys() {
        let ctx = egui::Context::default();
        let mut app = fixture(&ctx);
        let entries = app.history.clone();
        let index = app.history_index;
        let selection = app.selection_generation;
        let back = key_event(egui::Key::ArrowLeft, egui::Modifiers::ALT);
        assert_eq!(shortcut(&ctx, &mut app, back.clone()), [0x1040, 0x1004]);
        assert_eq!(app.selection_generation, selection + 1);
        assert_eq!(app.history_index, index - 1);
        assert!(app.cached_graph && app.saved_analysis && !app.semantic.ranges.is_empty());

        let mut held = back;
        if let egui::Event::Key { repeat, .. } = &mut held {
            *repeat = true;
        }
        assert_eq!(shortcut(&ctx, &mut app, held), [0x1004]);
        assert_eq!(app.selection_generation, selection + 1);
        let forward = key_event(egui::Key::ArrowRight, egui::Modifiers::ALT);
        assert_eq!(shortcut(&ctx, &mut app, forward), [0x1004, 0x1040]);
        assert_eq!(app.selection_generation, selection + 2);
        assert_eq!(app.history_index, index);
        assert_eq!(app.history, entries);
        assert!(app.client.is_none() && app.pending.is_none() && app.queue.is_empty());
    }

    #[test]
    fn a_click_switches_once_even_when_the_new_panes_redraw() {
        let ctx = egui::Context::default();
        let mut app = fixture(&ctx);
        let index = app.history_index;
        let mut pos = egui::Pos2::ZERO;
        let mut output = ctx.run_ui(Default::default(), |ui| {
            pos = ui.button("Previous function").rect.center();
        });
        output.textures_delta.clear();
        let input = egui::RawInput {
            events: pointer_events(pos),
            ..Default::default()
        };
        let mut activations = 0;
        let mut painted = Vec::new();
        let mut output = ctx.run_ui(input, |ui| {
            app.mark_function_panes(ui.ctx(), deadline());
            painted.push(app.selected.unwrap());
            if ui.button("Previous function").clicked() {
                activations += 1;
                app.history_step(false, ui.ctx());
            }
        });
        output.textures_delta.clear();
        assert_eq!(activations, 1);
        assert_eq!(painted, [0x1040, 0x1004]);
        assert_eq!(app.history_index, index - 1);
    }

    #[test]
    fn expensive_and_consecutive_switches_use_the_next_regular_frame() {
        let ctx = egui::Context::default();
        let mut app = fixture(&ctx);
        for forward in [false, true] {
            let mut passes = 0;
            let mut output = ctx.run_ui(Default::default(), |ui| {
                passes += 1;
                app.mark_function_panes(
                    ui.ctx(),
                    if forward { deadline() } else { Instant::now() },
                );
                app.history_step(forward, ui.ctx());
            });
            output.textures_delta.clear();
            assert_eq!(passes, 1);
            assert_eq!(app.selected, Some(if forward { 0x1040 } else { 0x1004 }));
        }
    }

    #[test]
    fn unrelated_apps_and_worker_restarts_cannot_request_an_extra_pass() {
        let ctx = egui::Context::default();
        let mut app = fixture(&ctx);
        let mut other = fixture(&ctx);
        let mut passes = 0;
        let mut output = ctx.run_ui(Default::default(), |ui| {
            passes += 1;
            app.mark_function_panes(ui.ctx(), deadline());
            other.history_step(false, ui.ctx());
            app.worker_epoch += 1;
            app.history_step(false, ui.ctx());
        });
        output.textures_delta.clear();
        assert_eq!(passes, 1);
        assert_eq!(app.selected, Some(0x1004));
        assert_eq!(other.selected, app.selected);
    }
}
