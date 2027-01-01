//! Take at most one already validated memory page between draw phases.
//! Never wait, skip ahead in the event queue or extend the redraw budget.
use super::{DEADLINE, DesktopApp, Pending, Request, Response, egui};
use std::time::Instant;

impl DesktopApp {
    pub(super) fn advance_ready_search(&mut self, ctx: &egui::Context, deadline: Instant) {
        let Some(Pending {
            id,
            request: Request::SearchMemory { binding, .. },
            started,
            selection,
            revision,
            ..
        }) = &self.pending
        else {
            return;
        };
        let now = Instant::now();
        if now >= deadline
            || now > *started + DEADLINE
            || binding.generation != self.generation
            || binding.worker_epoch != self.worker_epoch
            || *selection != self.selection_generation
            || *revision != self.revision
            || !self
                .searches
                .current
                .as_ref()
                .is_some_and(|s| s.id == binding.search_id && s.active())
            || !self.queue.is_empty()
            || self.opening.is_some()
            || self.intent.is_some()
            || self.file_job.is_some()
            || self.after_save.is_some()
            || self.quit_confirmed
            || self.workspace.reviewing_quit
            || self.listing_edit.active()
            || self.refreshing_listing()
            || self.updater.installing()
            || self.managed_preempts_maintenance()
            || ctx.current_pass_index() != 0
            || ctx.will_discard()
            || ctx.input(|i| {
                !i.raw.dropped_files.is_empty()
                    || i.viewport().close_requested()
                    || !i.raw.events.is_empty()
            })
        {
            return;
        }
        let Some(client) = &mut self.client else {
            return;
        };
        let Some(reply) = client.poll_reply_if(|ready, reply| {
            reply.id == *id && ready <= *started + DEADLINE
                && matches!(&reply.response, Response::MemorySearch(page) if page.binding == *binding)
        }) else { return };
        self.receive_worker_reply(*reply, ctx);
        // Preserve the foreground queue and the normal alternating turn
        // with symbols, linkage and discovery. The last page may have been
        // adopted after painting its table.
        if Instant::now() < deadline && self.worker_idle() && self.searches.memory_searching() {
            self.pump_worker_turns(ctx);
        }
        ctx.request_repaint();
    }
}
