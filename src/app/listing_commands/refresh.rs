use super::{Binding, DesktopApp};
use crate::discovery::{Discovery, Refresh};
use eframe::egui;
use std::time::Instant;

impl DesktopApp {
    pub(super) fn begin_listing_refresh(
        &mut self,
        refresh: Refresh,
        prior_saved: bool,
        context: &egui::Context,
    ) {
        let Refresh {
            state,
            index,
            retained,
        } = refresh;
        if !self.results.retain_discovery(&index, &[]) {
            self.status
                .push_str(" Reference refresh skipped because the result budget is full.");
            return;
        }
        self.saved_references = prior_saved && retained;
        self.discovery_saved = Some(index.snapshot().clone());
        self.set_call_index(Some(index));
        let count = state.remaining();
        self.discovery = Some(state);
        if count != 0
            && self
                .info
                .as_ref()
                .is_some_and(|info| !crate::packing::has_upx_warning(info))
        {
            self.listing_edit.refresh = Some(Binding::new(self));
            self.discovery_resumes = 0;
            self.discovery_running = true;
            self.begin_discovery_activity(Instant::now());
            self.status.push_str(&format!(
                " Refreshing references for {count} affected functions."
            ));
            context.request_repaint();
        }
        self.update_discovery_summary();
    }

    pub(in crate::app) fn refreshing_listing(&self) -> bool {
        self.listing_edit.refresh.is_some()
            || self.discovery.as_ref().is_some_and(Discovery::targeted)
    }

    pub(in crate::app) fn forget_listing_refresh(&mut self) {
        self.listing_edit.refresh = None;
    }

    /// Called before dispatch, on receipt and again after the off-thread
    /// index build (including a publication deferred under memory pressure).
    pub(in crate::app) fn listing_refresh_current(&mut self) -> bool {
        if self.discovery_running && self.listing_edit.refresh == Some(Binding::new(self)) {
            return true;
        }
        self.listing_edit.refresh = None;
        self.discovery_activity = None;
        self.discovery_running = false;
        self.discovery = None;
        self.discovery_job = None;
        self.deferred_discovery = None;
        self.inventory_synced = false;
        self.worker_inventory = None;
        self.discovery_summary = Some("Listing refresh interrupted · partial references".into());
        false
    }
}
