//! The only mutation path for listing definitions. Decode in the current
//! worker, prepare against immutable views off the UI thread, then install on a
//! fresh worker. The live project and undo stack survive a failed installation.

mod dialog;
mod pointers;
mod refresh;
mod selection;
mod verify;

use super::{DesktopApp, Edit, Pending, Tab, crop, program_listing::ListingScope};
use crate::linkage_ui::Place;
use crate::listing_edits::{Change, Definitions, Prepared};
use crate::model::{Instruction, Request, Response, function_at};
use crate::program_listing::Rank;
pub(super) use dialog::{Action, Target};
use eframe::egui;
use std::sync::{
    Arc, Weak,
    atomic::{AtomicBool, Ordering},
    mpsc,
};

#[derive(Clone, Copy, PartialEq, Eq)]
struct Binding {
    generation: u64,
    selection: u64,
    selected: Option<u64>,
    revision: u64,
    inventory: u64,
    epoch: u64,
    evidence: Option<(u64, u64, u64)>,
}

impl Binding {
    fn new(app: &DesktopApp) -> Self {
        Self {
            generation: app.generation,
            selection: app.selection_generation,
            selected: app.selected,
            revision: app.revision,
            inventory: app.source_epochs.inventory,
            epoch: app.worker_epoch,
            evidence: None,
        }
    }

    // Disassembly may wait for other requests. Only freeze the set of
    // known instructions once we actually snapshot them for conflict checks.
    fn for_edit(app: &DesktopApp) -> Self {
        Self {
            evidence: Some((
                app.results.graph_epoch(),
                app.program.cache.epoch(),
                app.reference_revision,
            )),
            ..Self::new(app)
        }
    }
}

struct Decode {
    binding: Binding,
    change: Change,
    sent: Option<u64>,
}

struct Preparation {
    binding: Binding,
    result: mpsc::Receiver<Result<Prepared, String>>,
}

struct Installation {
    binding: Binding,
    prepared: Prepared,
}

struct Replay {
    pending: Pending,
    opened: Response,
    definitions: Definitions,
    epoch: u64,
}

#[derive(Default)]
pub(super) struct State {
    draft: Option<dialog::Draft>,
    decode: Option<Decode>,
    preparing: Option<Preparation>,
    // A cancelled job can still be dropping its snapshot. Do not launch
    // overlapping copies of the (potentially large) resident view set.
    preparer: Weak<AtomicBool>,
    installing: Option<Box<Installation>>,
    replay: Option<Box<Replay>>,
    checking: Option<Box<verify::TypeCheck>>,
    warnings: Vec<String>,
    refresh: Option<Binding>,
}

impl State {
    fn cancel_preparation(&mut self) -> bool {
        if self.preparing.take().is_none() {
            return false;
        }
        if let Some(cancel) = self.preparer.upgrade() {
            cancel.store(true, Ordering::Release);
        }
        true
    }

    pub(super) fn reset(&mut self) {
        self.stopped();
        self.draft = None;
    }

    pub(super) fn active(&self) -> bool {
        self.draft.is_some() || self.busy()
    }

    pub(super) fn busy(&self) -> bool {
        self.decode.is_some() || self.preparing.is_some() || self.installing.is_some()
    }

    pub(super) fn stopped(&mut self) {
        self.replay = None;
        self.checking = None;
        self.warnings.clear();
        self.refresh = None;
        if self.busy() {
            self.decode = None;
            self.cancel_preparation();
            self.installing = None;
            if let Some(draft) = &mut self.draft {
                draft.error = "The worker stopped. The listing is unchanged.".into();
            }
        }
    }
}

pub(super) struct Applied {
    address: u64,
    undo: bool,
    redo: bool,
    refresh: Option<Box<crate::discovery::Refresh>>,
    saved: bool,
    departure: Option<Place>,
}

impl DesktopApp {
    fn cancel_listing_change(&mut self) {
        if self.listing_edit.cancel_preparation() {
            return;
        }
        if self
            .listing_edit
            .decode
            .as_ref()
            .is_some_and(|job| job.sent.is_none())
        {
            self.listing_edit.decode = None;
        } else {
            self.stop_worker();
        }
    }

    pub(super) fn listing_error(&mut self, message: impl AsRef<str>) {
        let message = crop(message.as_ref(), 4096);
        if let Some(draft) = &mut self.listing_edit.draft {
            draft.error.clone_from(&message);
        }
        self.status = message;
    }

    fn submit_listing_change(&mut self, change: Change, context: &egui::Context) {
        if self.listing_edit.busy() {
            return;
        }
        if change.selection().is_some() || matches!(change, Change::Formatted(_)) {
            let Some(info) = &self.info else { return };
            let validation = match &change {
                Change::Formatted(item) => {
                    if let Some(resolved) = self
                        .listing_edit
                        .draft
                        .as_ref()
                        .and_then(|draft| draft.preview_for(*item))
                    {
                        self.prepare_listing_change(
                            Some((Change::Formatted(resolved), Vec::new())),
                            false,
                            context,
                        );
                        return;
                    }
                    item.validate(info)
                }
                _ => change.selection().unwrap().validate(info),
            };
            if let Err(error) = validation {
                self.listing_error(error);
                return;
            }
            if self.client.is_none() {
                let Some(path) = self.binary_path.clone() else {
                    self.listing_error("Open a binary first");
                    return;
                };
                self.start_open(path, true, None, context);
                if self.opening.is_none() {
                    self.listing_error(self.status.clone());
                    return;
                }
            }
            self.listing_edit.decode = Some(Decode {
                binding: Binding::new(self),
                change,
                sent: None,
            });
            self.poll_listing_change(context);
        } else {
            self.prepare_listing_change(Some((change, Vec::new())), false, context);
        }
    }

    pub(super) fn receive_disassembly(
        &mut self,
        pending: Pending,
        response: Response,
        context: &egui::Context,
    ) {
        let Some(decode) = self.listing_edit.decode.take() else {
            return;
        };
        if decode.sent != Some(pending.id)
            || decode.binding != Binding::new(self)
            || pending.selection != self.selection_generation
            || pending.revision != self.revision
        {
            self.listing_error("The selection or program changed. The preview was discarded.");
            return;
        }
        let Some(info) = &self.info else { return };
        match response {
            Response::Error { message } => self.listing_error(message),
            Response::DataPreview {
                binary_sha256,
                context: digest,
                item,
                value,
            } if binary_sha256 == info.sha256
                && digest == self.definitions.digest()
                && matches!(pending.request, Request::PreviewData { item: requested } if item == requested)
                && matches!(decode.change, Change::Formatted(expected) if expected == item) =>
            {
                match item.resolved(info, &value) {
                    Ok(resolved) => {
                        if let Some(draft) = &mut self.listing_edit.draft {
                            draft.accept_preview(item, resolved, value);
                            self.status =
                                "Preview ready. Review the selected extent before applying.".into();
                        }
                    }
                    Err(error) => {
                        self.stop_worker();
                        self.listing_error(error);
                    }
                }
            }
            Response::Disassembled {
                binary_sha256,
                context: digest,
                instructions,
            } if binary_sha256 == info.sha256
                && digest == self.definitions.digest()
                && matches!(pending.request, Request::Disassemble { ref selection }
                        if Some(selection) == decode.change.selection()) =>
            {
                self.prepare_listing_change(Some((decode.change, instructions)), false, context);
            }
            _ => {
                self.stop_worker();
                self.listing_error(
                    "Preview belongs to a different image or edit. Nothing was changed.",
                );
            }
        }
    }

    pub(super) fn history_listing_change(&mut self, redo: bool, context: &egui::Context) {
        if !self.listing_edit.active() && !self.navigation_commands_blocked() {
            self.prepare_listing_change(None, redo, context);
        }
    }

    fn prepare_listing_change(
        &mut self,
        operation: Option<(Change, Vec<Instruction>)>,
        redo: bool,
        context: &egui::Context,
    ) {
        if self.listing_edit.preparer.upgrade().is_some() {
            self.listing_error("The previous listing check is still stopping. Try again shortly.");
            return;
        }
        let Some(info) = self.info.clone() else {
            return;
        };
        let binding = Binding::for_edit(self);
        let definitions = self.definitions.clone();
        let types = self.types.clone();
        let undo = self
            .edit_stack(redo)
            .back()
            .and_then(|edit| edit.listing.clone());
        let label = match &operation {
            Some((Change::Function { entry, .. }, _)) => self
                .session
                .as_ref()
                .and_then(|session| session.annotations.get(entry))
                .map(|a| a.label.clone()),
            _ => None,
        };
        let graph = self.graph.clone();
        let stored = self.results.resident_graphs();
        let code = self.results.resident_decompilations();
        let prior = self.discovery_saved.clone();
        let pass = self
            .discovery
            .as_ref()
            .and_then(crate::discovery::Discovery::previous_pass);
        let validation = super::info_without_functions(&info);
        let listing: Vec<_> = self
            .program
            .cache
            .bodies()
            .map(|(_, body)| Arc::clone(body))
            .collect();
        let repaint = context.clone();
        let cancelled = Arc::new(AtomicBool::new(false));
        self.listing_edit.preparer = Arc::downgrade(&cancelled);
        let (sender, result) = mpsc::sync_channel(1);
        let spawn = std::thread::Builder::new()
            .name("listing-edit".into())
            .spawn(move || {
                let known = || {
                    graph
                        .iter()
                        .map(|g| g.view())
                        .chain(stored.iter().map(|graph| graph.view()))
                        .chain(listing.iter().map(|body| body.view()))
                        .take_while(|_| !cancelled.load(Ordering::Acquire))
                };
                let ready = match operation {
                    Some((change, decoded)) => {
                        definitions.prepare(info, types, change, &decoded, known(), label)
                    }
                    None => undo
                        .filter(|edit| edit.applies_to(&definitions, &types, redo))
                        .ok_or_else(|| "Listing history changed. No edit was applied".to_owned())
                        .and_then(|edit| {
                            if redo {
                                edit.restore(info, types, true)
                            } else {
                                edit.undo(info, types)
                            }
                        }),
                };
                let ready = ready.and_then(|mut prepared| {
                    if cancelled.load(Ordering::Acquire) {
                        return Err("Listing edit cancelled".into());
                    }
                    let impact = prepared.scope.impact(
                        &validation,
                        &prepared.functions,
                        known(),
                        code.iter().map(|c| &***c),
                        prior.as_ref().map(|snapshot| &snapshot.report),
                    );
                    if cancelled.load(Ordering::Acquire) {
                        return Err("Listing edit cancelled".into());
                    }
                    prepared.prepare_refresh(
                        &validation,
                        prior.as_deref(),
                        pass.as_deref(),
                        impact,
                    )?;
                    Ok(prepared)
                });
                let _ = sender.send(ready);
                repaint.request_repaint();
            });
        if let Err(error) = spawn {
            self.listing_error(format!("Cannot prepare the listing edit. {error}"));
            return;
        }
        self.listing_edit.preparing = Some(Preparation { binding, result });
        self.status = "Checking listing boundaries…".into();
    }

    /// Runs before automatic maintenance. Never compete with the open, name,
    /// type or signature handshake, or an uncommitted discovery batch.
    pub(super) fn poll_listing_change(&mut self, context: &egui::Context) -> bool {
        if let Some(decode) = &self.listing_edit.decode
            && decode.sent.is_none()
            && self.opening.is_none()
            && self.pending.is_none()
            && self.discovery_job.is_none()
            && self.deferred_discovery.is_none()
            && self.signature_replay.is_none()
            && !self.results.preparing()
        {
            if decode.binding != Binding::new(self) || self.client.is_none() {
                self.listing_edit.decode = None;
                self.listing_error(
                    "The selection or program changed. Recheck the requested range.",
                );
            } else if !self.send_inventory_sync() {
                let request = match &self.listing_edit.decode.as_ref().unwrap().change {
                    Change::Formatted(item) => Request::PreviewData { item: *item },
                    other => Request::Disassemble {
                        selection: other.selection().unwrap().clone(),
                    },
                };
                self.send_direct(request);
                if let Some(decode) = &mut self.listing_edit.decode {
                    decode.sent = self.pending.as_ref().map(|pending| pending.id);
                }
            }
        }
        if let Some(job) = self.listing_edit.preparing.take() {
            match job.result.try_recv() {
                Err(mpsc::TryRecvError::Empty) => self.listing_edit.preparing = Some(job),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.listing_error("Listing edit failed. Nothing was changed.")
                }
                Ok(Err(error)) => self.listing_error(error),
                Ok(Ok(_)) if job.binding != Binding::for_edit(self) => {
                    self.listing_error(
                        "The selection or program changed. The listing edit was discarded.",
                    );
                }
                Ok(Ok(prepared)) => {
                    if let Some(path) = self.binary_path.clone() {
                        self.start_open(path, true, None, context);
                        if self.opening.is_some() {
                            self.listing_edit.installing = Some(Box::new(Installation {
                                binding: Binding::for_edit(self),
                                prepared,
                            }));
                        } else {
                            self.listing_error(self.status.clone());
                        }
                    } else {
                        self.listing_error("Reopen the binary to verify the listing");
                    }
                }
            }
        }
        if self.listing_edit.busy() {
            context.request_repaint_after(std::time::Duration::from_millis(50));
            true
        } else {
            false
        }
    }

    /// Keep the Open reply private until a matching, freshly decoded listing
    /// has arrived. This also applies to replacement workers after cancellation.
    fn decode_listing_open(
        &mut self,
        pending: Pending,
        response: Response,
    ) -> Option<(Pending, Response, crate::listing_edits::Decoded)> {
        if matches!(pending.request, Request::SyncListing { .. }) {
            let Some(replay) = self.listing_edit.replay.take() else {
                self.stop_worker();
                self.listing_error("Unexpected listing acknowledgement");
                return None;
            };
            let Response::Opened { info, .. } = &replay.opened else {
                unreachable!()
            };
            if replay.epoch != self.worker_epoch || self.opening.is_none() {
                self.stop_worker();
                self.listing_error("The listing acknowledgement has expired");
                return None;
            }
            let decoded = replay.definitions.accept(info, response).and_then(|units| {
                if let Some(opening) = &self.opening_project {
                    opening.cached_listing.verify(&units.instructions)?;
                }
                Ok(units)
            });
            match decoded {
                Ok(units) => return Some((replay.pending, replay.opened, units)),
                Err(error) => {
                    self.stop_worker();
                    self.listing_error(error);
                    return None;
                }
            }
        }
        if matches!(pending.request, Request::Open { .. })
            && let Response::Opened { info, .. } = &response
            && let Some(opening) = &self.opening
        {
            let definitions = if opening.preserve {
                self.listing_edit
                    .installing
                    .as_ref()
                    .map_or(&self.definitions, |s| &s.prepared.definitions)
            } else if let Some(opening) = &self.opening_project {
                &opening.project.data.definitions
            } else {
                return Some((pending, response, Default::default()));
            };
            if let Some(request) = definitions.sync_request(&info.sha256) {
                let expected = if opening.preserve {
                    self.info.as_ref()
                } else {
                    self.opening_project.as_ref().map(|p| &p.project.data.info)
                };
                if expected.is_none_or(|known| !crate::project::same_image(known, info)) {
                    self.stop_worker();
                    self.listing_error(
                        "The opened image differs from the listing's verified binary",
                    );
                    return None;
                }
                self.listing_edit.replay = Some(Box::new(Replay {
                    pending,
                    opened: response,
                    definitions: definitions.clone(),
                    epoch: self.worker_epoch,
                }));
                self.send_direct(request);
                return None;
            }
        }
        Some((pending, response, Default::default()))
    }

    pub(super) fn listing_install_current(&self) -> bool {
        self.listing_edit
            .installing
            .as_ref()
            .is_none_or(|s| s.binding == Binding::for_edit(self))
    }

    /// Called exactly once after source identity and the replacement worker
    /// have been verified. No fallible operation mutates the old snapshot.
    pub(super) fn adopt_listing_change(&mut self) -> Option<Applied> {
        let install = self.listing_edit.installing.take()?;
        let Prepared {
            definitions,
            scope: _,
            impact,
            inventory,
            refresh,
            types,
            functions,
            address,
            undo,
            redo,
        } = install.prepared;
        let applied = Applied {
            address,
            undo: undo.is_none(),
            redo,
            refresh,
            saved: self.saved_references,
            // Capture this before resetting the Program cursor and data span.
            // A drag in Hex may differ from the span used to open that pane.
            departure: (self.tab == Tab::Hex)
                .then(|| self.hex.location())
                .flatten()
                .map(|(address, length)| Place::Data { address, length })
                .or_else(|| self.current_place()),
        };
        self.listing_edit.draft = None;
        let inverse = undo.unwrap_or_else(|| {
            self.edit_stack_mut(redo)
                .pop_back()
                .and_then(|edit| edit.listing)
                .expect("verified history binding")
                .inverse(
                    &self.definitions,
                    self.info.as_ref().expect("verified open"),
                )
        });
        let untouched = applied.refresh.is_none().then(|| {
            (
                self.call_index.take(),
                self.discovery_saved.take(),
                self.discovery
                    .take()
                    .filter(|s| s.targeted() && s.remaining() == 0),
                self.discovery_summary.take(),
            )
        });
        self.invalidate_signature_analysis();
        if let Some((index, saved, state, summary)) = untouched {
            self.set_call_index(index);
            self.discovery_saved = saved;
            self.discovery = state;
            self.discovery_summary = summary;
            self.saved_references = applied.saved;
        }
        self.signature_restore_pc = None;
        self.signature_recovery = None;
        self.cancel_upgrade();
        let previous = self.results.current_context().cloned();
        self.results
            .listing_edited(definitions.digest(), inventory, &impact);
        self.program
            .listing_edited(previous.as_ref(), self.results.current_context(), &impact);
        self.results.set_listing_bytes(self.program.cache.bytes());
        self.peer_functions = None;
        self.decision_book = Default::default();
        self.comment_owners.clear();
        self.result_scope = None;
        self.data_location = None;
        self.editor_address = None;
        self.xref_target = None;
        self.xref_choices = None;
        self.type_warnings = std::mem::take(&mut self.listing_edit.warnings);
        self.selected_call = None;
        self.selected_call_byte = None;
        self.pending_type_refresh = None;
        self.queue.clear();
        self.discovery_bytes = None;
        self.listing_cursor.deactivate();
        self.types = types;
        self.program
            .members
            .retain(|base| self.types.store().memory_types().contains_key(base));
        let edit = Edit {
            listing: Some(Box::new(inverse)),
            address,
            ..Default::default()
        };
        if applied.undo {
            self.record_inverse(edit, redo);
        } else {
            self.record_edit(edit);
        }
        self.definitions = definitions;
        self.info.as_mut().expect("verified open").functions = functions;
        self.revision = self.revision.wrapping_add(1);
        self.result_revision = self.result_revision.wrapping_add(1);
        Some(applied)
    }

    pub(super) fn finish_listing_change(&mut self, applied: Applied, context: &egui::Context) {
        let Applied {
            address,
            undo,
            redo,
            refresh,
            saved,
            departure,
        } = applied;
        if self.results.current_context().is_none() {
            self.update_result_inputs(crate::function_results::Invalidation::Inventory);
        }
        if self
            .info
            .as_ref()
            .is_some_and(|info| function_at(&info.functions, address).is_some())
        {
            if !matches!(self.tab, Tab::Listing | Tab::Graph) {
                self.tab = Tab::Listing;
            }
            self.record_departure(departure, Place::Code(address), address);
            self.navigate(address, false, context);
        } else {
            let owner = self.definitions.owner(address);
            let destination = if owner.is_some() {
                Place::Code(address)
            } else {
                Place::Listing {
                    address,
                    rank: Rank::Body,
                }
            };
            self.record_departure(departure, destination, owner.unwrap_or(address));
            self.show_defined_address(address, false, context);
        }
        let action = if redo {
            "Redid listing edit"
        } else if undo {
            "Undid listing edit"
        } else {
            "Updated listing"
        };
        self.status = format!("{action} at {address:#x}.");
        if let Some(refresh) = refresh {
            self.begin_listing_refresh(*refresh, saved, context);
        }
    }

    pub(super) fn show_defined_address(
        &mut self,
        start: u64,
        record: bool,
        context: &egui::Context,
    ) {
        if self
            .definitions
            .unit_at(start)
            .is_some_and(|s| s.start != start)
        {
            if record {
                self.record_destination(
                    Place::Data {
                        address: start,
                        length: 1,
                    },
                    start,
                );
            }
            self.open_data(start, 1, context);
        } else if let Some(owner) = self.definitions.instruction_owner(start) {
            self.navigate_to(owner, Some(start), record, context);
        } else {
            if record {
                self.record_destination(
                    Place::Listing {
                        address: start,
                        rank: Rank::Body,
                    },
                    start,
                );
            }
            self.set_listing_scope(ListingScope::Program);
            self.land_in_listing(start, 1, Some(Rank::Body), true, context);
        }
    }

    pub(super) fn listing_worker_opened(&mut self) {
        if let Some(decode) = &mut self.listing_edit.decode
            && decode.sent.is_none()
            && decode.binding.epoch == self.worker_epoch
        {
            // Rebuilding the filter during the requested Open advances this
            // counter even though the same previous inventory was retained.
            decode.binding.inventory = self.source_epochs.inventory;
        }
    }
}

#[cfg(test)]
mod tests;
