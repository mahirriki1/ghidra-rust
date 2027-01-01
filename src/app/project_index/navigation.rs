//! A cold navigation reads one record. Charge presentation before preparing
//! geometry and highlighting. A miss, stale read or bad page can never
//! replace a later selection or suppress a live worker refresh.
use super::{DesktopApp, Scope, Tasks};
use crate::app::{Queued, ScheduledAction};
use crate::function_presentation::{PreparedDecompilation, PreparedGraph};
use crate::function_results::ResultBinding;
use crate::model::Request;
use crate::project::{PreparedFunction, SavedFunction};
use crate::result_store::{ResultOrigin, TransientReservation};
use eframe::egui;
use std::thread::{Builder, JoinHandle};
use std::time::Duration;

enum Step {
    Read(JoinHandle<Result<Option<SavedFunction>, String>>),
    Prepare(JoinHandle<(PreparedFunction, TransientReservation)>),
}

pub(super) struct Read {
    scope: Scope,
    selection: u64,
    binding: ResultBinding,
    source: std::sync::Weak<crate::project::index::ProjectIndex>,
    step: Step,
    pub(super) retired: bool,
}

impl Read {
    fn ready(&self) -> bool {
        match &self.step {
            Step::Read(task) => task.is_finished(),
            Step::Prepare(task) => task.is_finished(),
        }
    }

    pub(super) fn finish(self) {
        match self.step {
            Step::Read(task) => {
                let _ = task.join();
            }
            Step::Prepare(task) => {
                let _ = task.join();
            }
        }
    }
}

impl Tasks {
    pub(in crate::app) fn reading(&self, tab: u64, entry: u64) -> bool {
        self.navigation.as_ref().is_some_and(|nav| {
            !nav.retired && nav.scope.tab == tab && nav.binding.address() == entry
        })
    }
}

impl DesktopApp {
    pub(in crate::app) fn read_indexed_function(
        &mut self,
        address: u64,
        local: String,
        context: &egui::Context,
    ) -> bool {
        let Some(attached) = &self.project_index.attached else {
            return false;
        };
        if self.index_tasks.navigation.is_some()
            || !attached.scope.current(self)
            || self.signature_change.is_some()
            || self.signature_replay.is_some()
            || !attached.available(address)
            || Some(attached.index.key()) != self.index_key().as_ref()
        {
            return false;
        }
        let Some(scope) = Scope::capture(self) else {
            return false;
        };
        let Some(binding) = self.results.binding(address, local) else {
            return false;
        };
        let index = attached.index.clone();
        let source = std::sync::Arc::downgrade(&index);
        let ui = context.clone();
        let Ok(handle) = Builder::new().name("index-read".into()).spawn(move || {
            let value = index.load(address);
            ui.request_repaint();
            value
        }) else {
            return false;
        };
        self.index_tasks.navigation = Some(Read {
            scope,
            selection: self.selection_generation,
            binding,
            source,
            step: Step::Read(handle),
            retired: false,
        });
        self.status = format!("Loading indexed function {address:#x}…");
        context.request_repaint();
        true
    }

    pub(super) fn poll_index_navigation(&mut self, context: &egui::Context) {
        let Some(nav) = &self.index_tasks.navigation else {
            return;
        };
        if !nav.ready() {
            context.request_repaint_after(Duration::from_millis(25));
            return;
        }
        let nav = self
            .index_tasks
            .navigation
            .take()
            .expect("finished index read");
        let address = nav.binding.address();
        if nav.retired
            || self.active_program_id() != nav.scope.tab
            || self.generation != nav.scope.generation
            || self.selection_generation != nav.selection
            || self.result_scope != Some(address)
            || self.graph.is_some()
            || self.data_location.is_some()
            || self.signature_change.is_some()
            || self.signature_replay.is_some()
        {
            nav.finish();
            return;
        }
        if self.code.is_some()
            || !nav.scope.current(self)
            || !self.results.current(Some(&nav.binding))
            || self.project_index.attached.as_ref().is_none_or(|saved| {
                nav.source.as_ptr() != std::sync::Arc::as_ptr(&saved.index)
                    || !saved.available(address)
                    || Some(saved.index.key()) != self.index_key().as_ref()
            })
        {
            nav.finish();
            self.index_fallback(address, context);
            return;
        }
        match nav.step {
            Step::Read(task) => {
                let saved = match task.join() {
                    Ok(Ok(Some(saved))) => saved,
                    result => {
                        self.project_index.bypass(address);
                        if let Ok(Err(e)) = result {
                            self.project_index.status = e;
                        }
                        self.index_fallback(address, context);
                        return;
                    }
                };
                let bytes = PreparedGraph::estimated_bytes(&saved.view).saturating_add(
                    saved.decompiled.as_ref().map_or(0, |text| {
                        PreparedDecompilation::estimated_bytes(
                            text,
                            &saved.mappings,
                            &saved.semantics,
                        )
                    }),
                );
                let Some(reservation) = self.results.reserve_transient(bytes, &[address]) else {
                    self.index_fallback(address, context);
                    return;
                };
                let ui = context.clone();
                let Ok(task) = Builder::new()
                    .name("index-presentation".into())
                    .spawn(move || {
                        let graph = PreparedGraph::new(saved.view);
                        let code = saved.decompiled.map(|text| {
                            PreparedDecompilation::prepare(
                                address,
                                text,
                                saved.mappings,
                                saved.semantics,
                            )
                        });
                        ui.request_repaint();
                        (PreparedFunction { graph, code }, reservation)
                    })
                else {
                    self.index_fallback(address, context);
                    return;
                };
                self.index_tasks.navigation = Some(Read {
                    step: Step::Prepare(task),
                    ..nav
                });
                context.request_repaint();
            }
            Step::Prepare(task) => {
                let Ok((prepared, reservation)) = task.join() else {
                    self.index_fallback(address, context);
                    return;
                };
                drop(reservation);
                let graph = self.results.admit_graph(
                    Some(&nav.binding),
                    prepared.graph,
                    ResultOrigin::Saved,
                    Some(address),
                );
                self.adopt_graph(graph, ResultOrigin::Saved);
                if let Some(code) = prepared.code {
                    let code = self.results.admit_decompilation(
                        Some(&nav.binding),
                        code,
                        ResultOrigin::Saved,
                        Some(address),
                    );
                    self.adopt_decompilation(code, ResultOrigin::Saved);
                } else {
                    self.load_decompilation(address, false);
                }
                self.redraw_cached_function(context);
            }
        }
    }

    fn index_fallback(&mut self, address: u64, context: &egui::Context) {
        if self.definitions.allows_entry(address) {
            self.request_action(
                Queued {
                    request: Request::Graph { address },
                    intent: ScheduledAction::Ordinary,
                },
                context,
            );
        }
    }
}
