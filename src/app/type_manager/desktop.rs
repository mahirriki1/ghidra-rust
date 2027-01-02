//! The only bridge between the manager and desktop analysis state.
mod recovered;

use super::super::{DesktopApp, Request, graph_preparation::Continuation};
use super::{Manager, assignment::Editor};
use crate::app::Tab;
use crate::{
    function_presentation::PreparedDecompilation,
    project,
    result_store::Shared,
    semantic::{GlobalToken, TokenKind},
    type_store::Abi,
};
use eframe::egui;

enum Selection {
    Local(usize),
    Global(GlobalToken),
    Memory(u64),
}

impl DesktopApp {
    pub(in crate::app) fn type_edit_available(&self) -> bool {
        // A restarted worker drops its queue. Do not lose a navigation or
        // a manual request that automatic decompilation would not reissue.
        let needs_worker = |request: &Request| {
            matches!(request, Request::Graph { .. })
                || (!self.auto_decompile && matches!(request, Request::Decompile { .. }))
        };
        self.session.is_some()
            && self.opening.is_none()
            && self.file_job.is_none()
            && self.signature_replay.is_none()
            && self.signature_change.is_none()
            && self.deferred_restore.is_none()
            && !self.graph_preparation.awaits(|c| {
                matches!(c, Continuation::Saved(_))
                    || self.pending_type_refresh.is_some() && matches!(c, Continuation::Live { .. })
            })
            && (self.auto_decompile || self.preparing_baseline.is_none())
            && !self.queue.iter().any(|q| needs_worker(&q.request))
            && !self.pending.as_ref().is_some_and(|p| {
                needs_worker(&p.request) && p.selection == self.selection_generation
            })
    }

    fn manager_abi(&self) -> Result<Abi, String> {
        let info = self
            .info
            .as_ref()
            .ok_or("Open a binary or project to edit types")?;
        if self.navigation_commands_blocked() || !self.type_edit_available() {
            return Err("Wait for the current operation to finish before editing types".into());
        }
        project::type_abi(info)
    }

    pub(in crate::app) fn type_action_available(&self, assignment: bool) -> Result<(), String> {
        if assignment {
            self.type_selection().map(|_| ())
        } else {
            self.manager_abi().map(|_| ())
        }
    }

    fn type_history_directions(&self) -> [bool; 2] {
        [false, true].map(|redo| self.manager_history_allowed(redo))
    }

    fn open_type_editor(&mut self, assignment: Option<Editor>) {
        match self.manager_abi() {
            Ok(abi) => {
                let mut manager = Manager::new(self.generation, abi, self.types.clone());
                manager
                    .checks
                    .bind(self.info.as_ref().expect("checked open image"));
                if let Some(session) = &self.session {
                    manager.checks.signatures = session.signatures.clone().into();
                }
                manager.checks.definitions = self.definitions.clone();
                manager.history_allowed = self.type_history_directions();
                manager.warnings.clone_from(&self.type_warnings);
                if let Some(editor) = assignment {
                    manager.start_assignment(editor);
                }
                self.type_manager = Some(Box::new(manager));
            }
            Err(error) => self.status = error,
        }
    }

    pub(in crate::app) fn inspect_record(&mut self, id: crate::type_store::TypeId) {
        self.begin_type_manager();
        if let Some(manager) = &mut self.type_manager {
            manager.act(super::Action::Select(super::Item::Record(id)), false);
        }
    }

    pub(in crate::app) fn begin_type_manager(&mut self) {
        self.open_type_editor(None);
    }

    pub(in crate::app) fn begin_type_history(&mut self, redo: bool) {
        if !self.manager_history_allowed(redo) || self.type_manager.is_some() {
            return;
        }
        self.open_type_editor(None);
        if let Some(manager) = &mut self.type_manager {
            manager.history_only = true;
            manager.act(
                if redo {
                    super::Action::Redo
                } else {
                    super::Action::Undo
                },
                false,
            );
        }
    }

    pub(in crate::app) fn begin_local_type(&mut self, index: usize) {
        self.prefill_local_type(index, None);
    }
    pub(in crate::app) fn prefill_local_type(
        &mut self,
        index: usize,
        ty: Option<crate::type_store::Ty>,
    ) {
        if let (Some(code), Some(local)) = (&self.code, self.semantics().locals.get(index))
            && self
                .view()
                .is_some_and(|v| v.address == local.identity.function)
        {
            let mut editor = Editor::variable(local, code, self.types.store());
            if let Some(ty) = ty {
                editor.ty = ty;
            }
            self.open_type_editor(Some(editor));
        } else {
            self.status = "Select a variable with a verified storage identity".into();
        }
    }

    pub(in crate::app) fn memory_type_available(&self, address: u64) -> Result<(), String> {
        self.manager_abi()?;
        let sections = &self.info.as_ref().expect("checked open image").sections;
        if !crate::semantic::mapped_data_span(sections, address, 1)
            && self.definitions.cleared(address).is_none()
        {
            return Err(
                "Choose a data section or use Define data to reserve executable bytes first".into(),
            );
        }
        Ok(())
    }

    pub(in crate::app) fn begin_memory_type(&mut self, address: u64) {
        self.open_memory_editor(address, None);
    }

    /// Show the actual target of T without inferring anything from its spelling.
    /// Only resolve and lay out qualified names when the tooltip becomes visible.
    pub(in crate::app) fn decompiler_type_hover(&self, response: &egui::Response, byte: usize) {
        let semantics = self.semantics();
        let local = semantics.token_at(byte).and_then(|token| match token.kind {
            TokenKind::Local { local: Some(i) } => semantics.locals.get(i),
            _ => None,
        });
        let global = semantics.global_at(byte);
        if local.is_none() && global.is_none() {
            return;
        }
        let abi = self.manager_abi().ok();
        if abi.is_none() && !self.preferences.appearance().previews {
            return;
        }
        response.clone().on_hover_ui(|ui| {
            self.variable_preview(ui, byte);
            // Semantic uses can be shown on architectures without an editable
            // type ABI. Never invent a storage description or offer T there.
            let Some(abi) = abi else { return };
            let store = self.types.store();
            let ty = if let Some(var) = local {
                let id = &var.identity;
                let storage = id.storage_description(abi.organization().pointer_size());
                ui.monospace(format!("{storage}  ·  {} B", id.size));
                store.local_types().get(id)
            } else if let Some(global) = global {
                let label = format!("Global at {:#x}", global.address);
                if let Some((base, ty, size)) = store.memory_at(global.address) {
                    if base == global.address {
                        ui.monospace(format!("{label}  ·  {size} B"));
                    } else {
                        ui.monospace(label);
                        ui.monospace(format!("Object at {base:#x}  ·  {size} B"));
                    }
                    Some(ty)
                } else {
                    ui.monospace(label);
                    None
                }
            } else {
                return;
            };
            if let Some(ty) = ty {
                let name = store.describe_type(ty);
                ui.colored_label(
                    self.preferences
                        .appearance()
                        .color(crate::theme::SYNTAX_TYPE),
                    crate::app::crop(&name, crate::app::MAX_HOVER_NAME),
                );
            }
            ui.weak(format!(
                "Select the name, then choose Edit → {}",
                self.commands
                    .tooltip(super::super::commands::Action::ApplyType)
            ));
        });
    }

    pub(in crate::app) fn begin_global_type(&mut self, global: GlobalToken) {
        let Some(code) = self.code.clone().filter(|code| {
            self.view()
                .is_some_and(|view| view.address == code.address())
                && code.semantics().global_at(global.start) == Some(&global)
        }) else {
            self.status = "Select a verified global in the current decompilation".into();
            return;
        };
        self.open_memory_editor(global.address, Some(&code));
    }

    fn open_memory_editor(&mut self, address: u64, source: Option<&Shared<PreparedDecompilation>>) {
        match self.memory_type_available(address) {
            Ok(()) => {
                self.open_type_editor(Some(Editor::memory(address, self.types.store(), source)))
            }
            Err(error) => self.status = error,
        }
    }

    fn type_selection(&self) -> Result<Selection, String> {
        self.manager_abi()?;
        if self.decompiler_rename_context {
            if let Some(global) = self.selected_global
                && self.semantics().global_at(global.start) == Some(&global)
            {
                self.memory_type_available(global.address)?;
                return Ok(Selection::Global(global));
            }
            return self.selected_local.map(Selection::Local).ok_or_else(|| {
                "Select a verified variable or global name in the decompiler".into()
            });
        }
        let address = if self.tab == Tab::Hex {
            self.hex.focused_span().map(|(address, _)| address)
        } else {
            self.program_memory_address()
        }
        .ok_or(
            "Select a variable or global in the decompiler, or data in the Program Listing or Hex",
        )?;
        self.memory_type_available(address)?;
        Ok(Selection::Memory(address))
    }

    pub(in crate::app) fn apply_selected_type(&mut self) {
        match self.type_selection() {
            Ok(Selection::Local(index)) => self.begin_local_type(index),
            Ok(Selection::Global(global)) => self.begin_global_type(global),
            Ok(Selection::Memory(address)) => self.begin_memory_type(address),
            Err(error) => self.status = error,
        }
    }

    pub(in crate::app) fn type_manager_window(&mut self, ctx: &egui::Context) {
        let Some(mut manager) = self.type_manager.take() else {
            return;
        };
        if manager.generation != self.generation || !self.types.same_snapshot(&manager.types) {
            self.status = "Type editor closed because the project changed".into();
            return;
        }
        if let Some(editor) = manager.editor.as_ref()
            && !editor.current(self.code.as_ref())
        {
            self.status = "Type editor closed because its decompilation changed".into();
            return;
        }
        let location = manager.editor.as_ref().and_then(|editor| editor.location);
        let from_decompiler = manager.editing_displayed_code();
        self.check_type_transfer(&mut manager);
        manager.history_allowed = self.type_history_directions();
        let close = manager.show(ctx, self.type_edit_available(), &self.commands.bindings);
        self.start_type_transfer(&mut manager, ctx);
        if close && manager.history_only && self.types.same_snapshot(&manager.types) {
            self.status = manager
                .checks
                .error
                .clone()
                .unwrap_or_else(|| "Type history cancelled".into());
        }
        if !self.types.same_snapshot(&manager.types) {
            // A successful undo or redo transfers exactly one transaction
            // identity. A new edit always allocates a fresh identity.
            let movement = [false, true].into_iter().find(|&redo| {
                self.types.step(redo).is_some()
                    && self.types.step(redo) == manager.types.step(!redo)
            });
            if movement.is_some_and(|redo| !self.manager_history_allowed(redo))
                || manager.checks.definitions.digest() != self.definitions.digest()
            {
                self.status = "Project history changed. The type edit was cancelled.".into();
                return;
            }
            let Some(session) = &mut self.session else {
                return;
            };
            if session.signatures.as_slice() != manager.checks.signatures.as_ref() {
                self.status = "Type edit canceled because the function signatures changed".into();
                return;
            }
            // Layouts were checked on the preview worker. Rebind the small
            // signature batch from cached, transitive type hashes only.
            let signatures = match crate::signatures::rebound(&session.signatures, &manager.types) {
                Ok(signatures) => signatures,
                Err(error) => {
                    self.status = error;
                    return;
                }
            };
            let changed_prototype = signatures != session.signatures;
            if changed_prototype {
                session.signatures = signatures;
                manager.checks.signatures = session.signatures.clone().into();
                self.results.signatures_committed(&session.signatures);
            }
            let definitions = session
                .signatures
                .iter()
                .any(crate::signatures::FunctionSignature::uses_project_types);
            let replay_digest = |types: &crate::type_store::history::ProjectTypes| {
                types.replay(definitions).map(|(_, digest)| digest)
            };
            let restart =
                changed_prototype || replay_digest(&self.types) != replay_digest(&manager.types);
            let had_code = self.code.is_some();
            let selected_data = self.program_memory_address();
            let view = self.view().map(|view| view.address);
            if let Some(redo) = movement {
                let source = self
                    .edit_stack_mut(redo)
                    .pop_back()
                    .expect("checked history");
                self.types = manager.types.clone();
                self.record_inverse(source, redo);
            } else {
                self.types = manager.types.clone();
                self.record_edit(crate::app::Edit {
                    types: self.types.step(false).cloned(),
                    ..Default::default()
                });
            }
            // Apply can finish an import or history operation in this frame.
            // The very next action must see its committed chronology.
            manager.history_allowed = self.type_history_directions();
            self.revision = self.revision.wrapping_add(1);
            self.results.types_changed();
            if changed_prototype {
                self.invalidate_signature_analysis();
                self.result_revision = self.result_revision.wrapping_add(1);
                self.signature_restore_pc = view.zip(self.selected);
            } else {
                self.clear_decompilation();
            }
            self.decision_book = Default::default();
            self.type_warnings.clear();
            manager.warnings.clear();
            self.status = "Project types updated".into();
            self.program
                .members
                .retain(|base| self.types.store().memory_types().contains_key(base));
            let follow = view.filter(|_| {
                from_decompiler
                    || (self.data_location.is_none()
                        && self.tab != Tab::Hex
                        && (self.should_auto_decompile() || had_code && restart))
            });
            // Symbols, locks and engine-local IDs belong to a single worker.
            // Always retire that worker before using a changed type snapshot,
            // including on the transition back to no active assignments.
            if restart {
                self.pending_type_refresh = follow.filter(|_| !self.auto_decompile);
                self.requeue_preempted_scan();
            }
            let request = if changed_prototype {
                view.filter(|_| self.data_location.is_none() && self.tab != Tab::Hex)
                    .map(|address| Request::Graph { address })
            } else {
                follow.map(|address| Request::Decompile { address })
            };
            if restart && self.client.is_some() {
                if let Some(path) = self.binary_path.clone() {
                    let resume_discovery = self.discovery_running;
                    self.start_open(path, true, request, ctx);
                    self.discovery_running = resume_discovery && self.opening.is_some();
                } else {
                    self.stop_worker();
                }
            } else if let Some(address) = view {
                self.queue.retain(
                    |q| !matches!(q.request, Request::Decompile{address:a} if a == address),
                );
                if restart
                    && let Some(request) = request
                    && self.queue.len() < crate::app::HISTORY_LIMIT
                {
                    // A stopped worker can leave its last render visible.
                    // Reopen through normal dispatch even in manual mode.
                    self.queue.push_front(request.into());
                } else if !restart && follow.is_some() {
                    self.load_decompilation(address, true);
                }
            }
            // Undo, Redo and layout edits can remove the row under the cursor.
            // Keep that exact byte without disturbing an existing row or an
            // explicit editor destination.
            let destination = location
                .or_else(|| selected_data.filter(|_| self.program_memory_address().is_none()));
            // A global's data address is the edit target only. Keep the
            // instruction selected while its function is re-decompiled.
            if !from_decompiler
                && let Some(address) = destination
                && self.tab == Tab::Listing
            {
                self.land_in_listing(
                    address,
                    1,
                    Some(crate::program_listing::Rank::Body),
                    false,
                    ctx,
                );
            }
        }
        if !close {
            self.type_manager = Some(manager);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Item, New, draft::Change};
    use super::*;
    use crate::app::tests::semantic_app;
    use crate::type_store::CategoryId;

    #[test]
    fn type_changes_in_hex_do_not_resume_the_previous_function() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut app = semantic_app();
        app.auto_decompile = true;
        app.open_data(0x1011, 4, &ctx);
        app.begin_type_manager();
        let draft = New::Structure.create(app.types.store(), CategoryId::ROOT);
        for (change, count) in [
            (Change::Edit(draft), 1),
            (Change::Undo(Item::ROOT), 0),
            (Change::Redo(Item::ROOT), 1),
        ] {
            let manager = app.type_manager.as_mut().unwrap();
            manager.checks.ready =
                Some(change.prepare(manager.types.clone(), manager.abi).unwrap());
            manager.checks.apply();
            let mut output = ctx.run_ui(Default::default(), |_| app.type_manager_window(&ctx));
            output.textures_delta.clear();
            assert_eq!(app.types.store().len(), count);
            assert_eq!(app.data_location, Some((0x1011, 4)));
            assert_eq!(app.view().unwrap().address, 0x1000);
            assert!(app.code.is_none());
            assert!(
                !app.queue
                    .iter()
                    .any(|q| matches!(q.request, Request::Decompile { .. }))
            );
        }
    }
}
