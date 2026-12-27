//! The only bridge between the manager and desktop analysis state.
use super::super::{DesktopApp, Request, graph_preparation::Continuation};
use super::Manager;
use crate::{project, type_store::Abi};
use eframe::egui;

impl DesktopApp {
    fn type_edit_available(&self) -> bool {
        self.session.is_some()
            && self.opening.is_none()
            && self.file_job.is_none()
            && self.signature_replay.is_none()
            && self.signature_change.is_none()
            && self.deferred_restore.is_none()
            && !self
                .graph_preparation
                .awaits(|c| matches!(c, Continuation::Saved(_)))
            && !self.pending.as_ref().is_some_and(|p| {
                matches!(p.request, Request::Graph { .. })
                    && p.selection == self.selection_generation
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

    pub(in crate::app) fn type_manager_menu(&mut self, ui: &mut egui::Ui) {
        let availability = self.manager_abi();
        let item = ui.add_enabled(
            availability.is_ok(),
            egui::Button::new("Data Type Manager…").shortcut_text(crate::help::TYPE_KEYS),
        );
        if let Err(reason) = availability {
            item.on_disabled_hover_text(reason);
        } else if item.clicked() {
            self.begin_type_manager();
            ui.close();
        }
    }

    pub(in crate::app) fn begin_type_manager(&mut self) {
        match self.manager_abi() {
            Ok(abi) => {
                self.type_manager = Some(Box::new(Manager::new(
                    self.generation,
                    abi,
                    self.types.clone(),
                )));
            }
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
        let close = manager.show(ctx, self.type_edit_available());
        if !self.types.same_snapshot(&manager.types) {
            self.types = manager.types.clone();
            self.revision = self.revision.wrapping_add(1);
            // Match ProjectData::edit_types. The revision and result bindings
            // also reject outstanding replies for the previous definitions.
            self.results.types_changed();
            self.clear_decompilation();
            self.decision_book = Default::default();
            if let Some(address) = self.view().map(|view| view.address) {
                self.queue.retain(
                    |q| !matches!(q.request, Request::Decompile{address:a} if a == address),
                );
                // Hex retains the previous graph for Back. Its function work
                // stays retired until the user returns to the code selection.
                if self.data_location.is_none() {
                    self.load_decompilation(address, true);
                }
            }
            self.status = "Project types updated".into();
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
