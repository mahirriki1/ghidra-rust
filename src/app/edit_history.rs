//! One chronological history for project edits. The type store owns its
//! bounded snapshots. Desktop entries hold only the matching transaction ID.
use super::{DesktopApp, Edit, Request, edit_size, function_at};
use eframe::egui;
use std::collections::{BTreeSet, VecDeque};

impl DesktopApp {
    pub(super) fn edit_stack(&self, redo: bool) -> &VecDeque<Edit> {
        if redo { &self.redo } else { &self.undo }
    }

    pub(super) fn edit_stack_mut(&mut self, redo: bool) -> &mut VecDeque<Edit> {
        if redo { &mut self.redo } else { &mut self.undo }
    }

    fn discard_forward_history(&mut self) {
        // A late signature reply will be rejected by its annotation revision.
        // Return a staged undo to its chronological position now. An old redo
        // belongs to the branch that this edit is about to discard.
        if let Some(pending) = self
            .signature_change
            .as_mut()
            .and_then(|change| change.undone.take())
            && !pending.from_redo
        {
            self.undo.push_back(pending);
        }
        self.redo.clear();
        self.types.discard_redo();
    }

    pub(super) fn record_edit(&mut self, edit: Edit) {
        self.discard_forward_history();
        self.undo.push_back(edit);
        self.trim_history(false);
    }

    /// A sidecar replaces annotations, never the listing or project types.
    /// Keep edits to independent records. A removed function is special:
    /// its inverse also owns the old inventory name. Do not let a snapshot
    /// restore that name across a sidecar label change at the same entry.
    pub(super) fn reconcile_sidecar_history(
        &mut self,
        next: &crate::session::Session,
        signatures_changed: bool,
        locals_changed: bool,
    ) {
        if !signatures_changed
            && !locals_changed
            && self
                .session
                .as_ref()
                .is_some_and(|old| old.annotations == next.annotations)
        {
            return;
        }
        self.discard_forward_history();
        let Some(old) = &self.session else {
            self.undo.clear();
            return;
        };
        let last_conflict = self.undo.iter().rposition(|edit| {
            edit.listing.as_ref().is_some_and(|e| e.restores_function())
                && old
                    .annotations
                    .get(&edit.address)
                    .map_or("", |a| a.label.as_str())
                    != next
                        .annotations
                        .get(&edit.address)
                        .map_or("", |a| a.label.as_str())
        });
        // Walk newest to oldest. Retiring a multi-address edit invalidates
        // earlier edits to those records, including any overlapping batch,
        // but an unrelated address still has an intact chain of inverses.
        let mut affected = BTreeSet::new();
        let changed = |pc: &u64| old.annotations.get(pc) != next.annotations.get(pc);
        let mut retain = Vec::with_capacity(self.undo.len());
        for (index, edit) in self.undo.iter().enumerate().rev() {
            let keep = if edit.listing.is_some() || edit.types.is_some() {
                last_conflict.is_none_or(|last| index > last)
            } else if edit.integer.is_some() {
                true
            } else if edit.signature.is_some() {
                !signatures_changed
            } else if edit.local.is_some() {
                !locals_changed
            } else if let Some(batch) = &edit.batch {
                let conflict = batch
                    .affected()
                    .any(|pc| changed(&pc) || affected.contains(&pc));
                if conflict {
                    affected.extend(batch.affected());
                }
                !conflict
            } else {
                !changed(&edit.address) && !affected.contains(&edit.address)
            };
            retain.push(keep);
        }
        self.undo
            .retain(|_| retain.pop().expect("one decision per edit"));
        self.trim_history(false);
    }

    pub(super) fn record_inverse(&mut self, inverse: Edit, redo: bool) {
        self.edit_stack_mut(!redo).push_back(inverse);
        self.trim_history(!redo);
    }

    pub(super) fn restore_source(&mut self, edit: Edit) {
        let redo = edit.from_redo;
        self.edit_stack_mut(redo).push_back(edit);
        self.trim_history(redo);
    }

    fn trim_history(&mut self, newest_redo: bool) {
        crate::listing_edits::trim_history(&mut self.undo, &mut self.redo, newest_redo, edit_size);
        self.trim_type_history(false, self.types.undo_depth());
        self.trim_type_history(true, self.types.redo_depth());
    }

    /// Evict snapshots that cross a retired type step, including any older
    /// definition snapshots that could otherwise resurrect the old object.
    pub(super) fn trim_type_history(&mut self, redo: bool, mut available: usize) {
        let stack = self.edit_stack_mut(redo);
        let retired = stack.iter().rposition(|edit| {
            if edit.types.is_none() && !edit.listing.as_ref().is_some_and(|e| e.changes_types()) {
                return false;
            }
            if available == 0 {
                return true;
            }
            available -= 1;
            false
        });
        if let Some(last) = retired {
            let mut index = 0;
            stack.retain(|e| {
                let keep = index > last || (e.types.is_none() && e.listing.is_none());
                index += 1;
                keep
            });
        }
    }

    pub(super) fn manager_history_allowed(&self, redo: bool) -> bool {
        self.edit_stack(redo)
            .back()
            .and_then(|e| e.types.as_ref())
            .is_some_and(|id| self.types.step(redo) == Some(id))
    }

    fn can_step_edit(&self, redo: bool) -> bool {
        if self.navigation_commands_blocked() || self.session.is_none() {
            return false;
        }
        let Some(edit) = self.edit_stack(redo).back() else {
            return false;
        };
        if edit.types.is_some() {
            return self.manager_history_allowed(redo) && self.type_edit_available();
        }
        edit.listing
            .as_ref()
            .is_none_or(|e| e.applies_to(&self.definitions, &self.types, redo))
    }

    pub(super) fn can_undo_edit(&self) -> bool {
        self.can_step_edit(false)
    }
    pub(super) fn can_redo_edit(&self) -> bool {
        self.can_step_edit(true)
    }

    pub(super) fn history_label(&self, redo: bool) -> String {
        let action = if redo { "Redo" } else { "Undo" };
        let Some(edit) = self.edit_stack(redo).back() else {
            return action.to_owned();
        };
        let what = if edit.listing.is_some() {
            "listing edit"
        } else if edit.types.is_some() {
            "type edit"
        } else if edit.integer.is_some() {
            "constant display"
        } else if edit.signature.is_some() {
            "signature edit"
        } else if edit.batch.is_some() {
            "annotation transfer"
        } else if edit.local.is_some() {
            "local rename"
        } else {
            "annotation"
        };
        format!("{action} {what}")
    }

    pub(super) fn undo(&mut self, context: &egui::Context) {
        self.history_step_edit(false, context);
    }

    pub(super) fn redo(&mut self, context: &egui::Context) {
        self.history_step_edit(true, context);
    }

    pub(super) fn history_step_edit(&mut self, redo: bool, context: &egui::Context) {
        if !self.can_step_edit(redo) {
            return;
        }
        let Some(edit) = self.edit_stack(redo).back() else {
            return;
        };
        if edit.listing.is_some() {
            self.history_listing_change(redo, context);
            return;
        }
        if edit.types.is_some() {
            self.begin_type_history(redo);
            return;
        }
        let Some(mut edit) = self.edit_stack_mut(redo).pop_back() else {
            return;
        };
        if let Some(batch) = edit.batch.take() {
            let inverse = self.swap_annotations(batch, context);
            self.record_inverse(inverse, redo);
            return;
        }
        if let Some(change) = edit.integer.take() {
            edit.integer = Some(self.integer_formats.restore(change));
            self.record_inverse(edit, redo);
            self.integer_format_changed();
            return;
        }
        if let Some((function, before)) = edit.signature.clone() {
            edit.from_redo = redo;
            if let Err(error) = self.stage_signature(function, before, Some(edit.clone()), context)
            {
                self.restore_source(edit);
                self.status = error;
            }
            return;
        }
        let session = self.session.as_mut().expect("checked open session");
        if let Some((identity, before)) = edit.local.take() {
            let current = session
                .local_renames
                .iter()
                .position(|r| r.identity == identity)
                .map(|i| session.local_renames.remove(i));
            if let Some(before) = before {
                session.local_renames.push(before);
            }
            let function = identity.function;
            edit.local = Some((identity, current));
            self.record_inverse(edit, redo);
            self.annotation_edited();
            self.refresh_local_function(function, context);
            return;
        }
        let address = edit.address;
        let current = match edit.before {
            Some(annotation) => session.annotations.insert(address, annotation),
            None => session.annotations.remove(&address),
        };
        let label = session
            .annotations
            .get(&address)
            .map_or("", |a| a.label.as_str());
        let name_changed = current.as_ref().map_or("", |a| a.label.as_str()) != label;
        let name = if label.is_empty() {
            edit.function_name
                .unwrap_or_else(|| format!("FUN_{address:x}"))
        } else {
            label.to_owned()
        };
        let function_name = self
            .info
            .as_ref()
            .and_then(|info| function_at(&info.functions, address))
            .map(|function| function.name.clone());
        let rename = name_changed && function_name.is_some();
        self.record_inverse(
            Edit {
                address,
                before: current,
                function_name,
                ..Default::default()
            },
            redo,
        );
        self.editor_address = None;
        self.comment_draft_address = None;
        self.annotation_edited();
        if rename {
            self.commit_function_name(address, &name);
            self.clear_decompilation();
            self.request(Request::Rename { address, name }, context);
        }
        self.program_evidence_annotation(address);
    }
}
