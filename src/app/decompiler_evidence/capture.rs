//! Native, developer-only validation for the original C/C++ fixture.
//! Drive actual desktop actions on separate idle frames, through real workers.
use super::*;
use crate::{capture::DecompilerCheck, semantic::AccessKind};

impl DesktopApp {
    pub(in crate::app) fn capture_decompiler_check(
        &mut self,
        check: &mut DecompilerCheck,
        context: &egui::Context,
    ) -> bool {
        let entry = |name: &str| {
            self.info
                .as_ref()
                .unwrap()
                .functions
                .iter()
                .find(|f| f.name == name)
                .unwrap_or_else(|| panic!("missing original fixture function {name}"))
                .address
        };
        let reading = entry("update_reading");
        let recursive = entry("recursive_samples");
        let constants = entry("constant_styles");
        let callback = entry("through_constant_slot");
        let leaf = entry("apply_bias");
        let fixed = entry("fixed_meter_scale");
        let current = entry("current_meter_scale");
        eprintln!("native decompiler check step {}", check.step);
        match check.step {
            0 => {
                assert!(self.project_path.is_none() && !check.project.try_exists().unwrap());
                self.auto_decompile = true;
                self.navigate(reading, true, context);
            }
            1 => {
                assert_eq!(self.view().unwrap().address, reading);
                self.pin_decompiler();
                assert!(self.can_unpin_decompiler());
                assert!(self.can_toggle_decompiler_evidence());
                self.toggle_decompiler_evidence();
                assert!(self.decompiler_evidence_open());
                self.decompiler_evidence.classes = true;
                self.request(Request::ClassTables, context);
            }
            2 => {
                let report = self.decompiler_evidence.report(self.generation).unwrap();
                for name in ["sample::Meter", "sample::Batch"] {
                    assert!(report.tables.iter().any(|table| table.name == name));
                }
                let index = report
                    .tables
                    .iter()
                    .position(|t| t.name == "sample::Meter")
                    .unwrap();
                let batch = report
                    .tables
                    .iter()
                    .position(|t| t.name == "sample::Batch")
                    .unwrap();
                let slots = report.slots(index).unwrap();
                assert_eq!(report.base_method(batch, 0), Some((index, slots[0], false)));
                assert_eq!(report.base_method(batch, 2), Some((index, slots[2], true)));
                check.pc = report.tables[index].address.checked_add(8).unwrap();
                self.decompiler_evidence.selected = Some(index);
                self.inspect_table_bytes(check.pc, 8, context);
            }
            3 => {
                assert_eq!(self.selected, Some(check.pc));
                assert!(self.program_scope() && self.tab == Tab::Listing);
                assert!(self.semantic.ranges.is_empty());
                assert!(
                    matches!(self.current_place(), Some(crate::linkage_ui::Place::Listing { address, .. }) if address == check.pc)
                );
                self.history_step(false, context);
            }
            4 => {
                assert_eq!(self.selected, Some(reading));
                assert_eq!(self.view().unwrap().address, reading);
                assert!(self.data_location.is_none());
                self.decompiler_evidence.classes = false;
                let index = self
                    .semantics()
                    .recovery
                    .iter()
                    .find(|f| f.kind.field())
                    .expect("candidate fields")
                    .local;
                assert_eq!(
                    self.semantics()
                        .suggested_name(index, &self.session.as_ref().unwrap().local_renames),
                    Some("updated_record")
                );
                self.select_evidence_local(index);
                assert!(self.variable_uses.ranges.len() > 1);
                self.step_variable_use(true);
                assert_eq!(self.selected_local, Some(index));
            }
            5 => {
                let code = self.code.as_ref().unwrap();
                let first = code.folds().first().expect("multiline function body").first;
                assert!(self.pseudocode_folds.toggle(code, first));
                self.code_text_revision = self.code_text_revision.wrapping_add(1);
            }
            6 => {
                assert!(self.pseudocode_folds.any(self.code.as_ref().unwrap()));
                check.pc = self
                    .semantic
                    .mappings
                    .iter()
                    .flat_map(|m| &m.addresses)
                    .copied()
                    .find(|&pc| pc != reading && self.listing().contains(pc))
                    .expect("exact visible instruction");
                self.select_instruction(check.pc);
                assert!(self.variable_uses.ranges.is_empty() && !self.semantic.ranges.is_empty());
            }
            7 => {
                assert!(!self.pseudocode_folds.any(self.code.as_ref().unwrap()));
                self.navigate(recursive, true, context);
            }
            8 => {
                assert_eq!(self.view().unwrap().address, recursive);
                self.pin_decompiler();
                assert!(self.can_unpin_decompiler());
                let index = self
                    .semantics()
                    .recovery
                    .iter()
                    .find(|f| f.kind == AccessKind::StackAddress)
                    .expect("address-taken stack local")
                    .local;
                self.select_evidence_local(index);
                let identity = self.semantics().locals[index].identity.clone();
                self.rename_local(&identity, "sample_count", context)
                    .unwrap();
            }
            9 => {
                assert!(self.decompiled().contains("sample_count"));
                assert!(self.selected_local.is_none() && self.variable_uses.ranges.is_empty());
                self.undo(context);
            }
            10 => {
                assert!(!self.decompiled().contains("sample_count"));
                self.navigate(constants, true, context);
            }
            11 => {
                let token = self
                    .semantics()
                    .integers
                    .iter()
                    .find(|t| t.value == 0x1234)
                    .expect("fixture's integer literal")
                    .start;
                self.set_integer_format(token, Some(constant_display::Format::Binary));
            }
            12 => {
                let code = self.code.as_ref().unwrap();
                let styled = self.integer_formats.copy(code, 0..code.text().len());
                assert!(styled.contains("0b1001000110100") && styled != code.text());
                self.undo(context);
                self.auto_decompile = false;
                self.activate_decompiler_pin(reading, context);
            }
            13 => {
                assert_eq!(self.view().unwrap().address, reading);
                assert!(self.can_unpin_decompiler() && self.code.is_some());
                assert_eq!(self.selected, Some(check.pc));
                self.auto_decompile = true;
                self.history_step(false, context);
            }
            14 => {
                assert_eq!(self.view().unwrap().address, constants);
                let code = self.code.as_ref().unwrap();
                assert_eq!(
                    self.integer_formats.copy(code, 0..code.text().len()),
                    code.text()
                );
                // Leave real presentation state in place across the save.
                // It must disappear on reopen, unlike a verified local edit.
                let first = code.folds().first().unwrap().first;
                assert!(self.pseudocode_folds.toggle(code, first));
                let token = self
                    .semantics()
                    .integers
                    .iter()
                    .find(|t| t.value == 0x1234)
                    .unwrap()
                    .start;
                self.set_integer_format(token, Some(constant_display::Format::Binary));
                let code = self.code.as_ref().unwrap();
                assert!(self.pseudocode_folds.any(code));
                assert_ne!(
                    self.integer_formats.copy(code, 0..code.text().len()),
                    code.text()
                );
                self.history_step(true, context);
            }
            15 => {
                assert_eq!(self.view().unwrap().address, reading);
                self.refresh_function(context);
            }
            16 => {
                assert_eq!(self.view().unwrap().address, reading);
                assert!(self.can_unpin_decompiler() && self.code.is_some());
                assert!(self.variable_uses.ranges.is_empty() && self.selected_local.is_none());
                self.select_instruction(check.pc);
                self.tab = Tab::Listing;
                self.navigate(callback, true, context);
            }
            17 => {
                assert_eq!(self.view().unwrap().address, callback);
                let call = self
                    .view()
                    .unwrap()
                    .calls
                    .iter()
                    .find(|c| {
                        c.inferred
                            .is_some_and(|h| h.target == leaf && h.pointer_slot.is_some())
                    })
                    .expect("read-only callback");
                assert!(call.target.is_none());
                let pc = call.address;
                assert_eq!(self.listing_follow_target(pc), Some(leaf));
                self.select_instruction(pc);
                assert!(self.selection_xref_targets().targets.contains(
                    &crate::xrefs::XrefTarget {
                        address: leaf,
                        kind: crate::xrefs::TargetKind::InferredCallTarget,
                    }
                ));
                self.follow_listing_target(leaf, context);
            }
            18 => {
                assert_eq!(self.view().unwrap().address, leaf);
                self.history_step(false, context);
            }
            19 => {
                let view = self.view().unwrap();
                assert_eq!(view.address, callback);
                let call = view
                    .call_at(self.selected.unwrap())
                    .expect("call in history");
                assert!(call.target.is_none() && call.navigation_target() == Some(leaf));
                self.navigate(fixed, true, context);
            }
            20 => {
                let view = self.view().unwrap();
                assert_eq!(view.address, fixed);
                let hint = view.calls.iter().find_map(|call| call.inferred).unwrap();
                let report = self.decompiler_evidence.report(self.generation).unwrap();
                let (table, slot) = report
                    .table_slot(8, hint.pointer_slot.unwrap(), hint.target)
                    .unwrap();
                assert_eq!(report.tables[table].name, "sample::Meter");
                assert_eq!(slot, 1);
                self.decompiler_evidence.classes = true;
                self.decompiler_evidence.select(Some(table), Some(slot));
            }
            21 => {
                assert!(!self.decompiler_evidence.reveal_slot);
                assert_eq!(self.decompiler_evidence.slot, Some(1));
                self.decompiler_evidence.classes = false;
                let (pc, hint) = self
                    .view()
                    .unwrap()
                    .calls
                    .iter()
                    .find_map(|call| Some((call.address, call.inferred?)))
                    .unwrap();
                self.follow_decompiler_hint(pc, hint, context);
            }
            22 => {
                let report = self.decompiler_evidence.report(self.generation).unwrap();
                let methods = report
                    .slots(self.decompiler_evidence.selected.unwrap())
                    .unwrap();
                assert_eq!(self.view().unwrap().address, methods[1]);
                self.history_step(false, context);
            }
            23 => {
                let view = self.view().unwrap();
                assert_eq!(view.address, fixed);
                let call = view
                    .call_at(self.selected.unwrap())
                    .expect("exact virtual call");
                assert!(call.target.is_none() && call.inferred.is_some());
                self.navigate(current, true, context);
            }
            24 => {
                let view = self.view().unwrap();
                assert_eq!(view.address, current);
                assert!(
                    view.calls
                        .iter()
                        .any(|call| call.navigation_target().is_none())
                );
                assert!(view.calls.iter().all(|call| call.inferred.is_none()));
                self.activate_decompiler_pin(recursive, context);
            }
            25 => {
                assert_eq!(self.view().unwrap().address, recursive);
                let local = self
                    .semantics()
                    .recovery
                    .iter()
                    .find(|f| f.kind == AccessKind::StackAddress)
                    .unwrap()
                    .local;
                let identity = self.semantics().locals[local].identity.clone();
                self.select_evidence_local(local);
                self.rename_local(&identity, "retained_count", context)
                    .unwrap();
            }
            26 => {
                assert!(self.decompiled().contains("retained_count") && self.dirty());
                assert!(self.variable_uses.ranges.is_empty() && self.selected_local.is_none());
                self.activate_decompiler_pin(reading, context);
            }
            27 => {
                assert_eq!(self.view().unwrap().address, reading);
                assert_eq!(self.selected, Some(check.pc));
                self.tab = Tab::Graph;
                self.project_path = Some(check.project.clone());
                self.save_project(false, context);
            }
            28 => {
                assert!(check.project.is_file() && !self.dirty());
                self.open_project(check.project.clone(), context);
            }
            29 => {
                assert!(self.cached_graph && self.saved_analysis && !self.dirty());
                assert_eq!(self.view().unwrap().address, reading);
                assert_eq!(self.selected, Some(check.pc));
                assert!(!self.semantic.ranges.is_empty() && self.variable_uses.ranges.is_empty());
                assert!(!self.can_unpin_decompiler());
                assert!(self.decompiler_evidence.report(self.generation).is_none());
                assert!(self.semantics().recovery.iter().any(|f| f.kind.field()));
                self.navigate(constants, true, context);
            }
            30 => {
                assert_eq!(self.view().unwrap().address, constants);
                let code = self.code.as_ref().unwrap();
                assert!(!self.pseudocode_folds.any(code));
                assert_eq!(
                    self.integer_formats.copy(code, 0..code.text().len()),
                    code.text()
                );
                self.pin_decompiler();
                self.navigate(recursive, true, context);
            }
            31 => {
                assert_eq!(self.view().unwrap().address, recursive);
                assert!(!self.can_unpin_decompiler());
                assert!(self.selected_local.is_none() && self.variable_uses.ranges.is_empty());
                // Navigating to two other functions advances the result
                // revision. Pinning and highlighting must not change either.
                let result_revision = self.result_revision;
                self.pin_decompiler();
                let local = self
                    .semantics()
                    .locals
                    .iter()
                    .position(|v| v.name == "retained_count")
                    .expect("saved verified local");
                self.select_evidence_local(local);
                let declaration = self.variable_uses.current().unwrap();
                self.step_variable_use(true);
                assert_eq!(self.selected_local, Some(local));
                assert_ne!(self.variable_uses.current(), Some(declaration));
                assert!(self.variable_uses.ranges.len() >= 3);
                assert!(!self.semantic.ranges.is_empty());
                assert!(!self.status.contains("no machine instruction mapping"));
                assert_eq!(self.revision, self.saved_revision);
                assert_eq!(self.result_revision, result_revision);
                self.tab = Tab::Graph;
                assert!(!self.decompiler_evidence_open());
                self.toggle_decompiler_evidence();
                assert!(self.decompiler_evidence_open());
                return true;
            }
            _ => unreachable!(),
        }
        check.step += 1;
        false
    }
}
