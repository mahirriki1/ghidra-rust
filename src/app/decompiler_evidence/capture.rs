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
                self.decompiler_evidence.open = true;
                self.decompiler_evidence.classes = true;
                self.request(Request::ClassTables, context);
            }
            2 => {
                let report = self.decompiler_evidence.report(self.generation).unwrap();
                for name in ["sample::Meter", "sample::Batch"] {
                    assert!(report.tables.iter().any(|table| table.name == name));
                }
                self.decompiler_evidence.classes = false;
                let index = self
                    .semantics()
                    .recovery
                    .iter()
                    .find(|f| f.kind.field())
                    .expect("candidate fields")
                    .local;
                self.select_evidence_local(index);
                assert!(self.variable_uses.ranges.len() > 1);
                self.step_variable_use(true);
                assert_eq!(self.selected_local, Some(index));
            }
            3 => {
                let code = self.code.as_ref().unwrap();
                let first = code.folds().first().expect("multiline function body").first;
                assert!(self.pseudocode_folds.toggle(code, first));
                self.code_text_revision = self.code_text_revision.wrapping_add(1);
            }
            4 => {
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
            5 => {
                assert!(!self.pseudocode_folds.any(self.code.as_ref().unwrap()));
                self.navigate(recursive, true, context);
            }
            6 => {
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
            7 => {
                assert!(self.decompiled().contains("sample_count"));
                assert!(self.selected_local.is_none() && self.variable_uses.ranges.is_empty());
                self.undo(context);
            }
            8 => {
                assert!(!self.decompiled().contains("sample_count"));
                self.navigate(constants, true, context);
            }
            9 => {
                let token = self
                    .semantics()
                    .integers
                    .iter()
                    .find(|t| t.value == 0x1234)
                    .expect("fixture's integer literal")
                    .start;
                self.set_integer_format(token, Some(constant_display::Format::Binary));
            }
            10 => {
                let code = self.code.as_ref().unwrap();
                let styled = self.integer_formats.copy(code, 0..code.text().len());
                assert!(styled.contains("0b1001000110100") && styled != code.text());
                self.undo(context);
                self.auto_decompile = false;
                self.activate_decompiler_pin(reading, context);
            }
            11 => {
                assert_eq!(self.view().unwrap().address, reading);
                assert!(self.can_unpin_decompiler() && self.code.is_some());
                assert_eq!(self.selected, Some(check.pc));
                self.auto_decompile = true;
                self.history_step(false, context);
            }
            12 => {
                assert_eq!(self.view().unwrap().address, constants);
                let code = self.code.as_ref().unwrap();
                assert_eq!(
                    self.integer_formats.copy(code, 0..code.text().len()),
                    code.text()
                );
                self.history_step(true, context);
            }
            13 => {
                assert_eq!(self.view().unwrap().address, reading);
                self.refresh_function(context);
            }
            14 => {
                assert_eq!(self.view().unwrap().address, reading);
                assert!(self.can_unpin_decompiler() && self.code.is_some());
                assert!(self.variable_uses.ranges.is_empty() && self.selected_local.is_none());
                self.select_instruction(check.pc);
                self.tab = Tab::Listing;
                self.navigate(callback, true, context);
            }
            15 => {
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
                self.follow_listing_target(leaf, context);
            }
            16 => {
                assert_eq!(self.view().unwrap().address, leaf);
                self.history_step(false, context);
            }
            17 => {
                let view = self.view().unwrap();
                assert_eq!(view.address, callback);
                let call = view
                    .call_at(self.selected.unwrap())
                    .expect("call in history");
                assert!(call.target.is_none() && call.navigation_target() == Some(leaf));
                self.activate_decompiler_pin(reading, context);
            }
            18 => {
                assert_eq!(self.view().unwrap().address, reading);
                assert_eq!(self.selected, Some(check.pc));
                self.tab = Tab::Graph;
                self.project_path = Some(check.project.clone());
                self.save_project(false, context);
            }
            19 => {
                assert!(check.project.is_file() && !self.dirty());
                self.open_project(check.project.clone(), context);
            }
            20 => {
                assert!(self.cached_graph && self.saved_analysis && !self.dirty());
                assert_eq!(self.view().unwrap().address, reading);
                assert_eq!(self.selected, Some(check.pc));
                assert!(!self.semantic.ranges.is_empty() && self.variable_uses.ranges.is_empty());
                assert!(!self.can_unpin_decompiler());
                assert!(self.decompiler_evidence.report(self.generation).is_none());
                assert!(self.semantics().recovery.iter().any(|f| f.kind.field()));
                self.decompiler_evidence.open = true;
                eprintln!("native decompiler check passed");
                return true;
            }
            _ => unreachable!(),
        }
        check.step += 1;
        false
    }
}
