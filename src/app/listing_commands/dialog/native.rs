//! Developer-only native check on the original listing_edits.S fixture.

use super::{Action, DesktopApp, Target, egui};
use crate::capture::ListingCheck;

impl DesktopApp {
    pub(in crate::app) fn capture_listing_check(
        &mut self,
        check: &mut ListingCheck,
        ctx: &egui::Context,
    ) -> bool {
        let entry = self.info.as_ref().unwrap().entry;
        let first = entry.checked_add(64).unwrap();
        let second = entry.checked_add(80).unwrap();
        let data = self
            .info
            .as_ref()
            .unwrap()
            .sections
            .iter()
            .find(|section| section.name == ".data")
            .unwrap()
            .address;
        let table = data + 24;
        eprintln!("native listing step {} — {}", check.step, self.status);
        match check.step {
            0 => {
                assert!(check.project.is_absolute());
                assert!(check.project.extension().is_some_and(|s| s == "grproj"));
                assert!(!check.project.try_exists().unwrap());
                self.open_data(first, 6, ctx);
            }
            1 => {
                assert_eq!(self.hex.focused_span(), Some((first, 6)));
                self.edit_hex_listing(first, 6);
            }
            2 | 4 | 6 | 8 | 10 | 14 | 15 | 17 | 18 | 22 => {
                let draft = self.listing_edit.draft.as_mut().expect("editor open");
                if matches!(check.step, 15 | 18) {
                    assert!(!draft.needs_preview(), "{}", draft.error);
                }
                if check.step == 22 {
                    draft.array_element =
                        crate::type_store::TypeRef::Builtin(crate::type_store::BuiltinId::UInt16);
                    draft.dimensions = "2 × 3".into();
                }
                if check.step == 6 {
                    draft
                        .parts
                        .push_str(&format!("\n{second:#x}..{:#x}", second + 6));
                }
                let change = draft.change().unwrap();
                self.submit_listing_change(change, ctx);
            }
            3 => {
                assert_eq!(
                    self.manual_instruction(first).unwrap().bytes,
                    [0xb8, 42, 0, 0, 0]
                );
                assert!(self.view().is_none());
                self.open_listing_dialog(self.listing_target(first, Some(5)), Action::Create);
            }
            5 => {
                assert_eq!(self.listing().len(), 2);
                assert!(!self.decompiled().is_empty());
                self.open_listing_dialog(Target::function(first), Action::Body);
            }
            7 => {
                assert_eq!(self.listing().len(), 4);
                assert_eq!(self.observed_owner(second), Some(first));
                self.open_listing_dialog(Target::function(first), Action::Remove);
            }
            9 => {
                assert!(self.view().is_none());
                assert!(self.manual_instruction(second).is_some());
                self.open_listing_dialog(self.listing_target(second, Some(6)), Action::Clear);
            }
            11 => {
                assert!(self.definitions.cleared(second).is_some());
                self.undo(ctx);
            }
            12 => {
                assert!(self.manual_instruction(second).is_some());
                self.undo(ctx);
            }
            13 => {
                assert_eq!(self.view().unwrap().address, first);
                assert_eq!(self.listing().len(), 4);
                self.open_listing_dialog(self.listing_target(data + 4, Some(8)), Action::String);
            }
            16 => {
                let Some((item, crate::listing_edits::data::Value::String(value))) =
                    self.manual_data.at(data + 4)
                else {
                    panic!("missing string")
                };
                assert_eq!(item.span.length(), 6);
                assert_eq!(value.text, "café");
                self.open_listing_dialog(self.listing_target(table, Some(40)), Action::Pointer);
            }
            19 => {
                assert_eq!(self.manual_data.incoming(entry).len(), 2);
                assert_eq!(self.pointer_destination(table + 24), None);
                self.follow_manual_pointer(table + 8, ctx);
            }
            20 => {
                assert_eq!(self.selected, Some(entry + 16));
                self.history_step(false, ctx);
            }
            21 => {
                assert_eq!(self.selected, Some(table));
                self.open_listing_dialog(self.listing_target(data + 64, Some(12)), Action::Array);
            }
            23 => {
                assert_eq!(self.types.store().memory_at(data + 64).unwrap().2, 12);
                self.undo(ctx);
            }
            24 => {
                assert!(self.types.store().memory_at(data + 64).is_none());
                self.redo(ctx);
            }
            25 => {
                assert_eq!(self.types.store().memory_at(data + 64).unwrap().2, 12);
                self.navigate(first, true, ctx);
            }
            26 => {
                assert!(self.view().is_some() && !self.decompiled().is_empty());
                assert!(!check.project.try_exists().unwrap());
                self.project_path = Some(check.project.clone());
                self.embed_binary = true;
                self.save_project(false, ctx);
            }
            27 => {
                assert!(!self.dirty());
                self.open_project(check.project.clone(), ctx);
            }
            28 => {
                assert!(self.saved_analysis && self.cached_graph);
                assert_eq!(self.manual_data.incoming(entry).len(), 2);
                assert_eq!(self.pointer_destination(table + 8), Some(entry + 16));
                assert_eq!(self.types.store().memory_at(data + 64).unwrap().2, 12);
                assert_eq!(self.observed_owner(second), Some(first));
                self.refresh_function(ctx);
            }
            29 => {
                assert!(!self.saved_analysis && !self.decompiled().is_empty());
                assert_eq!(self.listing().len(), 4);
                let (byte, pc) = self
                    .semantic
                    .mappings
                    .iter()
                    .find_map(|m| {
                        m.addresses
                            .iter()
                            .find(|&&pc| self.listing().contains(pc))
                            .map(|&pc| (m.start, pc))
                    })
                    .expect("manual function has a mapped instruction");
                self.select_decompiled_byte(byte);
                assert!(self.semantic.addresses.contains(&pc));
                self.select_instruction(pc);
                assert!(
                    self.semantic
                        .ranges
                        .iter()
                        .any(|range| range.contains(&byte))
                );
                self.open_listing_dialog(Target::function(first), Action::Body);
                eprintln!("native listing check passed");
                return true;
            }
            _ => unreachable!(),
        }
        check.step += 1;
        false
    }
}
