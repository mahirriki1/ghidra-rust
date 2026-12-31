//! Developer-only native check on the original listing_edits.S fixture.

use super::{Action, BuiltinId, DesktopApp, Target, egui};
use crate::app::Tab;
use crate::capture::ListingCheck;

impl DesktopApp {
    pub(in crate::app) fn capture_listing_check(
        &mut self,
        check: &mut ListingCheck,
        ctx: &egui::Context,
        busy: bool,
    ) -> bool {
        if busy {
            if check.step == 33
                && !check.located
                && let Some(path) = &check.external
            {
                check.located = self.file_dialogs.select_project_binary_for_capture(path);
            }
            return false;
        }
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
                assert!(
                    check
                        .external
                        .as_ref()
                        .is_none_or(|path| path.is_absolute())
                );
                self.open_data(first, 6, ctx);
            }
            1 => {
                assert_eq!(self.hex.focused_span(), Some((first, 6)));
                self.run_action(
                    crate::app::commands::Action::ListingDraft(Action::Disassemble),
                    ctx,
                );
            }
            2 | 4 | 6 | 10 | 12 | 14 | 19 | 20 | 22 | 23 | 27 => {
                let draft = self.listing_edit.draft.as_mut().expect("editor open");
                if matches!(check.step, 20 | 23) {
                    assert!(!draft.needs_preview(), "{}", draft.error);
                }
                if check.step == 14 {
                    draft.select_element(BuiltinId::UInt32);
                }
                if check.step == 27 {
                    draft.array_element = crate::type_store::TypeRef::Builtin(BuiltinId::UInt16);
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
                self.go_to(&format!("{:x}", second + 1), ctx).unwrap();
            }
            8 => {
                assert_eq!(self.tab, Tab::Hex);
                assert_eq!(self.hex.focused_span(), Some((second + 1, 1)));
                self.go_to(&format!("{second:x}"), ctx).unwrap();
            }
            9 => {
                assert_eq!(self.tab, Tab::Listing);
                assert_eq!(self.selected, Some(second));
                self.open_listing_dialog(Target::function(first), Action::Remove);
            }
            11 => {
                assert!(self.view().is_none());
                assert!(self.manual_instruction(second).is_some());
                self.open_listing_dialog(self.listing_target(second, Some(6)), Action::Clear);
            }
            13 => {
                assert!(self.definitions.cleared(second).is_some());
                self.open_listing_dialog(self.listing_target(second, Some(4)), Action::Data);
            }
            15 => {
                assert_eq!(self.types.store().memory_at(second).unwrap().2, 4);
                self.undo(ctx);
            }
            16 => {
                assert!(self.types.store().memory_at(second).is_none());
                assert!(self.definitions.cleared(second).is_some());
                self.undo(ctx);
            }
            17 => {
                assert!(self.manual_instruction(second).is_some());
                self.undo(ctx);
            }
            18 => {
                assert_eq!(self.view().unwrap().address, first);
                assert_eq!(self.listing().len(), 4);
                self.open_listing_dialog(self.listing_target(data + 4, Some(8)), Action::String);
            }
            21 => {
                let Some((item, crate::listing_edits::data::Value::String(value))) =
                    self.manual_data.at(data + 4)
                else {
                    panic!("missing string")
                };
                assert_eq!(item.span.length(), 6);
                assert_eq!(value.text, "café");
                self.open_listing_dialog(self.listing_target(table, Some(40)), Action::Pointer);
            }
            24 => {
                assert_eq!(self.manual_data.incoming(entry).len(), 2);
                assert_eq!(self.pointer_destination(table + 24), None);
                self.follow_manual_pointer(table + 8, ctx);
            }
            25 => {
                assert_eq!(self.selected, Some(entry + 16));
                self.history_step(false, ctx);
            }
            26 => {
                assert_eq!(self.selected, Some(table));
                self.open_listing_dialog(self.listing_target(data + 64, Some(12)), Action::Array);
            }
            28 => {
                assert_eq!(self.types.store().memory_at(data + 64).unwrap().2, 12);
                self.undo(ctx);
            }
            29 => {
                assert!(self.types.store().memory_at(data + 64).is_none());
                self.redo(ctx);
            }
            30 => {
                assert_eq!(self.types.store().memory_at(data + 64).unwrap().2, 12);
                self.navigate(first, true, ctx);
            }
            31 => {
                assert!(self.view().is_some() && !self.decompiled().is_empty());
                assert!(!check.project.try_exists().unwrap());
                self.project_path = Some(check.project.clone());
                self.embed_binary = check.external.is_none();
                self.save_project(false, ctx);
            }
            32 => {
                assert!(!self.dirty());
                self.open_project(check.project.clone(), ctx);
            }
            33 => {
                assert_eq!(check.located, check.external.is_some());
                assert_eq!(self.embed_binary, check.external.is_none());
                assert!(self.saved_analysis && self.cached_graph);
                assert_eq!(self.manual_data.incoming(entry).len(), 2);
                assert_eq!(self.pointer_destination(table + 8), Some(entry + 16));
                assert_eq!(self.types.store().memory_at(data + 64).unwrap().2, 12);
                assert_eq!(self.observed_owner(second), Some(first));
                self.refresh_function(ctx);
            }
            34 => {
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
                return true;
            }
            _ => unreachable!(),
        }
        check.step += 1;
        false
    }
}
