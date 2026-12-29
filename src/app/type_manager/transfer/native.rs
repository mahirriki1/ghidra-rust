//! Optional native regression scenario using the desktop's own asynchronous jobs.
use super::{super::Action, DebugSource, Job, Source};
use crate::{
    app::DesktopApp,
    capture::PdbCheck,
    type_store::{CategoryId, Kind, sources::SourceKind},
};
use eframe::egui;

impl DesktopApp {
    pub(in crate::app) fn capture_pdb_check(
        &mut self,
        check: &mut PdbCheck,
        ctx: &egui::Context,
        busy: bool,
    ) -> bool {
        if check.step == 1 && !check.submitted {
            check.submitted = self.file_dialogs.submit_pdb_for_capture(&check.pdb);
            return false;
        }
        if busy
            || self.type_manager.as_ref().is_some_and(|manager| {
                manager.checks.pending()
                    || manager.checks.applying
                    || manager.transfer.as_ref().is_some_and(|t| {
                        t.running.is_some() || t.waiting.is_some() || t.request.is_some()
                    })
            })
        {
            return false;
        }
        eprintln!("native debug import step {} - {}", check.step, self.status);
        match check.step {
            0 => {
                assert!(check.pdb.is_absolute());
                assert!(
                    check.project.is_absolute()
                        && check.project.extension().is_some_and(|ext| ext == "grproj")
                );
                assert!(!check.project.try_exists().unwrap());
                assert_eq!(self.info.as_ref().unwrap().format, "PE");
                assert!(self.debug_source.is_none() && self.debug_names.is_empty());
                self.choose_debug_info(ctx);
            }
            1 => {
                let source = self.debug_source.as_ref().expect("verified local MSVC PDB");
                assert!(source.pdb_age.is_some());
                check.digest.clone_from(&source.sha256);
                check.entry = self
                    .debug_names
                    .iter()
                    .find(|n| n.name == "plus_weight")
                    .expect("verified function name")
                    .entry;
                check.epoch = self.worker_epoch;
                self.navigate(check.entry, true, ctx);
            }
            2 => {
                assert_eq!(self.view().unwrap().address, check.entry);
                assert!(
                    self.decompiled().contains("quantity"),
                    "{}",
                    self.decompiled()
                );
                let (byte, pc) = self
                    .semantic
                    .mappings
                    .iter()
                    .find_map(|m| {
                        m.addresses
                            .iter()
                            .find(|&&pc| pc != check.entry && self.listing().contains(pc))
                            .map(|&pc| (m.start, pc))
                    })
                    .expect("mapped instruction");
                self.select_decompiled_byte(byte);
                assert!(self.semantic.addresses.contains(&pc));
                self.select_instruction(pc);
                assert!(!self.semantic.ranges.is_empty());
                check.pc = pc;
                self.begin_type_manager();
                let mut manager = self.type_manager.take().expect("Data Type Manager");
                manager.act(Action::Import, false);
                let state = manager.transfer.as_mut().unwrap();
                state.source = Source::Debug;
                state.request = Some(Job::Debug(DebugSource::Companion));
                self.start_type_transfer(&mut manager, ctx);
                self.type_manager = Some(manager);
            }
            3 => {
                assert!(self.types.store().is_empty());
                let manager = self.type_manager.as_mut().unwrap();
                let transfer = manager.transfer.as_mut().expect("fresh review");
                assert!(transfer.error.is_none(), "{:?}", transfer.error);
                assert!(transfer.review.is_some());
                transfer.capture_apply = true;
            }
            4 => {
                self.assert_capture_pdb_types(check);
                assert_eq!(self.worker_epoch, check.epoch);
                assert_eq!(self.selected, Some(check.pc));
                self.type_manager.as_mut().unwrap().act(Action::Undo, false);
            }
            5 => {
                assert!(self.types.store().is_empty());
                self.type_manager.as_mut().unwrap().act(Action::Redo, false);
            }
            6 => {
                self.assert_capture_pdb_types(check);
                self.type_manager = None;
                self.embed_binary = true;
                self.project_path = Some(check.project.clone());
                self.save_project(false, ctx);
            }
            7 => {
                assert!(!self.dirty(), "{}", self.status);
                self.open_project(check.project.clone(), ctx);
            }
            8 => {
                assert!(self.debug_source.is_none() && self.debug_names.is_empty());
                assert_eq!(self.view().unwrap().address, check.entry);
                assert_eq!(self.selected, Some(check.pc));
                self.assert_capture_pdb_types(check);
                assert!(!self.decompiled().contains("quantity"));
                self.begin_type_manager();
                eprintln!("native debug import check passed");
                return true;
            }
            _ => unreachable!(),
        }
        check.step += 1;
        false
    }

    fn assert_capture_pdb_types(&self, check: &PdbCheck) {
        let store = self.types.store();
        let packet = store.find(CategoryId::ROOT, "Packet").unwrap();
        assert!(
            matches!(&packet.kind, Kind::Struct(c) if c.size == 40 && c.fields[5].offset == 16)
        );
        assert!(store.find(CategoryId::ROOT, "Link").is_some());
        let source = &self.types.provenance(packet.id).unwrap().sources[0];
        assert_eq!(source.kind, SourceKind::Pdb);
        assert_eq!(source.sha256, check.digest);
    }
}
