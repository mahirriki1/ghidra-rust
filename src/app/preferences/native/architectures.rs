//! The third and fourth tabs deliberately share an ELF base address across
//! two different ISAs. One uses the LP64D type ABI and the other uses all v9 records.
use super::*;
use crate::type_store::CategoryId;

#[derive(Debug, Clone, Copy)]
pub(super) enum Mixed {
    OpenRv,
    SelectRv,
    CheckRv,
    SaveRv,
    OpenTyped,
    CheckTyped,
    UndoTyped,
    RedoTyped,
    SaveTyped,
    ReturnRv,
    CloseRv,
    ReopenRv,
    CheckReopenedRv,
}

impl Mixed {
    pub(super) fn chooser(self) -> Result<(FileDialogKind, &'static str), String> {
        use FileDialogKind::*;
        match self {
            Self::OpenRv => Ok((OpenBinary, "rv64.elf")),
            Self::SaveRv => Ok((SaveProject, "rv64.grproj")),
            Self::OpenTyped => Ok((OpenProject, "typed.grproj")),
            Self::ReopenRv => Ok((OpenProject, "rv64.grproj")),
            _ => Err("Unexpected chooser in the mixed architecture workspace".into()),
        }
    }
}

impl Run {
    pub(super) fn mixed(&mut self, stage: Mixed, ctx: &egui::Context) -> Result<Step, String> {
        use Mixed::*;
        let next = match stage {
            OpenRv => SelectRv,
            SelectRv => {
                let info = self.app.info.as_ref().ok_or("Missing RV64 input")?;
                if info.architecture != crate::architecture::RV64
                    || !self.app.debug_info_supported()
                    || self.app.debug_path.is_some()
                    || !self.app.debug_state.is_empty()
                {
                    return Err(
                        "RV64 lost embedded DWARF support or inherited debug records".into(),
                    );
                }
                self.entry = info.entry + 22;
                if !info
                    .functions
                    .iter()
                    .any(|f| f.address == self.entry && f.name.ends_with("rv_increment"))
                    || self.app.can_unpin_decompiler()
                    || self.comment().is_some()
                {
                    return Err("RV64 loaded the wrong inventory or inherited edits".into());
                }
                self.app.navigate(self.entry, true, ctx);
                CheckRv
            }
            CheckRv => {
                if !self.entry_ready() {
                    return Ok(Step::Mixed(stage));
                }
                if self.app.type_action_available(false).is_err() || self.entry % 4 != 2 {
                    return Err("RV64 lost its type ABI or lost halfword alignment".into());
                }
                self.check_mapping_and_pin()?;
                self.edit("RV64 tab");
                self.app.embed_binary = true;
                self.tap(Key::S, Modifiers::CTRL);
                SaveRv
            }
            SaveRv => {
                if self.app.dirty() || self.app.project_path != Some(self.root.join("rv64.grproj"))
                {
                    return Err("RV64 keyboard save failed".into());
                }
                self.tap(Key::O, Modifiers::CTRL | Modifiers::SHIFT);
                OpenTyped
            }
            OpenTyped => CheckTyped,
            CheckTyped => {
                if self.app.program_switchable().is_err() || self.app.pending.is_some() {
                    return Ok(Step::Mixed(stage));
                }
                let info = self.app.info.as_ref().ok_or("Missing typed image")?;
                let target = info.entry + 48;
                if self.app.project_path != Some(self.root.join("typed.grproj"))
                    || info.architecture != "AArch64"
                    || self.app.can_open_program().is_ok()
                    || self
                        .app
                        .types
                        .store()
                        .find(CategoryId::ROOT, "TypedCount")
                        .is_none()
                    || self.app.types.store().memory_at(info.entry + 40).is_none()
                    || self.app.definitions.formats().len() != 1
                    || self.app.session.as_ref().is_none_or(|s| {
                        s.signatures.len() != 1
                            || s.signatures[0].function != target
                            || !s.annotations.is_empty()
                    })
                    || self.app.can_unpin_decompiler()
                    || self.app.can_undo_edit()
                {
                    return Err("The fourth program lost its v9 records or inherited an edit, undo step or pin".into());
                }
                self.app
                    .edit_annotation(
                        target,
                        Annotation {
                            comment: "TypedCount".into(),
                            ..Default::default()
                        },
                    )
                    .unwrap();
                self.tap(Key::Z, Modifiers::CTRL);
                UndoTyped
            }
            UndoTyped => {
                if self
                    .app
                    .session
                    .as_ref()
                    .is_none_or(|s| !s.annotations.is_empty())
                {
                    return Err("Undo in the fourth tab failed".into());
                }
                self.tap(Key::Z, Modifiers::CTRL | Modifiers::SHIFT);
                RedoTyped
            }
            RedoTyped => {
                if self
                    .app
                    .session
                    .as_ref()
                    .is_none_or(|s| s.annotations.len() != 1)
                {
                    return Err("Redo in the fourth tab failed".into());
                }
                self.tap(Key::S, Modifiers::CTRL);
                SaveTyped
            }
            SaveTyped => {
                if self.app.dirty() {
                    return Err("Combined v9 save failed".into());
                }
                self.tap(Key::PageUp, Modifiers::CTRL);
                ReturnRv
            }
            ReturnRv => {
                if self.comment() != Some("RV64 tab")
                    || !self.app.can_unpin_decompiler()
                    || !self.app.definitions.formats().is_empty()
                    || self
                        .app
                        .session
                        .as_ref()
                        .is_none_or(|s| !s.signatures.is_empty())
                    || self
                        .app
                        .types
                        .store()
                        .find(CategoryId::ROOT, "TypedCount")
                        .is_some()
                {
                    return Err("Switching architectures mixed v9 records with RV64".into());
                }
                self.tap(Key::W, Modifiers::CTRL);
                CloseRv
            }
            CloseRv => {
                if self.app.project_path != Some(self.root.join("typed.grproj"))
                    || self.app.can_open_program().is_err()
                {
                    return Err("Closing RV64 did not release its tab".into());
                }
                self.tap(Key::O, Modifiers::CTRL | Modifiers::SHIFT);
                ReopenRv
            }
            ReopenRv => CheckReopenedRv,
            CheckReopenedRv => {
                if self.app.program_switchable().is_err() || self.app.pending.is_some() {
                    return Ok(Step::Mixed(stage));
                }
                if self.comment() != Some("RV64 tab")
                    || self.app.project_binary.is_none()
                    || self.app.project_path != Some(self.root.join("rv64.grproj"))
                    || self
                        .app
                        .info
                        .as_ref()
                        .is_none_or(|i| i.architecture != crate::architecture::RV64)
                    || self.app.can_unpin_decompiler()
                    || self.app.can_open_program().is_ok()
                {
                    return Err("RV64 failed to reopen in the available tab or carried a transient pin into the project".into());
                }
                return Ok(Step::Done);
            }
        };
        Ok(Step::Mixed(next))
    }
}
