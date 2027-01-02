//! Integrate the history viewer with the desktop's one file job, retained
//! source guards and navigation history. Trace contents supply no paths.
use super::*;
use crate::debugger::{
    live_panel::timeline::{Binding, FileAction, FileResult, Program},
    trace::store,
};

impl DesktopApp {
    pub(super) fn trace_binding(&self) -> Binding {
        Binding {
            generation: self.generation,
            selection: self.selection_generation,
            revision: self.revision,
            session: self.live_debugger.session_epoch,
        }
    }

    pub(super) fn trace_actions(&mut self, ctx: &egui::Context) {
        let binding = self.trace_binding();
        let blocked = self.navigation_commands_blocked();
        let history = &mut self.live_debugger.history;
        history.tick(
            ctx,
            binding,
            Program {
                source: self.binary_protection.as_ref(),
                lease: self.project_binary.as_ref(),
                definitions: &self.definitions,
                types: &self.types,
            },
        );
        let action = history.file.take();
        let jump = history.jump.take();
        if blocked {
            return;
        }
        if let Some((owner, pc)) = jump
            && history.open
            && history.verified_for(binding.generation, self.definitions.digest())
        {
            self.navigate_to(owner, Some(pc), true, ctx);
            ctx.request_repaint();
            return;
        }
        let Some(action) = action else { return };
        let sender = self.file_dialogs.sender();
        let initial = self.dialog_directory();
        let other = self.other_tab_guards();
        let source = self.binary_protection.clone();
        let project = self.project_path.clone();
        let annotations = self.session_path.clone();
        // Export cannot replace *any* existing file. Keep only the original
        // pathname hint, without cloning entire section and function tables.
        let hint = self.info.as_ref().map(|info| PathBuf::from(&info.path));
        self.file_task(ctx, move || {
            let kind = match &action {
                FileAction::Open => FileDialogKind::OpenTrace,
                FileAction::Compare => FileDialogKind::CompareTrace,
                FileAction::Export { .. } => FileDialogKind::ExportTrace,
            };
            let result = request_file(&sender, kind, initial)
                .map(|path| match action {
                    FileAction::Open | FileAction::Compare => {
                        #[cfg(all(windows, target_arch = "x86_64"))]
                        let trace = store::load_with_executable(
                            &path,
                            &worker_executable().map_err(|e| e.to_string())?,
                        )?;
                        #[cfg(not(all(windows, target_arch = "x86_64")))]
                        let trace = store::load(&path)?;
                        Ok(FileResult::Opened {
                            trace: Arc::new(trace),
                            path,
                            compare: kind == FileDialogKind::CompareTrace,
                        })
                    }
                    FileAction::Export {
                        trace,
                        compressed,
                        mut guards,
                    } => {
                        if let Some(hint) = &hint {
                            crate::project::protect_original_path(&path, hint)?;
                        }
                        guards.extend(source);
                        for file in project.iter().chain(&annotations) {
                            guards.push(BinaryProtection::open(file)?);
                        }
                        store::save_with_guards(
                            &path,
                            &trace,
                            compressed,
                            &guards,
                            &other.resolve()?,
                        )?;
                        Ok(FileResult::Exported {
                            path,
                            snapshot: Arc::downgrade(&trace),
                        })
                    }
                })
                .transpose();
            FileEvent::Trace { binding, result }
        });
        ctx.request_repaint();
    }
}
