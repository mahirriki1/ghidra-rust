//! Project revisions and recording snapshots have different save operations.
//! A project save cannot acknowledge a debugger recording.
use super::*;

enum Decision {
    Save,
    Discard,
    Cancel,
}

impl DesktopApp {
    pub(in crate::app) fn recording_loss(&self, intent: &Intent) -> bool {
        if !matches!(intent, Intent::Close | Intent::Quit | Intent::InstallUpdate) {
            return false;
        }
        #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
        {
            self.live_debugger.unexported_recordings()
        }
        #[cfg(not(all(any(target_os = "linux", windows), target_arch = "x86_64")))]
        {
            false
        }
    }

    pub(in crate::app) fn needs_confirmation(&self, intent: &Intent) -> bool {
        ((self.dirty() || self.notes.has_drafts())
            && !matches!(intent, Intent::OpenDialog | Intent::OpenProjectDialog))
            || self.recording_loss(intent)
    }

    pub(in crate::app) fn unsaved_window(&mut self, context: &egui::Context) {
        let Some(intent) = &self.intent else {
            return;
        };
        let recordings = self.recording_loss(intent);
        let drafts = self.notes.has_drafts();
        let project = self.dirty() || (!recordings && !drafts);
        let mut choice = None;
        let modal = egui::Modal::new(egui::Id::unique("unsaved-annotations")).show(context, |ui| {
            if drafts {
                ui.heading("Unapplied annotation drafts");
                ui.label("Continuing discards drafts, even if you save the project. Cancel to review them in Annotations → Drafts.");
            }
            if recordings {
                ui.set_max_width((context.content_rect().width() - 60.).clamp(300., 520.));
                ui.heading("Unexported debugger recordings");
                if self.info.is_some() && !project {
                    ui.label(format!("Program {} ({})", self.workspace.active + 1, self.program_label()));
                }
                ui.label("Cancel to export recordings from the timeline. Project files do not include them.");
            }
            if project {
                ui.heading("Unsaved project changes");
                self.save_prompt(ui);
            }
            let (save, discard) = match (project, recordings) {
                (true, true) => ("Save project and discard recordings", "Discard both"),
                (false, true) => ("", "Discard recordings"),
                _ => ("Save and continue", "Discard changes"),
            };
            ui.horizontal_wrapped(|ui| {
                if project && ui.button(save).clicked() {
                    choice = Some(Decision::Save);
                }
                if ui.button(if drafts {"Discard drafts and unsaved changes"}else{discard}).clicked() {
                    choice = Some(Decision::Discard);
                }
                if ui.button("Cancel").clicked() {
                    choice = Some(Decision::Cancel);
                }
            });
        });
        if modal.should_close() {
            choice = Some(Decision::Cancel);
        }
        match choice {
            Some(Decision::Save) => {
                self.after_save = self.intent.take();
                self.save_project(false, context);
                if self.file_job.is_none() {
                    self.intent = self.after_save.take();
                }
            }
            Some(Decision::Discard) => {
                if let Some(intent) = self.intent.take() {
                    self.execute_intent(intent, context);
                }
            }
            Some(Decision::Cancel) => self.cancel_intent(),
            None => {}
        }
    }
}
