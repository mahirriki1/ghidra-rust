//! Accept a small drop without silently discarding the files after the first.
//! The remaining paths are explicit choices. Opening one automatically while
//! another program is being analyzed would interrupt the user's current work.
use super::*;

impl DesktopApp {
    pub(in crate::app) fn receive_dropped_programs(&mut self, ctx: &egui::Context) {
        let files = ctx.input_mut(|i| std::mem::take(&mut i.raw.dropped_files));
        let Some((first, remaining)) = files.split_first() else {
            return;
        };
        if self.program_switchable().is_err() {
            return;
        }
        if files.len() > MAX_PROGRAMS {
            self.status = format!("Drop up to {MAX_PROGRAMS} files at a time");
            return;
        }
        let first = first.path();
        if !remaining.is_empty() {
            if !self.workspace.dropped.is_empty() {
                self.status =
                    "Open or clear the pending files before dropping another group".into();
                return;
            }
            if self
                .open_program_id(first, is_project_path(first))
                .is_none()
                && let Err(reason) = self.can_open_program()
            {
                self.status = reason;
                return;
            }
            for file in remaining {
                let path = file.path();
                if path != first && !self.workspace.dropped.iter().any(|p| p == path) {
                    self.workspace.dropped.push(path.to_owned());
                }
            }
        }
        self.open_program(first.to_owned(), false, ctx);
    }

    pub(super) fn dropped_choices(&mut self, ui: &mut egui::Ui) {
        if self.workspace.dropped.is_empty() {
            return;
        }
        let mut open = None;
        let mut clear = false;
        let enabled = self.program_switchable();
        ui.horizontal_wrapped(|ui| {
            ui.weak("Open dropped files");
            for (i, path) in self.workspace.dropped.iter().enumerate() {
                let label = file_label(path, 32).unwrap_or_else(|| "(unnamed)".into());
                let available = enabled.clone().and_then(|_| {
                    if self.open_program_id(path, is_project_path(path)).is_some() {
                        Ok(())
                    } else {
                        self.can_open_program()
                    }
                });
                let button = ui.add_enabled(
                    available.is_ok(),
                    egui::Button::new(format!("{}  {label}", i + 1)),
                );
                if let Err(reason) = available {
                    button.on_disabled_hover_text(reason);
                } else if button
                    .on_hover_text(theme::display_label(&crop(&path.to_string_lossy(), 512)))
                    .clicked()
                {
                    open = Some(path.clone());
                }
            }
            clear = ui
                .add_enabled(enabled.is_ok(), egui::Button::new("Clear pending"))
                .clicked();
        });
        if clear {
            self.workspace.dropped.clear();
        } else if let Some(path) = open {
            self.open_program(path, false, ui.ctx());
        }
    }
}
