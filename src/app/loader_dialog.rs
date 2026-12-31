//! Explicit image settings are scoped to the selected input. A normal Open
//! never reuses settings from the active tab or a cancelled dialog.
use super::*;
use crate::loader::{Loader, MAX_MAP_TEXT, RAW_TARGETS};

pub(super) const PROJECT_REQUIRED: &str = "Use Save project for this image. JSON annotations cannot identify the selected memory map or slice.";

#[derive(PartialEq, Eq, Clone, Copy)]
enum Mode {
    Firmware,
    Universal,
}

pub(super) struct Dialog {
    mode: Mode,
    inspection: Option<crate::inspection::Report>,
    error: Option<String>,
    index: usize,
    path: PathBuf,
    cpu: &'static str,
    entry: String,
    map: String,
}

impl Dialog {
    pub(super) fn new(path: PathBuf, length: Option<u64>) -> Self {
        Self {
            path,
            mode: Mode::Firmware,
            inspection: None,
            error: None,
            index: 0,
            cpu: "x86-64",
            entry: "0x10000".into(),
            map: format!("code rom 0 0x10000 {:#x}", length.unwrap_or(0)),
        }
    }

    fn inspect(path: PathBuf) -> Self {
        let result = worker_executable()
            .map_err(|e| e.to_string())
            .and_then(|executable| {
                crate::headless::inspect(&path, &executable).map_err(|e| e.to_string())
            });
        let mut dialog = Self::new(path, result.as_ref().ok().map(|r| r.file_len));
        match result {
            Ok(report) => {
                if matches!(
                    &report.details,
                    crate::inspection::Details::Universal { .. }
                ) {
                    dialog.mode = Mode::Universal;
                }
                dialog.inspection = Some(report);
            }
            Err(error) => dialog.error = Some(error),
        }
        dialog
    }

    fn settings(&mut self, ui: &mut egui::Ui) -> Result<Loader, String> {
        if let Some(error) = &self.error {
            ui.colored_label(theme::WARNING, theme::display_label(&crop(error, 512)));
        }
        if let Some(report) = &self.inspection
            && let crate::inspection::Details::Universal { slices, .. } = &report.details
        {
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.mode, Mode::Universal, "Universal Mach-O");
                ui.selectable_value(&mut self.mode, Mode::Firmware, "Raw firmware");
            });
            if self.mode == Mode::Universal {
                ui.label("Choose a slice. Processor support is checked on open.");
                egui::ScrollArea::vertical()
                    .max_height(220.)
                    .show(ui, |ui| {
                        for (i, slice) in slices.iter().enumerate() {
                            ui.radio_value(
                                &mut self.index,
                                i,
                                format!(
                                    "#{i}   {}    subtype {:#x}    offset {:#x}    {} bytes",
                                    slice.label(),
                                    slice.subtype,
                                    slice.offset,
                                    slice.size
                                ),
                            );
                        }
                    });
                return report.slice(self.index);
            }
        } else {
            ui.strong("Raw firmware");
        }
        self.raw(ui)
    }

    fn raw(&mut self, ui: &mut egui::Ui) -> Result<Loader, String> {
        ui.horizontal(|ui| {
            ui.label("Processor");
            egui::ComboBox::from_id_salt("firmware-processor")
                .selected_text(self.cpu)
                .show_ui(ui, |ui| {
                    for &cpu in RAW_TARGETS {
                        ui.selectable_value(&mut self.cpu, cpu, cpu);
                    }
                });
            ui.label("Entry");
            ui.add(
                egui::TextEdit::singleline(&mut self.entry)
                    .char_limit(32)
                    .desired_width(175.),
            );
        });
        ui.weak("ELF compiler conventions. Use the even address for a Thumb entry.");
        ui.separator();
        ui.strong("Memory regions");
        ui.monospace("kind  name  file-offset  address  file-size  [memory-size]");
        ui.add(
            egui::TextEdit::multiline(&mut self.map)
                .font(egui::TextStyle::Monospace)
                .char_limit(MAX_MAP_TEXT)
                .desired_width(f32::INFINITY)
                .desired_rows(5),
        );
        ui.label("One row per region in address order. Use code, arm, thumb or data. Extra data bytes are zero-filled.");
        ui.weak("Example RAM region");
        ui.monospace("data ram 0 0x20000000 0 0x1000");
        Loader::raw(self.cpu, &self.entry, &self.map)
    }
}

impl DesktopApp {
    pub(super) fn sidecar_supported(&self) -> bool {
        self.info.as_ref().is_none_or(|i| i.loader.automatic())
    }

    pub(super) fn choose_loader_input(&mut self, context: &egui::Context) {
        let sender = self.file_dialogs.sender();
        let initial_dir = self.dialog_directory();
        self.file_task(context, move || {
            let chosen = request_file(&sender, FileDialogKind::OpenBinary, initial_dir);
            FileEvent::LoaderChosen(chosen.map(|path| Box::new(Dialog::inspect(path))))
        });
    }

    pub(super) fn show_loader_dialog(&mut self, context: &egui::Context) {
        let Some(mut dialog) = self.loader_dialog.take() else {
            return;
        };
        let mut open = None;
        let mut cancel = false;
        let modal = egui::Modal::new(egui::Id::unique("mapped-image")).show(context, |ui| {
            ui.set_width((context.content_rect().width() - 64.).clamp(310., 590.));
            ui.heading("Open with loader");
            ui.weak(theme::display_label(&crop(
                &dialog.path.to_string_lossy(),
                512,
            )));
            ui.separator();
            let result = dialog.settings(ui);
            if let Err(message) = &result {
                ui.colored_label(theme::WARNING, message);
            }
            ui.separator();
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(result.is_ok(), egui::Button::new("Open image"))
                    .clicked()
                {
                    open = result.ok();
                }
                cancel = ui.button("Cancel").clicked();
            });
        });
        if let Some(loader) = open {
            self.open_interpretation(dialog.path, false, loader, context);
        } else if !cancel && !modal.should_close() {
            self.loader_dialog = Some(dialog);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_settings_are_modal_and_hash_only_sidecars_cannot_cross_maps() {
        let mut app = crate::app::tests::keyboard_app();
        let ctx = egui::Context::default();
        app.loader_dialog = Some(Dialog::new("rom.bin".into(), Some(16)));
        assert!(app.navigation_commands_blocked());
        app.loader_dialog = None;
        assert!(app.sidecar_supported());
        app.info.as_mut().unwrap().loader =
            Loader::raw("x86-64", "0x1000", "code rom 0 0x1000 16").unwrap();
        app.load_annotations(&ctx);
        assert!(app.file_job.is_none());
        assert_eq!(app.status, PROJECT_REQUIRED);
        app.status.clear();
        app.save_annotations(&ctx);
        assert!(app.file_job.is_none());
        assert_eq!(app.status, PROJECT_REQUIRED);
    }
}
