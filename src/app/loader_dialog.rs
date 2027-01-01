//! Explicit image settings are scoped to the selected input. A normal Open
//! never reuses settings from the active tab or a cancelled dialog.
use super::*;
use crate::inspection::managed::{Handler, HandlerKind, Method, Operation, Runtime};
use crate::loader::{Loader, MAX_MAP_TEXT, RAW_TARGETS};

pub(super) const PROJECT_REQUIRED: &str = "Use Save project for this image. JSON annotations cannot identify the selected memory map or slice.";

#[derive(PartialEq, Eq, Clone, Copy)]
enum Mode {
    Managed,
    Firmware,
    Universal,
}

pub(super) struct Source {
    protection: BinaryProtection,
    sha256: String,
}

impl Source {
    pub(super) fn matches(&self, protection: &BinaryProtection, info: &BinaryInfo) -> bool {
        self.protection.same_source(protection) && self.sha256 == info.sha256
    }
}

#[derive(Default)]
pub(super) struct Selection {
    pub(super) loader: Loader,
    pub(super) source: Option<Source>,
}

pub(super) struct Dialog {
    mode: Mode,
    source: Option<Source>,
    inspection: Option<crate::inspection::Report>,
    error: Option<String>,
    index: usize,
    managed_rows: MethodRows,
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
            source: None,
            inspection: None,
            error: None,
            index: 0,
            managed_rows: MethodRows::default(),
            cpu: "x86-64",
            entry: "0x10000".into(),
            map: format!("code rom 0 0x10000 {:#x}", length.unwrap_or(0)),
        }
    }

    #[cfg(all(test, windows, target_arch = "x86_64"))]
    pub(in crate::app) fn configure_thumb_fixture(&mut self) {
        self.cpu = "armhf";
        self.entry = "0x8000".into();
        self.map = "thumb flash 0 0x8000 8\ndata ram 0 0x20000000 0 0x1000".into();
    }

    #[cfg(all(test, windows, target_arch = "x86_64"))]
    pub(in crate::app) fn fixture_index(&self) -> usize {
        self.index
    }

    fn inspect(path: PathBuf) -> Self {
        let result = worker_executable()
            .map_err(|e| e.to_string())
            .and_then(|executable| {
                crate::headless::inspect_retained(&path, &executable).map_err(|e| e.to_string())
            });
        let mut dialog = Self::new(path, result.as_ref().ok().map(|(r, _)| r.file_len));
        match result {
            Ok((report, protection)) => {
                dialog.source = Some(Source {
                    protection,
                    sha256: report.sha256.clone(),
                });
                dialog.mode = match &report.details {
                    crate::inspection::Details::Managed { .. } => Mode::Managed,
                    crate::inspection::Details::Universal { .. } => Mode::Universal,
                    crate::inspection::Details::Ordinary => Mode::Firmware,
                };
                dialog.inspection = Some(report);
            }
            Err(error) => dialog.error = Some(error),
        }
        dialog
    }

    /// A failed format inspection cannot authorize a raw map. An analyst
    /// can still select an arbitrary binary explicitly as firmware.
    fn raw_selected(path: PathBuf) -> Self {
        let result = BinaryProtection::open(&path).and_then(|protection| {
            let (length, sha256) = protection.selection_digest()?;
            Ok((length, Source { protection, sha256 }))
        });
        let mut dialog = Self::new(path, result.as_ref().ok().map(|(length, _)| *length));
        match result {
            Ok((_, source)) => dialog.source = Some(source),
            Err(error) => dialog.error = Some(error),
        }
        dialog
    }

    fn settings(&mut self, ui: &mut egui::Ui) -> Option<Result<Loader, String>> {
        if let Some(error) = &self.error {
            ui.colored_label(theme::WARNING, theme::display_label(&crop(error, 512)));
            return None;
        }
        if self.source.is_none() {
            ui.colored_label(
                theme::WARNING,
                "Select a verified input before opening an image.",
            );
            return None;
        }
        if let Some(report) = &self.inspection
            && let crate::inspection::Details::Managed { inventory } = &report.details
        {
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.mode, Mode::Managed, "Managed bytecode");
                ui.selectable_value(&mut self.mode, Mode::Firmware, "Raw firmware");
            });
            if self.mode == Mode::Managed {
                managed_methods(ui, inventory, &mut self.index, &mut self.managed_rows);
                return None;
            }
        } else if let Some(report) = &self.inspection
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
                return Some(report.slice(self.index));
            }
        } else {
            ui.strong("Raw firmware");
        }
        Some(self.raw(ui))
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

// An instruction occupies one row followed by one row per switch target.
// Index just the selected method. No formatting of off-screen case labels.
#[derive(Default)]
struct MethodRows {
    method_id: u32,
    ends: Vec<usize>,
}

fn is_switch(runtime: Runtime, op: &Operation) -> bool {
    matches!(
        (runtime, op.opcode),
        (Runtime::Jvm, 0xaa | 0xab) | (Runtime::Dotnet, 0x45)
    )
}

impl MethodRows {
    fn count(&mut self, runtime: Runtime, method: &Method) -> usize {
        if self.method_id != method.id {
            self.method_id = method.id;
            self.ends.clear();
            let mut end = 0;
            for op in &method.instructions {
                end += 1;
                if is_switch(runtime, op) {
                    end += op.targets.len();
                }
                self.ends.push(end);
            }
        }
        method.handlers.len() + self.ends.last().copied().unwrap_or_default()
    }

    fn operation(&self, row: usize) -> (usize, usize) {
        let index = self.ends.partition_point(|&end| end <= row);
        let start = if index == 0 { 0 } else { self.ends[index - 1] };
        (index, row - start)
    }
}

fn handler_line(h: &Handler) -> String {
    use std::fmt::Write;
    let kind = match h.kind {
        HandlerKind::Catch => "catch",
        HandlerKind::CatchAll => "catch all",
        HandlerKind::Filter => "filter",
        HandlerKind::Finally => "finally",
        HandlerKind::Fault => "fault",
    };
    let mut text = format!("try [{:04x}, {:04x})  {kind}", h.start, h.end);
    if let Some(token) = h.catch {
        let _ = write!(text, " {token:#x}");
    }
    if let Some(pc) = h.filter {
        let _ = write!(text, " {pc:04x}");
    }
    match h.handler_end {
        Some(end) => {
            let _ = write!(text, " → [{:04x}, {end:04x})", h.handler);
        }
        None => {
            let _ = write!(text, " → {:04x}", h.handler);
        }
    }
    text
}

fn operation_line(runtime: Runtime, op: &Operation, subrow: usize) -> String {
    use std::fmt::Write;
    if subrow != 0 {
        let i = subrow - 1;
        let target = op.targets[i];
        // JVM switch tables include their default first. CIL falls through.
        if runtime == Runtime::Jvm && i == 0 {
            return format!("       default → {target:04x}");
        }
        let key = op.keys[i - usize::from(runtime == Runtime::Jvm)];
        return format!("       case {key} → {target:04x}");
    }
    let mut line = format!("{:04x}   {}", op.offset, op.mnemonic);
    if let Some(value) = op.operand {
        if op.reference.is_empty() {
            let _ = write!(line, "  {value}");
        } else {
            let _ = write!(
                line,
                "  {value:#x}  {}",
                theme::display_label(&op.reference)
            );
        }
    }
    if let Some(extra) = op.extra {
        let _ = write!(line, ", {extra}");
    }
    if is_switch(runtime, op) {
        let _ = write!(line, "  ({} cases)", op.keys.len());
    } else if let Some(target) = op.targets.first() {
        let _ = write!(line, "  → {target:04x}");
    }
    line
}

fn managed_methods(
    ui: &mut egui::Ui,
    inventory: &crate::inspection::managed::Managed,
    selected: &mut usize,
    index: &mut MethodRows,
) {
    let runtime = match inventory.runtime {
        Runtime::Jvm => "JVM",
        Runtime::Dotnet => ".NET",
    };
    let module = theme::display_label(&inventory.module);
    let version = theme::display_label(&inventory.version);
    ui.add(
        egui::Label::new(format!(
            "{runtime} {version}   ·   {module}   ·   {} methods",
            inventory.methods.len()
        ))
        .truncate(),
    );
    ui.weak("Read-only inspection. References identify declarations. Runtime dispatch and decompilation are unavailable.");
    let row = theme::ROW_HEIGHT.max(ui.spacing().interact_size.y);
    let height = (ui.ctx().content_rect().height() - 300.).clamp(100., 430.);
    egui::ScrollArea::vertical()
        .id_salt("managed-methods")
        .max_height(height * 0.4)
        .show_rows(ui, row, inventory.methods.len(), |ui, rows| {
            for i in rows {
                let method = &inventory.methods[i];
                let label = theme::display_label(&format!(
                    "{:08x}   {}   {}",
                    method.id, method.name, method.signature
                ));
                if ui
                    .add_sized(
                        [ui.available_width(), row],
                        egui::Button::selectable(*selected == i, &label).truncate(),
                    )
                    .on_hover_text(&label)
                    .clicked()
                {
                    *selected = i;
                }
            }
        });
    let Some(method) = inventory.methods.get(*selected) else {
        return;
    };
    ui.separator();
    let Some(start) = method.file_offset else {
        ui.weak("Declaration without a bytecode body.");
        return;
    };
    ui.label(format!(
        "File {start:#x}   ·   {} bytes   ·   max stack {}   ·   {} handlers",
        method.length,
        method.max_stack,
        method.handlers.len()
    ));
    ui.weak("Offsets and branch destinations are relative to the start of this method.");
    egui::ScrollArea::vertical()
        .id_salt(("managed-code", method.id))
        .max_height(height * 0.6)
        .show_rows(
            ui,
            row,
            index.count(inventory.runtime, method),
            |ui, rows| {
                for i in rows {
                    if let Some(handler) = method.handlers.get(i) {
                        let line = handler_line(handler);
                        ui.add_sized(
                            [ui.available_width(), row],
                            egui::Label::new(egui::RichText::new(&line).monospace()).truncate(),
                        )
                        .on_hover_text(line);
                        continue;
                    }
                    let (op_index, subrow) = index.operation(i - method.handlers.len());
                    let op = &method.instructions[op_index];
                    let line = operation_line(inventory.runtime, op, subrow);
                    ui.add_sized(
                        [ui.available_width(), row],
                        egui::Label::new(egui::RichText::new(&line).monospace()).truncate(),
                    )
                    .on_hover_text(format!(
                        "File {:#x}, {} bytes\n{line}",
                        start + u64::from(op.offset),
                        op.length
                    ));
                }
            },
        );
}

impl DesktopApp {
    pub(super) fn sidecar_supported(&self) -> bool {
        self.info.as_ref().is_none_or(|i| i.loader.automatic())
    }

    pub(super) fn choose_loader_input(&mut self, context: &egui::Context) {
        self.choose_loader(context, Dialog::inspect);
    }

    fn choose_loader(&mut self, context: &egui::Context, select: fn(PathBuf) -> Dialog) {
        let sender = self.file_dialogs.sender();
        let initial_dir = self.dialog_directory();
        self.file_task(context, move || {
            let chosen = request_file(&sender, FileDialogKind::OpenBinary, initial_dir);
            FileEvent::LoaderChosen(chosen.map(|path| Box::new(select(path))))
        });
    }

    pub(super) fn show_loader_dialog(&mut self, context: &egui::Context) {
        let Some(mut dialog) = self.loader_dialog.take() else {
            return;
        };
        let mut open = None;
        let mut cancel = false;
        let mut choose_raw = false;
        let modal = egui::Modal::new(egui::Id::unique("mapped-image")).show(context, |ui| {
            ui.set_width((context.content_rect().width() - 64.).clamp(310., 590.));
            ui.heading("Open with loader");
            ui.weak(theme::display_label(&crop(
                &dialog.path.to_string_lossy(),
                512,
            )));
            ui.separator();
            let result = dialog.settings(ui);
            if let Some(Err(message)) = &result {
                ui.colored_label(theme::WARNING, message);
            }
            ui.separator();
            ui.horizontal(|ui| {
                if let Some(result) = result {
                    if ui
                        .add_enabled(result.is_ok(), egui::Button::new("Open image"))
                        .clicked()
                    {
                        open = result.ok();
                    }
                    cancel = ui.button("Cancel").clicked();
                } else {
                    if dialog.source.is_none() {
                        choose_raw = ui.button("Choose raw firmware…").clicked();
                    }
                    cancel = ui.button("Close").clicked();
                }
            });
        });
        if choose_raw {
            self.choose_loader(context, Dialog::raw_selected);
        } else if let Some(loader) = open {
            self.open_interpretation(
                dialog.path,
                false,
                Selection {
                    loader,
                    source: dialog.source,
                },
                context,
            );
        } else if !cancel && !modal.should_close() {
            self.loader_dialog = Some(dialog);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspected_choice_requires_both_the_retained_source_and_its_contents() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("flash.bin");
        let other = dir.path().join("copy.bin");
        std::fs::write(&path, b"firmware").unwrap();
        std::fs::copy(&path, &other).unwrap();
        let source = Source {
            protection: BinaryProtection::open(&path).unwrap(),
            sha256: crate::session::fingerprint(&path).unwrap(),
        };
        let opened = BinaryProtection::open(&path).unwrap();
        let mut app = crate::app::tests::keyboard_app();
        let info = app.info.as_mut().unwrap();
        info.sha256 = crate::session::fingerprint(&other).unwrap();
        assert!(source.matches(&opened, info));
        assert!(!source.matches(&BinaryProtection::open(&other).unwrap(), info));
        info.sha256 = "a".repeat(64);
        assert!(!source.matches(&opened, info));
    }

    #[test]
    fn failed_inspection_never_applies_an_edited_map_or_reuses_a_stale_tab() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("raw.bin");
        let copy = directory.path().join("other.bin");
        std::fs::write(&path, b"\xca\xfe\xba\xbe\x00\x00\x00\x3d").unwrap();
        std::fs::copy(&path, &copy).unwrap();
        let mut failed = Dialog::new(path.clone(), Some(8));
        failed.error = Some("Truncated class file".into());
        // The analyst can enter a valid map, but its bytes were never verified.
        let loader = Loader::raw(failed.cpu, &failed.entry, &failed.map).unwrap();
        let ctx = egui::Context::default();
        ctx.run_ui(Default::default(), |ui| {
            assert!(failed.settings(ui).is_none())
        })
        .textures_delta
        .clear();
        let mut app = crate::app::tests::keyboard_app();
        app.binary_path = Some(path.clone());
        app.project_path = None;
        app.open_interpretation(
            path.clone(),
            false,
            Selection {
                loader: loader.clone(),
                source: None,
            },
            &ctx,
        );
        assert!(app.opening.is_none());
        assert!(app.status.contains("verify"));

        let mut fresh = Dialog::raw_selected(path.clone());
        ctx.run_ui(Default::default(), |ui| {
            assert_eq!(fresh.settings(ui), Some(Ok(loader.clone())));
        })
        .textures_delta
        .clear();
        let choice = Selection {
            loader: loader.clone(),
            source: fresh.source,
        };
        let info = app.info.as_mut().unwrap();
        info.loader = loader;
        let hash = crate::session::fingerprint(&path).unwrap();
        info.sha256 = hash.clone();
        app.binary_protection = Some(BinaryProtection::open(&path).unwrap());
        assert!(app.open_interpretation_id(&path, false, &choice).is_some());
        app.info.as_mut().unwrap().sha256 = "b".repeat(64);
        assert!(app.open_interpretation_id(&path, false, &choice).is_none());
        app.info.as_mut().unwrap().sha256 = hash;
        app.binary_protection = Some(BinaryProtection::open(&copy).unwrap());
        assert!(app.open_interpretation_id(&path, false, &choice).is_none());
    }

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
