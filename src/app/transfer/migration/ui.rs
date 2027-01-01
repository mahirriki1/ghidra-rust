use super::*;

impl DesktopApp {
    fn migrate_task(
        &mut self,
        ctx: &egui::Context,
        job: impl FnOnce(&Target, &Version, &AtomicBool) -> Result<Option<Stage>, String>
        + Send
        + 'static,
    ) {
        let Some(binding) = Binding::capture(self, None) else {
            return;
        };
        let Some(info) = self.info.as_ref() else {
            return;
        };
        if !info.loader.automatic() || info.format == "Raw" {
            self.status = crate::app::transfer::MIGRATION_LOADER_ERROR.into();
            return;
        }
        let Some(protection) = self.binary_protection.clone() else {
            self.status = "Missing retained binary".into();
            return;
        };
        let t = Target::new(info);
        let stop = Arc::new(AtomicBool::new(false));
        self.migration_cancel = Some(stop.clone());
        self.file_task(ctx, move || {
            let mut result = job(&t, &binding.target, &stop).and_then(|stage| {
                if stage.is_some() {
                    protection.ensure_bound(&t.hash)?;
                    protection.verify_current_snapshot()?;
                }
                Ok(stage)
            });
            if stop.load(Ordering::Relaxed) {
                result = Err("Migration canceled".into());
            }
            FileEvent::Transfer(Box::new(Reply { binding, result }))
        });
    }
    pub(in crate::app) fn import_ghidra(&mut self, ctx: &egui::Context) {
        let sender = self.file_dialogs.sender();
        let initial_dir = self.dialog_directory();
        self.migrate_task(ctx, move |t, v, stop| {
            let Some(path) = request_file(&sender, FileDialogKind::OpenGhidraXml, initial_dir)
            else {
                return Ok(None);
            };
            let ext = path
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            Ok(Some(match ext.as_str() {
                "gpr" | "gzf" => Step::Consent(path, ext == "gzf").stage(v),
                _ => mapping::inspect(ghidra::read_xml(&path)?, t, v, stop)?,
            }))
        })
    }
    pub(in crate::app) fn migration_dialog(&mut self, ctx: &egui::Context) {
        if let Some(stop) = &self.migration_cancel {
            if self.file_job.is_none() {
                self.migration_cancel = None;
            } else if !self.command_dialog_active() {
                egui::Window::new("Reading migration data")
                    .resizable(false)
                    .show(ctx, |ui| {
                        if ui.button("Cancel migration").clicked() {
                            stop.store(true, Ordering::Relaxed)
                        }
                    });
            }
            return;
        }
        let Some(mut m) = self.migration.take() else {
            return;
        };
        if m.id != self.active_program_id() || m.generation != self.generation {
            return;
        }
        if !m.visible || self.navigation_commands_blocked() {
            if !self.navigation_commands_blocked() {
                egui::Window::new("Ghidra migration")
                    .default_pos(egui::pos2(24., 95.))
                    .resizable(false)
                    .show(ctx, |ui| {
                        m.visible = ui.button("Resume review…").clicked();
                    });
            }
            self.migration = Some(m);
            return;
        }
        let mut action = Action::Wait;
        let dialog = egui::Modal::new(egui::Id::unique("ghidra-migration")).show(ctx, |ui| {
            ui.set_width((ctx.content_rect().width() - 48.).clamp(220., 615.));
            ui.heading("Ghidra migration");
            egui::ScrollArea::vertical()
                .max_height((ctx.content_rect().height() - 150.).max(86.))
                .show(ui, |ui| {
                    action = m.step.show(self, ui, ctx);
                });
            ui.separator();
            if ui.button("Close migration").clicked() {
                action = Action::Close;
            }
        });
        if dialog.should_close() {
            return;
        }
        let selection = match action {
            Action::Run(selection) => selection,
            Action::Close => return,
            Action::Wait | Action::Hide => {
                m.visible = matches!(action, Action::Wait);
                self.migration = Some(m);
                return;
            }
        };
        let types = self.types.clone();
        self.migrate_task(ctx, move |target, v, stop| {
            let project = match m.step {
                Step::Consent(path, packed) => {
                    let project = bridge::Project::open(&path, packed, stop)?;
                    if !packed {
                        return Ok(Some(Step::Choose(project).stage(v)));
                    }
                    project
                }
                Step::Choose(project) => project,
                Step::Map(preview) => {
                    let mut plan = preview.build(target, stop)?;
                    if !plan.definitions.is_empty() {
                        plan.definitions.bind(&types);
                    }
                    return Ok(Some(Step::Review(Box::new(plan)).stage(v)));
                }
                Step::Review(mut plan) => {
                    plan.definitions.bind(&types);
                    return Ok(Some(Step::Review(plan).stage(v)));
                }
            };
            let path = project.convert(selection, stop)?;
            mapping::inspect(ghidra::read_xml(&path)?, target, v, stop).map(Some)
        });
    }
}

#[derive(Clone, Copy)]
enum Action {
    Wait,
    Run(Option<usize>),
    Hide,
    Close,
}

impl Step {
    fn show(&mut self, app: &mut DesktopApp, ui: &mut egui::Ui, ctx: &egui::Context) -> Action {
        match self {
            Self::Consent(path, _) => {
                ui.label(theme::display_label(&path.to_string_lossy()));
                ui.label("Close the source project first. Use only trusted programs and installations. Conversion starts a local JDK and Ghidra 12.2 on a disposable copy. This process is not sandboxed.");
                ui.label("Set GHIDRA_RUST_GHIDRA_HOME and JAVA_HOME before launch. The helper skips linked programs and project scripts.");
                if ui.button("Convert a private copy").clicked() {
                    return Action::Run(None);
                }
            }
            Self::Choose(project) => {
                ui.label("Select a program from the local repository");
                for (i, name) in project.names.iter().enumerate() {
                    if ui.button(theme::display_label(name)).clicked() {
                        return Action::Run(Some(i));
                    }
                }
            }
            Self::Map(p) => {
                ui.label(&p.input.origin);
                ui.label(if p.verified {
                    "Declared SHA-256 matches the open image"
                } else {
                    "Unverified XML · confirm the source and address mapping"
                });
                ui.label(format!(
                    "{} matching file ranges · signed hexadecimal shift",
                    p.anchors
                ));
                ui.add(egui::TextEdit::singleline(&mut p.delta).char_limit(19));
                ui.label("Only mapped destinations will be proposed. Regions and analyst references are metadata. Bytes, access rights and analysis are unchanged.");
                match mapping::offset(&p.delta) {
                    Ok(delta) => {
                        if let Some(base) = p.root.pc("IMAGE_BASE") {
                            ui.monospace(format!(
                                "Image base {base:#x} → {:#x}",
                                i128::from(base) + delta
                            ));
                        }
                        if ui.button("Prepare review").clicked() {
                            return Action::Run(None);
                        }
                    }
                    Err(e) => {
                        ui.label(e);
                    }
                }
            }
            Self::Review(plan) => return plan.show(app, ui, ctx),
        }
        Action::Wait
    }
}

impl Plan {
    fn show(&mut self, app: &mut DesktopApp, ui: &mut egui::Ui, ctx: &egui::Context) -> Action {
        if let Some(input) = &self.notes {
            ui.label(&input.origin);
            if ui.button("Review annotations and mappings").clicked()
                && let Some(binding) = Binding::capture(app, None)
            {
                app.review_annotations(binding, self.notes.take().unwrap());
                if self.catalog.is_none() && self.variables.is_empty() {
                    return Action::Close;
                }
                return Action::Hide;
            }
        }
        if let Some(c) = &self.catalog
            && ui
                .button(format!("Review {} type definitions…", c.store().len()))
                .clicked()
        {
            app.review_migration_types(self.catalog.take().unwrap(), ctx);
            return Action::Hide;
        }
        if !self.variables.is_empty() {
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                ui.label("Signatures and locals");
                let mut index = self.index + 1;
                ui.add(egui::DragValue::new(&mut index).range(1..=self.variables.len()));
                self.index = index - 1;
                ui.label(format!("of {}", self.variables.len()));
            });
            if !self.definitions.is_empty() && ui.button("Recheck project types").clicked() {
                return Action::Run(None);
            }
            match self.variables[self.index].show(app, ui, ctx, &self.definitions) {
                Ok(true) => return Action::Hide,
                Ok(false) => {}
                Err(e) => {
                    ui.label(theme::display_label(&crop(&e, 250)));
                }
            }
        }
        if self.variables.is_empty() && self.catalog.is_none() && self.notes.is_none() {
            ui.label("No more fields to review");
        }
        for (reason, n) in &self.skips {
            ui.label(format!("Skipped {n} · {}", theme::display_label(reason)));
        }
        Action::Wait
    }
}
