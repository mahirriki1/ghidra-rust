//! Autosave is per program. A single background file job writes an ordinary
//! project, retaining the primary project, annotation and binary guards.
//! The copy omits derived analysis and never acknowledges a manual save.
use super::*;
use crate::save_guards::{FileStamp, Guards};
use std::{fs, time::SystemTime};

const MAX_COPIES: usize = 64;

mod preparation;
pub(super) use preparation::{Preparation, Trigger};

#[derive(Clone, Copy, Default)]
struct Options {
    minutes: u8,
    embed: bool,
}

#[derive(Clone)]
struct CopyFile {
    path: PathBuf,
    stamp: FileStamp,
    revision: u64,
    embedded: bool,
}

/// Keep the chosen file pinned while the recovered program is open. A
/// later rename must neither strand unsaved edits nor unprotect the inode.
#[derive(Clone)]
pub(in crate::app) struct Source {
    pub(in crate::app) path: PathBuf,
    file: BinaryProtection,
    stamp: FileStamp,
}

impl Source {
    fn open(path: PathBuf) -> Result<Box<Self>, String> {
        let handle = crate::session::open_regular_file(&path, u64::MAX)?;
        let stamp = FileStamp::from_file(&handle)?;
        let resolved = fs::canonicalize(&path).map_err(|e| e.to_string())?;
        let file = BinaryProtection::from_open_file(&resolved, handle)?;
        let source = Box::new(Self { path, file, stamp });
        source.check(&source.path)?;
        Ok(source)
    }

    pub(in crate::app) fn check(&self, selected: &Path) -> Result<(), String> {
        if self.path != selected || FileStamp::read(selected)? != self.stamp {
            return Err("The selected recovery copy changed. Choose the file again.".into());
        }
        Ok(())
    }
}

#[derive(Default)]
pub(in crate::app) struct Recovery {
    options: Options,
    draft: Option<Options>,
    next: Option<Instant>,
    latest: Option<CopyFile>,
    error: Option<String>,
    pub(in crate::app) opening: Option<Box<Source>>,
    pub(in crate::app) source: Option<Box<Source>>,
}

pub(in crate::app) struct Reply {
    program: u64,
    generation: u64,
    result: Result<CopyFile, String>,
}

impl Recovery {
    pub(in crate::app) fn begin_program(&mut self, loaded: Option<&Path>) {
        let source = self
            .opening
            .take()
            .filter(|source| loaded == Some(source.path.as_path()));
        *self = Self {
            source,
            ..Default::default()
        };
    }

    pub(super) fn protect_source(&self, guards: &mut Capture) {
        if let Some(source) = &self.source {
            guards.binary(Some(&source.file), None);
        }
    }

    pub(super) fn finish_open_attempt(&mut self) {
        // The marker belongs to just one chooser/worker transaction. A
        // later ordinary open of the same path must remain a normal project.
        self.opening = None;
    }

    pub(in crate::app) fn editing(&self) -> bool {
        self.draft.is_some()
    }

    #[cfg(all(test, windows, target_arch = "x86_64"))]
    pub(in crate::app) fn expire_fixture_interval(&mut self) -> Result<(), String> {
        if self.next.is_none() || self.options.minutes != 1 || !self.options.embed {
            return Err("Autosave settings did not persist".into());
        }
        self.next = Some(Instant::now());
        Ok(())
    }

    #[cfg(all(test, windows, target_arch = "x86_64"))]
    pub(in crate::app) fn fixture_copy(&self) -> Result<Option<PathBuf>, String> {
        if let Some(error) = &self.error {
            return Err(error.clone());
        }
        Ok(self.latest.as_ref().map(|file| file.path.clone()))
    }

    fn schedule(&mut self, now: Instant) {
        self.next = (self.options.minutes > 0)
            .then(|| now + Duration::from_secs(60 * u64::from(self.options.minutes)));
    }
}

fn recovery_root(path: &Path) -> Result<PathBuf, String> {
    #[cfg(windows)]
    crate::windows::validate_local_path(path).map_err(|e| e.to_string())?;
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .map_err(|e| format!("Cannot create recovery directory: {e}"))?;
    existing_directory(path)
}

fn existing_directory(path: &Path) -> Result<PathBuf, String> {
    #[cfg(windows)]
    crate::windows::validate_local_path(path).map_err(|e| e.to_string())?;
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err("Recovery directory must be a real local directory".into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err("Recovery directory cannot be a reparse point".into());
        }
    }
    let path = fs::canonicalize(path).map_err(|e| e.to_string())?;
    #[cfg(windows)]
    crate::windows::validate_local_path(&path).map_err(|e| e.to_string())?;
    Ok(path)
}

fn save(
    directory: &Path,
    previous: Option<CopyFile>,
    mut guards: Guards,
    data: ProjectData,
    protection: BinaryProtection,
    revision: u64,
    embedded: bool,
) -> Result<CopyFile, String> {
    let root = recovery_root(directory)?;
    let (path, stamp) = if let Some(old) = previous {
        if old.path.parent() != Some(root.as_path()) {
            return Err("Recovery directory changed. Create a fresh copy.".into());
        }
        (old.path, Some(old.stamp))
    } else {
        let count = fs::read_dir(&root)
            .map_err(|e| e.to_string())?
            .take(MAX_COPIES)
            .count();
        if count == MAX_COPIES {
            return Err("Recovery folder is full. Move older copies before continuing.".into());
        }
        let when = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_nanos();
        let digest: String = data
            .info
            .sha256
            .chars()
            .filter(char::is_ascii_hexdigit)
            .take(12)
            .collect();
        let name = format!("autosave-{digest}-{when}-{}.grproj", std::process::id());
        (root.join(name), None)
    };
    // This guard is checked before allocating the SQLite temporary file
    // and again immediately before publishing the verified snapshot.
    guards.require_destination(path.clone(), stamp);
    data.save_with_guards(&path, &protection, embedded, &guards)?;
    let stamp = guards.published_stamp(&path)?;
    Ok(CopyFile {
        path,
        stamp,
        revision,
        embedded,
    })
}

impl DesktopApp {
    pub(in crate::app) fn open_recovery_dialog(&mut self) {
        let mut options = self.recovery.options;
        if self.project_binary.is_some() && self.recovery.latest.is_none() && options.minutes == 0 {
            options.embed = true;
        }
        self.recovery.draft = Some(options);
    }

    pub(in crate::app) fn recovery_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut options) = self.recovery.draft.take() else {
            return;
        };
        let mut apply = false;
        let mut now = false;
        let mut recover = false;
        let mut fresh = false;
        let mut cancel = false;
        let dir = self.preferences.recovery_directory();
        let pending = self.manual_recovery();
        let can_save = self.session.is_some()
            && self.binary_protection.is_some()
            && dir.is_ok()
            && pending.is_none();
        let modal = egui::Modal::new(egui::Id::unique("project-recovery")).show(ctx, |ui| {
            ui.set_width((ctx.content_rect().width() - 48.).clamp(210., 480.));
            ui.heading("Autosave and recovery");
            // A long project name or an error must never displace the footer.
            ScrollArea::vertical()
                .id_salt("recovery-details")
                .max_height((ctx.content_rect().height() - 165.).max(48.))
                .show(ui, |ui| {
                    if pending.is_some() {
                        ui.label("Preparing a recovery copy. Close this dialog to continue.");
                    }
                    if self.info.is_some() && dir.is_ok() {
                        self.recovery_options(ui, &mut options);
                    }
                    match &dir {
                        Ok(path) => ui.weak(format!("Recovery folder · {}", path.display())),
                        Err(error) => ui.colored_label(theme::WARNING, format!(
                            "{error}. Autosave is unavailable. Choose a recovery project manually."
                        )),
                    };
                });
            if self.info.is_some() && dir.is_ok() {
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    apply = ui
                        .add_enabled(can_save, egui::Button::new("Apply"))
                        .clicked();
                    now = ui
                        .add_enabled(can_save, egui::Button::new("Save copy now"))
                        .clicked();
                    if self.recovery.error.is_some() && self.recovery.latest.is_some() {
                        fresh = ui
                            .add_enabled(can_save, egui::Button::new("Create fresh copy"))
                            .clicked();
                    }
                });
            }
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                recover = ui
                    .add_enabled(
                        self.can_open_program().is_ok(),
                        egui::Button::new("Recover a copy…"),
                    )
                    .on_hover_text("Open as an unsaved project")
                    .clicked();
                cancel = ui.button("Close").clicked();
            });
        });
        if cancel || modal.should_close() {
            return;
        }
        if recover {
            let sender = self.file_dialogs.sender();
            self.file_task(ctx, move || {
                // The folder is only a chooser hint. Reading never creates
                // a directory and the selected file always gets its own guard.
                let start = dir.and_then(|path| existing_directory(&path)).ok();
                FileEvent::Recover(
                    request_file(&sender, FileDialogKind::OpenProject, start)
                        .map(Source::open)
                        .transpose(),
                )
            });
        } else if apply || now || fresh {
            self.recovery.options = options;
            self.recovery.schedule(Instant::now());
            if now || fresh {
                self.capture_recovery(self.workspace.active, Trigger::Manual { fresh }, ctx);
            } else {
                self.status = if options.minutes == 0 {
                    "Autosave disabled".into()
                } else {
                    format!("Recovery copies enabled every {} min", options.minutes)
                };
                ctx.request_repaint();
            }
        } else {
            self.recovery.draft = Some(options);
        }
    }

    fn recovery_options(&self, ui: &mut egui::Ui, options: &mut Options) {
        ui.label(format!("This session · {}", self.program_label()));
        ui.horizontal_wrapped(|ui| {
            for (minutes, label) in [(0, "Off"), (1, "1 min"), (5, "5 min"), (15, "15 min")] {
                ui.selectable_value(&mut options.minutes, minutes, label);
            }
        });
        ui.checkbox(&mut options.embed, "Include binary in recovery copy");
        ui.weak(if options.embed {
            "Stores a local copy of the analyzed bytes, including any sensitive data."
        } else {
            "You must select the matching original binary when recovering."
        });
        ui.label("Copies preserve applied annotations, types, signatures and listing edits. Cached analysis and unsaved drafts are excluded.");
        ui.weak("One copy per program is replaced while open and retained after exit. The project still needs a manual save.");
        if let Some(latest) = &self.recovery.latest {
            let state = if latest.revision == self.revision {
                "Current edits"
            } else {
                "Older edits"
            };
            let kind = if latest.embedded {
                "embedded"
            } else {
                "external"
            };
            ui.label(format!("{state} · {kind}"));
            ui.add(egui::Label::new(latest.path.to_string_lossy()).wrap());
        }
        if let Some(error) = &self.recovery.error {
            ui.colored_label(theme::WARNING, error);
        }
    }

    pub(in crate::app) fn recover_selected(
        &mut self,
        result: Result<Option<Box<Source>>, String>,
        ctx: &egui::Context,
    ) {
        match result {
            Ok(Some(source)) => {
                if self.open_program_id(&source.path, true).is_some() {
                    self.status = "This project is already open.".into();
                    return;
                }
                self.open_program_source(
                    source.path.clone(),
                    true,
                    Default::default(),
                    Some(source),
                    ctx,
                );
            }
            Ok(None) => {}
            Err(error) => self.status = error,
        }
    }

    // Only applied edits trigger an automatic copy. A new analysis result
    // never forces another hash or another embedded-image write.
    fn recovery_due(&self) -> Option<Instant> {
        let next = self.recovery.next?;
        if self.revision == self.saved_revision
            || self.info.is_none()
            || self.recovery.latest.as_ref().is_some_and(|copy| {
                copy.revision == self.revision && copy.embedded == self.recovery.options.embed
            })
        {
            return None;
        }
        Some(next)
    }

    pub(in crate::app) fn pump_recovery(&mut self, ctx: &egui::Context) {
        let due = std::iter::once((self.workspace.active, self.recovery_due()))
            .chain(
                self.workspace
                    .parked
                    .iter()
                    .map(|p| (p.id, p.program.recovery_due())),
            )
            .filter_map(|(id, when)| when.map(|when| (when, id)))
            .min();
        let now = Instant::now();
        let (delay, id, trigger) = if let Some((id, trigger)) = self.manual_recovery() {
            (Duration::ZERO, id, trigger)
        } else if let Some((when, id)) = due {
            (when.saturating_duration_since(now), id, Trigger::Timed)
        } else {
            self.workspace.recovery_capture = None;
            return;
        };
        if !delay.is_zero() {
            self.workspace.recovery_capture = None;
            ctx.request_repaint_after(delay);
        } else if self.workspace.reviewing_quit
            || self.program_switchable().is_err()
            || self.quit_confirmed
            || trigger == Trigger::Timed
                && ctx.input(|i| i.pointer.any_down() || !i.events.is_empty())
        {
            ctx.request_repaint_after(Duration::from_secs(1));
        } else {
            self.capture_recovery(id, trigger, ctx);
        }
    }

    fn start_recovery(&mut self, id: u64, fresh: bool, info: BinaryInfo, ctx: &egui::Context) {
        let Some(program) = self.program_by_id(id) else {
            return;
        };
        let generation = program.generation;
        let revision = program.revision;
        let Some(protection) = program.binary_protection.clone() else {
            self.finish_recovery(Reply {
                program: id,
                generation,
                result: Err("Cannot verify the original binary".into()),
            });
            return;
        };
        let data = match program.recovery_data(info) {
            Ok(data) => data,
            Err(error) => {
                self.finish_recovery(Reply {
                    program: id,
                    generation,
                    result: Err(error),
                });
                return;
            }
        };
        let embedded = program.recovery.options.embed;
        let previous = if fresh {
            None
        } else {
            program.recovery.latest.clone()
        };
        let directory = self.preferences.recovery_directory();
        let mut capture = self.other_tab_guards();
        capture.binary(self.binary_protection.as_ref(), self.info.as_ref());
        capture.path(self.session_path.as_ref());
        capture.path(self.project_path.as_ref());
        if self.file_job.is_some() {
            self.status = FILE_BUSY.into();
            return;
        }
        self.workspace.recovery_job = Some((id, generation));
        self.file_task(ctx, move || {
            let result = directory.and_then(|dir| {
                save(
                    &dir,
                    previous,
                    capture.resolve()?,
                    data,
                    protection,
                    revision,
                    embedded,
                )
            });
            FileEvent::RecoverySaved(Reply {
                program: id,
                generation,
                result,
            })
        });
    }

    /// A lost file thread has no Reply. Treat it like any other save
    /// failure so the still-due timer cannot relaunch it on every frame.
    pub(in crate::app) fn interrupt_recovery(&mut self, error: &str) -> bool {
        let Some((program, generation)) = self.workspace.recovery_job.take() else {
            return false;
        };
        self.finish_recovery(Reply {
            program,
            generation,
            result: Err(error.into()),
        });
        true
    }

    fn recovery_data(&self, info: BinaryInfo) -> Result<ProjectData, String> {
        Ok(ProjectData {
            session: self
                .session
                .as_ref()
                .ok_or("No open session")?
                .bounded_copy()?,
            info,
            definitions: self.definitions.clone(),
            types: self.types.clone(),
            debug_source: self.debug_source.clone(),
            debug_state: self.debug_state.clone(),
            use_debug_info: self.use_debug_info,
            debug_skip: self.debug_skip.clone(),
            selected_address: self.project_selection(),
            view: None,
            decompiled: None,
            mappings: Vec::new(),
            semantics: SemanticInfo::default(),
            strings: Vec::new(),
            strings_truncated: false,
            crypto: Vec::new(),
            crypto_truncated: false,
            discovery: None,
            function_results: Vec::new(),
        })
    }

    pub(in crate::app) fn finish_recovery(&mut self, reply: Reply) {
        if self.workspace.recovery_job == Some((reply.program, reply.generation)) {
            self.workspace.recovery_job = None;
        }
        let app = if reply.program == self.workspace.active {
            &mut *self
        } else if let Some(p) = self
            .workspace
            .parked
            .iter_mut()
            .find(|p| p.id == reply.program)
        {
            &mut p.program
        } else {
            return;
        };
        if app.generation != reply.generation {
            return;
        }
        let name = app.program_label();
        let status = match reply.result {
            Ok(copy) => {
                let state = if app.revision == copy.revision {
                    "Recovery copy saved"
                } else {
                    "Recovery copy saved for an earlier revision"
                };
                app.recovery.latest = Some(copy);
                app.recovery.error = None;
                app.recovery.schedule(Instant::now());
                format!("{state} · {name}")
            }
            Err(error) => {
                app.recovery.options.minutes = 0;
                app.recovery.next = None;
                let message = format!("Autosave stopped for {name}: {error}");
                app.recovery.error = Some(message.clone());
                message
            }
        };
        self.status = status;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(app: &DesktopApp) -> ProjectData {
        app.recovery_data(app.info.clone().unwrap()).unwrap()
    }

    fn fixture(dir: &Path) -> DesktopApp {
        let mut app = crate::app::tests::keyboard_app();
        let binary = dir.join("source.bin");
        fs::write(&binary, [0u8; 256]).unwrap();
        let info = app.info.as_mut().unwrap();
        info.path = binary.to_string_lossy().into_owned();
        info.source_identity = FileIdentity::from_file(&fs::File::open(&binary).unwrap());
        info.sha256 = crate::session::fingerprint(&binary).unwrap();
        app.session = Some(Session::new(info.sha256.clone()));
        app.binary_protection = Some(
            BinaryProtection::open(&binary)
                .unwrap()
                .bind_snapshot(info)
                .unwrap(),
        );
        app.edit_annotation(
            0x1000,
            Annotation {
                plate_comment: "before edit".into(),
                ..Default::default()
            },
        )
        .unwrap();
        app
    }

    #[test]
    fn disconnected_autosave_stops_only_the_affected_timer() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = crate::app::tests::keyboard_app();
        let mut parked = fixture(dir.path());
        parked.recovery.options.minutes = 1;
        parked.recovery.next = Some(Instant::now());
        assert!(parked.recovery_due().is_some());
        app.workspace.recovery_job = Some((5, parked.generation));
        app.workspace.parked.push(Parked::new(5, parked));
        let (sender, receiver) = mpsc::sync_channel(1);
        app.file_job = Some(receiver);
        drop(sender);
        let ctx = egui::Context::default();
        app.poll_files(&ctx);
        for _ in 0..3 {
            app.pump_recovery(&ctx);
            assert!(app.file_job.is_none());
        }
        let program = app.program_by_id(5).unwrap();
        assert!(program.dirty());
        assert!(program.recovery_due().is_none());
        assert!(
            program
                .recovery
                .error
                .as_deref()
                .unwrap()
                .contains("stopped unexpectedly")
        );
        assert!(app.recovery.error.is_none());
        assert!(app.workspace.recovery_job.is_none());
    }

    #[test]
    fn interrupted_autosave_leaves_the_last_copy_and_primary_recoverable() {
        const CHILD: &str = "GHIDRA_RUST_TEST_INTERRUPTED_AUTOSAVE";
        const STOP: i32 = 75;
        if let Some(root) = std::env::var_os(CHILD) {
            let dir = tempfile::tempdir_in(root).unwrap();
            let mut app = fixture(dir.path());
            let root = dir.path().join("recovery");
            let primary = dir.path().join("primary.grproj");
            let protection = app.binary_protection.clone().unwrap();
            snapshot(&app).save(&primary, &protection, true).unwrap();
            let mut capture = Capture::default();
            capture.path(Some(&primary));
            let guards = capture.resolve().unwrap();
            app.edit_annotation(
                0x1000,
                Annotation {
                    comment: "published".into(),
                    ..Default::default()
                },
            )
            .unwrap();
            let copy = save(
                &root,
                None,
                Guards::default(),
                snapshot(&app),
                protection.clone(),
                app.revision,
                true,
            )
            .unwrap();
            fs::write(
                dir.path().join("copy-before"),
                fs::read(&copy.path).unwrap(),
            )
            .unwrap();
            fs::write(
                dir.path().join("primary-before"),
                fs::read(&primary).unwrap(),
            )
            .unwrap();
            app.edit_annotation(
                0x1000,
                Annotation {
                    comment: "unpublished".into(),
                    ..Default::default()
                },
            )
            .unwrap();
            crate::project::EXIT_AT_PUBLICATION.set(Some(STOP));
            save(
                &root,
                Some(copy),
                guards,
                snapshot(&app),
                protection,
                app.revision,
                true,
            )
            .unwrap();
            panic!("save did not reach publication");
        }
        let root = tempfile::tempdir().unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "app::workspace::recovery::tests::interrupted_autosave_leaves_the_last_copy_and_primary_recoverable", "--test-threads=1"])
            .env(CHILD, root.path()).status().unwrap();
        assert_eq!(status.code(), Some(STOP));
        let dir = fs::read_dir(root.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let primary = dir.join("primary.grproj");
        let copy = fs::read_dir(dir.join("recovery"))
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|ext| ext == "grproj"))
            .unwrap();
        let source = Source::open(copy.clone()).unwrap();
        source.check(&copy).unwrap();
        assert_eq!(
            fs::read(&copy).unwrap(),
            fs::read(dir.join("copy-before")).unwrap()
        );
        assert_eq!(
            fs::read(&primary).unwrap(),
            fs::read(dir.join("primary-before")).unwrap()
        );
        assert_eq!(fs::read(dir.join("source.bin")).unwrap(), [0; 256]);
        assert_eq!(
            ProjectData::load(&primary)
                .unwrap()
                .data
                .session
                .annotations[&0x1000]
                .plate_comment,
            "before edit"
        );
        let recovered = ProjectData::load(&copy).unwrap();
        assert_eq!(
            recovered.data.session.annotations[&0x1000].comment,
            "published"
        );
        assert_eq!(
            fs::read(recovered.binary.unwrap().path()).unwrap(),
            [0; 256]
        );
    }

    #[test]
    fn recovery_preserves_edits_in_both_modes_and_cannot_acknowledge_newer_changes() {
        for embedded in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let mut app = fixture(dir.path());
            let root = dir.path().join("recovery");
            app.recovery.options = Options {
                minutes: 1,
                embed: embedded,
            };
            let first = save(
                &root,
                None,
                Guards::default(),
                snapshot(&app),
                app.binary_protection.clone().unwrap(),
                app.revision,
                embedded,
            )
            .unwrap();
            let path = first.path.clone();
            app.edit_annotation(
                0x1000,
                Annotation {
                    post_comment: "newer edit".into(),
                    ..Default::default()
                },
            )
            .unwrap();
            app.finish_recovery(Reply {
                program: app.active_program_id(),
                generation: app.generation,
                result: Ok(first),
            });
            assert!(app.dirty() && app.recovery_due().is_some());
            assert!(app.project_path.is_none());
            let loaded = ProjectData::load(&path).unwrap();
            assert_eq!(loaded.binary.is_some(), embedded);
            assert_eq!(
                loaded.data.session.annotations[&0x1000].plate_comment,
                "before edit"
            );
            let second = save(
                &root,
                app.recovery.latest.clone(),
                Guards::default(),
                snapshot(&app),
                app.binary_protection.clone().unwrap(),
                app.revision,
                embedded,
            )
            .unwrap();
            assert_eq!(second.path, path);
            app.finish_recovery(Reply {
                program: app.active_program_id(),
                generation: app.generation,
                result: Ok(second),
            });
            assert!(app.dirty() && app.recovery_due().is_none());
            let loaded = ProjectData::load(&path).unwrap();
            assert_eq!(
                loaded.data.session.annotations[&0x1000].post_comment,
                "newer edit"
            );
            assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
            assert!(loaded.data.view.is_none() && loaded.data.function_results.is_empty());
            assert_eq!(fs::read(dir.path().join("source.bin")).unwrap(), [0; 256]);
        }
    }

    #[test]
    fn recovery_does_not_replace_an_alias_or_accept_a_reply_for_another_program() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = fixture(dir.path());
        let root = dir.path().join("recovery");
        let first = save(
            &root,
            None,
            Guards::default(),
            snapshot(&app),
            app.binary_protection.clone().unwrap(),
            app.revision,
            false,
        )
        .unwrap();
        let path = first.path.clone();
        fs::rename(&path, root.join("retained.grproj")).unwrap();
        fs::hard_link(dir.path().join("source.bin"), &path).unwrap();
        let result = save(
            &root,
            Some(first.clone()),
            Guards::default(),
            snapshot(&app),
            app.binary_protection.clone().unwrap(),
            app.revision,
            true,
        );
        assert!(result.is_err());
        assert_eq!(fs::read(&path).unwrap(), [0; 256]);
        app.finish_recovery(Reply {
            program: app.active_program_id(),
            generation: app.generation + 1,
            result: Ok(first.clone()),
        });
        assert!(app.recovery.latest.is_none());
        let parked = fixture(dir.path().join("recovery").as_path());
        let generation = parked.generation;
        app.workspace.parked.push(Parked::new(5, parked));
        app.finish_recovery(Reply {
            program: 5,
            generation,
            result: Ok(first),
        });
        assert!(app.recovery.latest.is_none());
        assert!(app.program_by_id(5).unwrap().recovery.latest.is_some());
    }

    #[test]
    fn canceled_recovery_cannot_convert_a_later_open_of_the_same_file() {
        let ctx = egui::Context::default();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("invalid.grproj");
        fs::write(&path, b"invalid").unwrap();
        let mut app = DesktopApp::empty(None);
        app.recover_selected(Ok(Some(Source::open(path.clone()).unwrap())), &ctx);
        assert_eq!(app.recovery.opening.as_ref().unwrap().path, path);
        let event = app
            .file_job
            .take()
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        app.apply_file_event(event, &ctx);
        app.settle_program_open(&ctx);
        assert!(app.recovery.opening.is_none());
        app.recovery.begin_program(Some(&path));
        assert!(app.recovery.source.is_none());
    }

    #[test]
    fn only_an_explicit_recovery_reopens_as_an_unsaved_copy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("one.grproj");
        fs::write(&path, b"chosen").unwrap();
        let mut recovery = Recovery {
            opening: Some(Source::open(path.clone()).unwrap()),
            ..Default::default()
        };
        recovery.begin_program(Some(Path::new("two.grproj")));
        assert!(recovery.source.is_none());
        recovery.opening = Some(Source::open(path.clone()).unwrap());
        recovery.begin_program(Some(&path));
        assert_eq!(recovery.source.as_ref().unwrap().path, path);
        recovery.begin_program(None);
        assert!(recovery.source.is_none());
    }

    #[test]
    fn moved_recovery_source_stays_protected_without_blocking_save_as() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let path = root.join("one.grproj");
        let moved = root.join("moved.grproj");
        let alias = root.join("alias.grproj");
        let mut app = fixture(&root);
        let data = snapshot(&app);
        let protection = app.binary_protection.as_ref().unwrap();
        data.save_with_guards(&path, protection, false, &Guards::default())
            .unwrap();
        app.recovery.opening = Some(Source::open(path.clone()).unwrap());
        app.recovery.begin_program(Some(&path));
        fs::rename(&path, &moved).unwrap();
        fs::hard_link(&moved, &alias).unwrap();
        let guards = app.other_tab_guards().resolve().unwrap();
        assert!(guards.check(&moved).is_err());
        assert!(guards.check(&alias).is_err());
        assert!(guards.check(&path).is_err());
        let new = root.join("saved.grproj");
        data.save_with_guards(&new, protection, false, &guards)
            .unwrap();
        let loaded = ProjectData::load(&new).unwrap();
        assert_eq!(
            loaded.data.session.annotations[&0x1000].plate_comment,
            "before edit"
        );
        fs::write(&path, b"replacement").unwrap();
        assert!(app.recovery.source.as_ref().unwrap().check(&path).is_err());
    }
}
