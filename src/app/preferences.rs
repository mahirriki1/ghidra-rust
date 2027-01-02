//! Bounded desktop settings. Project data, file names and navigation do not
//! belong here. A failed or future-version read disables writes for this run.
use super::*;
use commands::{Bindings, Override};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{Read, Write},
};
use theme::syntax::{Appearance, AppearanceEditor, Themes};

#[cfg(all(test, windows, target_arch = "x86_64"))]
mod native;

const MAX_BYTES: u64 = 64 * 1024;
const VERSION: u16 = 2;
const MAX_SHORTCUTS: usize = commands::Action::COUNT;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    version: u16,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_SHORTCUTS>")]
    shortcuts: Vec<Override>,
    #[serde(default)]
    appearance: Option<Appearance>,
    #[serde(default, skip_serializing_if = "Themes::is_empty")]
    themes: Themes,
    #[serde(default)]
    layouts: docks::Layouts,
    #[serde(default)]
    extensions: extensions::Catalog,
}

#[derive(Clone, Default)]
pub(super) struct Snapshot {
    path: Option<PathBuf>,
    previous: Option<Vec<u8>>,
    bindings: Bindings,
    appearance: Appearance,
    themes: Themes,
    layouts: docks::Layouts,
    extensions: extensions::Catalog,
}

type Job = Result<Box<Snapshot>, String>;

pub(super) enum Change {
    Loaded,
    Appearance,
    Layouts,
    Shortcuts,
    Extensions,
}

pub(super) struct Preferences {
    current: Option<Box<Snapshot>>,
    editor: Option<AppearanceEditor>,
    apply_scale: bool,
    loading: Option<Receiver<Job>>,
}

impl Default for Preferences {
    fn default() -> Self {
        // Tests and benchmark instances start with isolated in-memory defaults.
        Self {
            current: Some(Box::default()),
            editor: None,
            apply_scale: false,
            loading: None,
        }
    }
}

impl Preferences {
    pub fn recovery_directory(&self) -> Result<PathBuf, String> {
        let parent = self
            .current
            .as_ref()
            .and_then(|s| s.path.as_ref())
            .and_then(|p| p.parent())
            .ok_or("Desktop settings directory is unavailable")?;
        Ok(parent.join("recovery"))
    }

    pub fn appearance(&self) -> Appearance {
        self.current
            .as_ref()
            .map(|s| s.appearance)
            .unwrap_or_default()
    }

    pub fn install_appearance(&mut self, ctx: &egui::Context) {
        let current = self.appearance();
        current.install(ctx);
        if std::mem::take(&mut self.apply_scale) {
            ctx.set_zoom_factor(f32::from(current.zoom) / 100.);
        }
    }

    pub fn edit_appearance(&mut self) {
        let themes = self
            .current
            .as_ref()
            .map(|s| s.themes.clone())
            .unwrap_or_default();
        self.editor = Some(AppearanceEditor::new(self.appearance(), themes));
    }

    pub fn editing_appearance(&self) -> bool {
        self.editor.is_some()
    }

    pub fn layout_names(&self) -> impl Iterator<Item = &str> {
        self.current
            .iter()
            .flat_map(|snapshot| snapshot.layouts.names())
    }

    pub fn catalog(&self) -> Option<&extensions::Catalog> {
        self.current.as_ref().map(|s| &s.extensions)
    }

    pub fn loading(&self) -> bool {
        self.loading.is_some()
    }

    pub fn ready(&self) -> bool {
        self.current.is_some()
    }
}

fn directory() -> Result<PathBuf, String> {
    let absolute = |var| {
        std::env::var_os(var)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    #[cfg(windows)]
    let base = absolute("LOCALAPPDATA");
    #[cfg(not(windows))]
    let base = absolute("XDG_CONFIG_HOME").or_else(|| absolute("HOME").map(|p| p.join(".config")));
    let base = base.ok_or("No absolute user configuration directory")?;
    let directory = base.join("ghidra-rust");
    #[cfg(windows)]
    crate::windows::validate_local_path(&directory).map_err(|e| e.to_string())?;
    Ok(directory)
}

fn read(path: &Path) -> Result<Option<Vec<u8>>, String> {
    #[cfg(windows)]
    crate::windows::validate_local_path(path).map_err(|e| e.to_string())?;
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
        Ok(_) => {}
    }
    read_contents(&crate::session::open_regular_file(path, MAX_BYTES)?).map(Some)
}

fn read_contents(file: &fs::File) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err("Desktop preferences exceed 64 KiB".into());
    }
    Ok(bytes)
}

/// MoveFileExW cannot replace the existing file while the writer holds
/// an open handle to it, even with FILE_SHARE_DELETE. Instead, serialize
/// writers with a fresh, delete-on-close file in the same directory.
/// Never open or remove someone else's marker.
#[cfg(windows)]
fn lock_previous(
    path: &Path,
    expected: &[u8],
    guards: &crate::save_guards::Guards,
) -> Result<fs::File, String> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_OPEN_REPARSE_POINT,
    };

    let marker = path.with_file_name("desktop.json.lock");
    crate::windows::validate_local_path(&marker).map_err(|e| e.to_string())?;
    guards.check(&marker)?;
    let lease = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(marker)
        .map_err(|e| format!("Cannot lock desktop preferences: {e}"))?;
    if read(path)?.as_deref() != Some(expected) {
        return Err(CHANGED.into());
    }
    Ok(lease)
}

/// Coordinate replacement with other desktop instances. A second writer
/// might already have opened the old file before we acquired its lock.
/// Verify the name after locking and compare through the locked handle.
#[cfg(not(windows))]
fn lock_previous(
    path: &Path,
    expected: &[u8],
    _guards: &crate::save_guards::Guards,
) -> Result<fs::File, String> {
    use crate::model::FileIdentity;
    let file = crate::session::open_regular_file(path, MAX_BYTES)?;
    file.try_lock()
        .map_err(|e| format!("Cannot lock desktop preferences: {e}"))?;
    let identity = FileIdentity::from_file(&file).ok_or("Cannot identify desktop preferences")?;
    let named = crate::session::open_regular_file(path, MAX_BYTES)?;
    if FileIdentity::from_file(&named) != Some(identity) || read_contents(&file)? != expected {
        return Err(CHANGED.into());
    }
    Ok(file)
}

const CHANGED: &str = "Desktop preferences changed on disk. Restart before saving.";

// Internally tagged search operations can otherwise buffer unknown subtrees.
// Enforce the same limits on writes so a combined set of layouts, themes and
// extensions can always be read on the next launch.
fn validate_document(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() as u64 > MAX_BYTES {
        return Err("Desktop preferences exceed 64 KiB".into());
    }
    crate::bounded::check_json(bytes, 4096, 3 * crate::model::MAX_SEARCH_PATTERN_BYTES)
}

impl Snapshot {
    fn load(path: PathBuf) -> Job {
        let previous = read(&path)?;
        let mut settings = Self {
            path: Some(path),
            previous,
            ..Self::default()
        };
        if let Some(bytes) = &settings.previous {
            validate_document(bytes)?;
            let data: Settings = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
            match (data.version, data.appearance) {
                (1, None) if data.themes.is_empty() => {}
                (VERSION, Some(appearance)) => {
                    appearance.validate()?;
                    data.themes.validate()?;
                    settings.appearance = appearance;
                    settings.themes = data.themes;
                }
                _ => {
                    return Err(format!(
                        "Invalid or unsupported desktop settings version {}",
                        data.version
                    ));
                }
            }
            settings.bindings = Bindings::from_overrides(&data.shortcuts)?;
            data.layouts.validate()?;
            settings.layouts = data.layouts;
            data.extensions.validate()?;
            settings.extensions = data.extensions;
        }
        Ok(Box::new(settings))
    }

    fn save(mut self: Box<Self>, guards: &crate::save_guards::Guards) -> Job {
        let Some(path) = &self.path else {
            return Ok(self);
        };
        let contents = serde_json::to_vec_pretty(&Settings {
            version: VERSION,
            appearance: Some(self.appearance),
            themes: self.themes.clone(),
            shortcuts: self.bindings.overrides(),
            layouts: self.layouts.clone(),
            extensions: self.extensions.clone(),
        })
        .map_err(|e| e.to_string())?;
        validate_document(&contents)?;
        let dir = path.parent().ok_or("Missing preferences directory")?;
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let dir = dir.canonicalize().map_err(|e| e.to_string())?;
        let destination = dir.join(path.file_name().ok_or("Missing preferences name")?);
        let check = || -> Result<(), String> {
            if read(&destination)? != self.previous {
                return Err(CHANGED.into());
            }
            guards.check(&destination)?;
            Ok(())
        };
        check()?;
        let mut temporary = tempfile::NamedTempFile::new_in(&dir).map_err(|e| e.to_string())?;
        temporary
            .write_all(&contents)
            .and_then(|_| temporary.as_file().sync_all())
            .map_err(|e| e.to_string())?;
        if let Some(previous) = &self.previous {
            let _lease = lock_previous(&destination, previous, guards)?;
            guards.check(&destination)?;
            let temp_path = temporary.into_temp_path();
            crate::session::atomic_replace(&temp_path, &destination).map_err(|e| e.to_string())?;
        } else {
            check()?;
            temporary
                .persist_noclobber(&destination)
                .map_err(|e| e.to_string())?;
        }
        self.previous = Some(contents);
        Ok(self)
    }
}

impl DesktopApp {
    pub(super) fn start_desktop_preferences(&mut self, context: &egui::Context) {
        let (tx, rx) = mpsc::sync_channel(1);
        self.preferences.current = None;
        let context = context.clone();
        match std::thread::Builder::new()
            .name("desktop-preferences".into())
            .spawn(move || {
                let result = directory().and_then(|dir| Snapshot::load(dir.join("desktop.json")));
                let _ = tx.send(result);
                context.request_repaint();
            }) {
            Ok(_) => self.preferences.loading = Some(rx),
            Err(error) => self.status = format!("Cannot read desktop preferences: {error}"),
        }
    }

    pub(super) fn poll_preferences(&mut self) {
        let Some(rx) = &self.preferences.loading else {
            return;
        };
        let result = match rx.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Err("The settings reader stopped".into()),
        };
        self.preferences.loading = None;
        self.finish_preferences(result, Change::Loaded);
    }

    pub(super) fn finish_preferences(&mut self, result: Job, change: Change) {
        if matches!(change, Change::Extensions) {
            self.extensions
                .saved(result.as_ref().err().map(String::as_str));
        }
        match result {
            Ok(settings) => {
                if matches!(change, Change::Loaded | Change::Layouts) {
                    self.docks.restore(&settings.layouts);
                }
                if matches!(change, Change::Appearance)
                    || matches!(change, Change::Loaded) && settings.appearance.zoom != 100
                {
                    self.preferences.apply_scale = true;
                }
                self.commands.bindings = settings.bindings.clone();
                self.preferences.current = Some(settings);
                if matches!(
                    change,
                    Change::Loaded | Change::Layouts | Change::Extensions
                ) {
                    self.reconcile_tools(matches!(change, Change::Loaded | Change::Layouts));
                }
                if !matches!(change, Change::Loaded) {
                    self.status = "Desktop preferences saved".into();
                }
            }
            Err(error) => self.status = format!("Desktop preferences unchanged: {error}"),
        }
    }

    pub(super) fn save_bindings(&mut self, bindings: Bindings, context: &egui::Context) {
        let Some(mut next) = self.preferences.current.clone() else {
            return;
        };
        next.bindings = bindings;
        self.save_preferences(next, Change::Shortcuts, context);
    }

    pub(super) fn save_extensions(
        &mut self,
        extensions: extensions::Catalog,
        context: &egui::Context,
    ) {
        let Some(mut settings) = self.preferences.current.clone() else {
            return;
        };
        settings.extensions = extensions;
        self.save_preferences(settings, Change::Extensions, context);
    }

    pub(super) fn appearance_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut editor) = self.preferences.editor.take() else {
            return;
        };
        let mut save = false;
        let mut cancel = false;
        let modal = egui::Modal::new(egui::Id::unique("appearance")).show(ctx, |ui| {
            ui.set_width((ctx.content_rect().width() - 48.).clamp(250., 445.));
            ui.heading("Appearance");
            ScrollArea::vertical()
                .max_height((ctx.content_rect().height() - 160.).max(110.))
                .show(ui, |ui| editor.show(ui));
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                save = ui
                    .add_enabled(editor.valid(), egui::Button::new("Apply and save"))
                    .clicked();
                cancel = ui.button("Cancel").clicked();
                if ui.button("Restore defaults").clicked() {
                    editor.defaults();
                }
            });
        });
        if !cancel && !modal.should_close() {
            if save {
                if let Some(mut next) = self.preferences.current.clone() {
                    next.appearance = editor.current;
                    next.themes = editor.themes;
                    self.save_preferences(next, Change::Appearance, ctx);
                    ctx.request_repaint();
                }
            } else {
                self.preferences.editor = Some(editor);
            }
        }
    }

    pub(super) fn edit_layouts(&mut self) {
        if let Some(settings) = &self.preferences.current {
            self.docks.edit(settings.layouts.clone());
        }
    }

    pub(super) fn restore_classic_layout(&mut self, context: &egui::Context) {
        if let Some(current) = &self.preferences.current {
            let mut layouts = current.layouts.clone();
            layouts.classic();
            self.save_layouts(layouts, context);
        }
    }

    pub(super) fn apply_named_layout(&mut self, name: &str, context: &egui::Context) {
        if self.navigation_commands_blocked() {
            return;
        }
        if let Some(layouts) = self
            .preferences
            .current
            .as_ref()
            .and_then(|s| s.layouts.named(name))
        {
            self.save_layouts(layouts, context);
        } else {
            self.status = "The selected layout is no longer available".into();
        }
    }

    pub(super) fn save_layouts(&mut self, layouts: docks::Layouts, context: &egui::Context) {
        let Some(mut settings) = self.preferences.current.clone() else {
            return;
        };
        if let Err(error) = layouts.validate() {
            self.status = error;
            return;
        }
        settings.layouts = layouts;
        self.save_preferences(settings, Change::Layouts, context);
    }

    fn save_preferences(
        &mut self,
        settings: Box<Snapshot>,
        change: Change,
        context: &egui::Context,
    ) {
        if settings.path.is_none() {
            self.finish_preferences(Ok(settings), change);
            return;
        }
        let mut guards = self.other_tab_guards();
        guards.binary(self.binary_protection.as_ref(), self.info.as_ref());
        guards.path(self.project_path.as_ref());
        guards.path(self.session_path.as_ref());
        self.file_task(context, move || {
            FileEvent::PreferencesSaved(
                guards.resolve().and_then(|guards| settings.save(&guards)),
                change,
            )
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commands::Action;

    #[test]
    fn failed_settings_still_allow_explicit_recovery_without_writing_preferences() {
        use crate::app::tests::{pointer_events, test_ui};
        let mut app = DesktopApp::empty(None);
        app.preferences.current = None;
        app.finish_preferences(Err("Future settings".into()), Change::Loaded);
        let ctx = egui::Context::default();
        theme::install(&ctx);
        app.run_action(Action::Recovery, &ctx);
        assert!(app.recovery.editing());
        let mut button = None;
        for _ in 0..4 {
            let frame = test_ui(&ctx, egui::RawInput::default(), |_| {
                app.recovery_dialog(&ctx)
            });
            for clipped in frame.shapes {
                if let egui::epaint::Shape::Text(text) = clipped.shape
                    && text.galley.text() == "Recover a copy…"
                {
                    button = Some(text.pos + 0.5 * text.galley.size());
                }
            }
        }
        let _ = test_ui(
            &ctx,
            egui::RawInput {
                events: pointer_events(button.expect("visible recovery button")),
                ..Default::default()
            },
            |_| app.recovery_dialog(&ctx),
        );
        assert!(!app.recovery.editing());
        assert!(app.file_job.is_some());
        assert!(!app.preferences.ready());
        // Dropping the chooser disconnects its sender and cancels the job.
        app.file_dialogs = Default::default();
        let event = app
            .file_job
            .take()
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert!(matches!(event, FileEvent::Recover(Ok(None))));
    }

    #[test]
    fn small_desktop_keeps_modal_actions_visible_with_long_paths_and_full_history() {
        use crate::app::tests::{keyboard_app, test_ui};
        for (dialog, required) in [
            (Action::Recovery, &["Apply", "Recover a copy…", "Close"][..]),
            (Action::Layouts, &["Apply and save", "Cancel"]),
            (Action::Appearance, &["Apply and save", "Cancel"]),
            (Action::History, &["Close"]),
        ] {
            let mut app = keyboard_app();
            app.preferences.current.as_mut().unwrap().path =
                Some(PathBuf::from("LongFolder".repeat(80)).join("desktop.json"));
            app.history = (0x1000..0x1080)
                .map(crate::linkage_ui::Place::Code)
                .collect();
            let ctx = egui::Context::default();
            theme::install(&ctx);
            let bounds = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(360., 275.));
            match dialog {
                Action::Recovery => app.open_recovery_dialog(),
                Action::Layouts => app.edit_layouts(),
                Action::Appearance => app.preferences.edit_appearance(),
                Action::History => app.show_history(),
                _ => unreachable!(),
            }
            let mut visible = Vec::new();
            for _ in 0..4 {
                let output = test_ui(
                    &ctx,
                    egui::RawInput {
                        screen_rect: Some(bounds),
                        ..Default::default()
                    },
                    |_| {
                        app.recovery_dialog(&ctx);
                        app.layout_dialog(&ctx);
                        app.appearance_dialog(&ctx);
                        app.history_window(&ctx);
                    },
                );
                visible.clear();
                for clipped in output.shapes {
                    if let egui::epaint::Shape::Text(shape) = clipped.shape {
                        let center = shape.pos + 0.5 * shape.galley.size();
                        if bounds.contains(center) && clipped.clip_rect.contains(center) {
                            visible.push(shape.galley.text().to_owned());
                        }
                    }
                }
            }
            for text in required {
                assert!(
                    visible.iter().any(|label| label == text),
                    "{dialog:?}: missing {text} in {visible:?}"
                );
            }
        }
    }

    #[test]
    fn old_bindings_survive_appearance_upgrade_and_invalid_scales_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("desktop.json");
        fs::write(
            &path,
            r#"{"version":1,"shortcuts":[{"action":"save","key":"unbound"}]}"#,
        )
        .unwrap();
        let mut next = Snapshot::load(path.clone()).unwrap();
        assert_eq!(next.appearance, Appearance::default());
        next.appearance.zoom = 130;
        next.appearance.previews = false;
        next.save(&Default::default()).unwrap();
        let restored = Snapshot::load(path.clone()).unwrap();
        assert_eq!(restored.bindings.get(Action::Save), None);
        assert_eq!(restored.appearance.zoom, 130);
        assert!(!restored.appearance.previews);
        let mut contents: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        contents["themes"] = serde_json::json!([{
            "name": "Copper", "colors": contents["appearance"]["colors"]
        }]);
        fs::write(&path, serde_json::to_vec(&contents).unwrap()).unwrap();
        let mut with_theme = Snapshot::load(path.clone()).unwrap();
        with_theme.appearance.zoom = 140;
        with_theme.save(&Default::default()).unwrap();
        let reopened = Snapshot::load(path.clone()).unwrap();
        assert!(!reopened.themes.is_empty());
        assert_eq!(reopened.appearance.zoom, 140);
        assert_eq!(reopened.bindings.get(Action::Save), None);
        for other in ["cOPPer", "Ocean", "  "] {
            let mut duplicate = contents.clone();
            let mut name = contents["themes"][0].clone();
            name["name"] = other.into();
            duplicate["themes"].as_array_mut().unwrap().push(name);
            fs::write(&path, serde_json::to_vec(&duplicate).unwrap()).unwrap();
            assert!(Snapshot::load(path.clone()).is_err());
        }
        contents["appearance"]["zoom"] = 0.into();
        fs::write(&path, serde_json::to_vec(&contents).unwrap()).unwrap();
        assert!(Snapshot::load(path).is_err());
    }

    #[test]
    fn preferences_reopen_and_refuse_stale_writes_or_an_input_alias() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("desktop.json");
        let mut next = Snapshot::load(path.clone()).unwrap();
        next.bindings.set(Action::Save, None).unwrap();
        let first = next.save(&Default::default()).unwrap();
        let mut reloaded = Snapshot::load(path.clone()).unwrap();
        assert_eq!(reloaded.bindings.get(Action::Save), None);
        // A second instance commits a different draft first. Verify the
        // conflict before giving the file an alias with a read-only lease.
        reloaded.bindings.set(Action::GoTo, None).unwrap();
        let current = reloaded.save(&Default::default()).unwrap();
        let valid = fs::read(&path).unwrap();
        assert_ne!(first.previous.as_ref(), Some(&valid));
        assert!(matches!(
            first.save(&Default::default()),
            Err(reason) if reason.contains("changed on disk")
        ));
        assert_eq!(fs::read(&path).unwrap(), valid);
        let alias = dir.path().join("protected");
        fs::hard_link(&path, &alias).unwrap();
        let guard = BinaryProtection::open(&alias).unwrap();
        let mut capture = crate::save_guards::Capture::default();
        capture.binary(Some(&guard), None);
        assert!(current.save(&capture.resolve().unwrap()).is_err());
        assert_eq!(fs::read(&path).unwrap(), valid);
        assert_eq!(fs::read(&alias).unwrap(), valid);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn pending_startup_read_cannot_use_a_shortcut_that_was_disabled() {
        use crate::app::tests::{key_event, keyboard_app};
        let mut app = keyboard_app();
        let control_s = key_event(egui::Key::S, egui::Modifiers::CTRL);
        assert_eq!(app.shortcut(&control_s), Some(Action::Save));
        let (tx, rx) = mpsc::sync_channel(1);
        app.preferences.current = None;
        app.preferences.loading = Some(rx);
        app.poll_preferences();
        assert_eq!(app.shortcut(&control_s), None);
        let mut settings = Box::<Snapshot>::default();
        settings.bindings.set(Action::Save, None).unwrap();
        tx.send(Ok(settings)).unwrap();
        app.poll_preferences();
        assert_eq!(app.shortcut(&control_s), None);
        assert_eq!(
            app.shortcut(&key_event(egui::Key::G, egui::Modifiers::NONE)),
            Some(Action::GoTo)
        );
    }

    #[test]
    fn a_busy_settings_file_prevents_lost_updates_without_leaving_a_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("desktop.json");
        let mut settings = Snapshot::load(path.clone())
            .unwrap()
            .save(&Default::default())
            .unwrap();
        let previous = fs::read(&path).unwrap();
        settings.bindings.set(Action::Save, None).unwrap();
        let lease = lock_previous(&path, &previous, &Default::default()).unwrap();
        assert!(settings.clone().save(&Default::default()).is_err());
        drop(lease);
        assert_eq!(fs::read(&path).unwrap(), previous);
        settings.save(&Default::default()).unwrap();
        assert!(
            matches!(lock_previous(&path, &previous, &Default::default()), Err(e) if e == CHANGED)
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        assert_eq!(
            Snapshot::load(path).unwrap().bindings.get(Action::Save),
            None
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_marker_never_adopts_an_existing_file_or_a_protected_name() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let path = root.join("desktop.json");
        let marker = root.join("desktop.json.lock");
        let mut settings = Snapshot::load(path.clone())
            .unwrap()
            .save(&Default::default())
            .unwrap();
        let previous = fs::read(&path).unwrap();
        settings.bindings.set(Action::Save, None).unwrap();
        fs::write(&marker, b"retained input").unwrap();
        assert!(settings.clone().save(&Default::default()).is_err());
        assert_eq!(fs::read(&marker).unwrap(), b"retained input");
        let source = BinaryProtection::open(&marker).unwrap();
        let moved = root.join("retained-input");
        fs::rename(&marker, &moved).unwrap();
        let mut capture = crate::save_guards::Capture::default();
        capture.binary(Some(&source), None);
        assert!(settings.save(&capture.resolve().unwrap()).is_err());
        assert!(!marker.exists());
        assert_eq!(fs::read(&moved).unwrap(), b"retained input");
        assert_eq!(fs::read(&path).unwrap(), previous);
        assert_eq!(fs::read_dir(&root).unwrap().count(), 2);
    }

    #[test]
    fn collection_limits_are_enforced_while_reading_settings() {
        let shortcut = serde_json::json!({"action":"save","key":"unbound"});
        let oversized = serde_json::json!({
            "version": VERSION,
            "shortcuts": vec![shortcut; MAX_SHORTCUTS + 1],
        });
        assert!(serde_json::from_value::<Settings>(oversized).is_err());
    }

    #[test]
    fn invalid_or_newer_settings_cannot_supply_bindings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("desktop.json");
        for bytes in [
            r#"{"version":2,"shortcuts":[]}"#,
            r#"{"version":1,"shortcuts":[],"script":"unused"}"#,
            r#"{"version":1,"shortcuts":[{"action":"save","key":{"bound":"F5"}}]}"#,
            r#"{"version":1,"shortcuts":[{"action":"save","key":{"bound":"G"}}]}"#,
            r#"{"version":1,"shortcuts":[{"action":"save","key":"unbound"},{"action":"save","key":"unbound"}]}"#,
        ] {
            fs::write(&path, bytes).unwrap();
            assert!(Snapshot::load(path.clone()).is_err());
        }
        fs::write(&path, vec![0u8; MAX_BYTES as usize + 1]).unwrap();
        assert!(Snapshot::load(path).is_err());
    }
}
