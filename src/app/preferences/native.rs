//! Opt-in real Windows/Glow exercise. Feeds egui inputs only to our test
//! viewport. All preferences, projects and copies of the original PE are private.
use super::*;
use crate::app::tests::key_event;
use egui::{Event, Key, Modifiers};
use winit::platform::windows::EventLoopBuilderExtWindows;

mod analyst;
mod architectures;
mod docking;
mod loaders;
use analyst::Workflow;
use architectures::Mixed;
use docking::Arrange;

const TAIL: &[u8] = b"second test build";

#[derive(Debug, Clone, Copy)]
enum Step {
    Arrange(Arrange),
    Workflow(Workflow),
    LoadExtension,
    Manager,
    OpenLeft,
    SelectLeft,
    ToolTabs,
    CheckTools,
    CheckCrypto,
    CheckLinks,
    ConsoleOpen,
    ConsoleInput,
    ConsoleRun,
    ConsoleClose,
    MarkerPalette,
    MarkerFilter,
    MarkerEnter,
    MarkerHits,
    Palette,
    Filter,
    Enter,
    Graph,
    Listing,
    SaveLeft,
    OpenRight,
    SelectRight,
    EditRight,
    ConfirmClose,
    CancelClose,
    SubmitAlias,
    CheckAlias,
    SaveRight,
    Compare,
    SwitchLeft,
    CheckLeft,
    CloseLeft,
    ReopenLeft,
    CheckEmbedded,
    SelectExternal,
    CloseRight,
    RejectWrongInput,
    UndoPending,
    ResaveEmbedded,
    ReopenRight,
    CheckExternal,
    Mixed(Mixed),
    Loader(loaders::Stage),
    Done,
}

struct Run {
    app: DesktopApp,
    root: PathBuf,
    step: Step,
    events: Vec<Event>,
    new_frame: bool,
    entry: u64,
    hash: String,
    deadline: Instant,
    result: Option<mpsc::SyncSender<Result<(), String>>>,
}

impl Run {
    fn new(app: DesktopApp, root: PathBuf, sender: mpsc::SyncSender<Result<(), String>>) -> Self {
        Self {
            app,
            root,
            result: Some(sender),
            step: Step::Arrange(Arrange::First),
            entry: 0,
            hash: String::new(),
            events: Vec::new(),
            new_frame: false,
            deadline: Instant::now() + Duration::from_secs(180),
        }
    }

    fn tap(&mut self, key: Key, modifiers: Modifiers) {
        let press = key_event(key, modifiers);
        let mut release = press.clone();
        if let Event::Key { pressed, .. } = &mut release {
            *pressed = false;
        }
        self.events.extend([press, release]);
    }

    fn comment(&self) -> Option<&str> {
        Some(
            &self
                .app
                .session
                .as_ref()?
                .annotations
                .get(&self.entry)?
                .comment,
        )
    }

    fn edit(&mut self, text: &str) {
        self.app
            .edit_annotation(
                self.entry,
                Annotation {
                    comment: text.into(),
                    ..Default::default()
                },
            )
            .unwrap();
    }

    fn entry_ready(&self) -> bool {
        self.app.view().is_some_and(|v| v.address == self.entry)
            && self
                .app
                .code
                .as_ref()
                .is_some_and(|c| c.address() == self.entry)
            && self.app.pending.is_none()
            && self.app.queue.is_empty()
    }

    fn select_linked_instruction(&mut self) -> Result<u64, String> {
        let pc = self
            .app
            .semantic
            .mappings
            .iter()
            .flat_map(|m| &m.addresses)
            .find(|&&pc| self.app.listing().contains(pc))
            .copied()
            .ok_or("Missing mapped code")?;
        self.app.select_instruction(pc);
        if self.app.semantic.ranges.is_empty() {
            return Err("No linked source".into());
        }
        Ok(pc)
    }

    // The mixed-architecture section also checks both directions of the
    // mapping. Its halfword-aligned RV64 function has a separate pin.
    fn check_mapping_and_pin(&mut self) -> Result<(), String> {
        let pc = self.select_linked_instruction()?;
        let byte = self.app.semantic.ranges[0].start;
        self.app.select_decompiled_byte(byte);
        if !self.app.semantic.addresses.contains(&pc) {
            return Err("Lost linked instruction".into());
        }
        self.app.pin_decompiler();
        if !self.app.can_unpin_decompiler() {
            return Err("Pin was not retained".into());
        }
        Ok(())
    }

    fn choose(&mut self) -> Result<(), String> {
        use FileDialogKind::*;
        if matches!(self.step, Step::Workflow(Workflow::Recovered)) {
            let path = self
                .app
                .recovery
                .fixture_copy()?
                .ok_or("No recovery fixture")?;
            self.app
                .file_dialogs
                .select_fixture(OpenProject, &path, false)?;
            return Ok(());
        }
        let (kind, name) = match self.step {
            Step::Workflow(Workflow::MapXml) => (OpenGhidraXml, "export.xml"),
            Step::Mixed(stage) => stage.chooser()?,
            Step::Loader(stage) => stage.chooser()?,
            Step::LoadExtension => (OpenExtension, "fixture.grext"),
            Step::SaveLeft => (SaveProject, "embedded.grproj"),
            Step::SubmitAlias => (SaveProject, "left-alias.grproj"),
            Step::SaveRight => (SaveProject, "external.grproj"),
            Step::OpenRight => (OpenBinary, "right.exe"),
            Step::ReopenLeft => (OpenProject, "embedded.grproj"),
            Step::RejectWrongInput => (LocateProjectBinary, "mismatch.exe"),
            Step::ReopenRight if !self.events.is_empty() => {
                return Err("Unexpected chooser input".into());
            }
            Step::ReopenRight => (LocateProjectBinary, "right.exe"),
            _ => return Err("Unexpected chooser".into()),
        };
        if self.app.file_dialogs.select_fixture(
            kind,
            &self.root.join(name),
            matches!(self.step, Step::SubmitAlias),
        )? {
            self.step = Step::CheckAlias;
        }
        Ok(())
    }

    fn tick(&mut self, ctx: &egui::Context) -> Result<(), String> {
        use Step::*;
        if Instant::now() >= self.deadline {
            return Err("Native run timed out".into());
        }
        if self.app.file_dialogs.is_open() {
            return self.choose();
        }
        if self.app.analyze_prompt.is_some() {
            self.tap(Key::Escape, Modifiers::NONE);
            return Ok(());
        }
        if self.app.file_job.is_some()
            || self.app.opening.is_some()
            || self.app.opening_project.is_some()
            || self.app.deferred_restore.is_some()
            || self.app.signature_replay.is_some()
        {
            return Ok(());
        }
        // Wait for a previous modal's input layer to go away before a new
        // shortcut. Palette and unsaved prompts are themselves under test.
        if ctx.memory(|m| m.top_modal_layer().is_some())
            && !self.app.commands.open()
            && self.app.intent.is_none()
            && self.app.loader_dialog.is_none()
            && !matches!(
                self.step,
                Arrange(_) | LoadExtension | Manager | Compare | Workflow(_)
            )
        {
            return Ok(());
        }

        self.step = match self.step {
            Arrange(stage) => self.arrange(stage, ctx)?,
            Workflow(stage) => self.workflow(stage, ctx)?,
            LoadExtension => {
                if !self.app.extensions.open {
                    self.app.choose_extension(ctx);
                    return Ok(());
                }
                self.app.accept_fixture_extension(ctx)?;
                Manager
            }
            Manager => {
                if !self.app.extensions.open {
                    self.app.run_action(commands::Action::Extensions, ctx);
                    return Ok(());
                }
                if !ctx.memory(|m| m.top_modal_layer().is_some()) {
                    return Ok(());
                }
                self.tap(Key::Escape, Modifiers::NONE);
                OpenLeft
            }
            OpenLeft => {
                if !self.app.docks.sidebar_hidden() {
                    return Err("Layout was not applied".into());
                }
                if self.app.preferences.catalog().is_none_or(|c| {
                    c.actions()
                        .filter(|(key, _)| key.starts_with("fixture.tools/"))
                        .count()
                        != 3
                }) || self.app.searches.current.is_some()
                {
                    return Err("Installing an extension must only register its searches".into());
                }
                self.app
                    .open_program(self.root.join("left.exe"), false, ctx);
                SelectLeft
            }
            SelectLeft | SelectRight => {
                let Some(info) = self.app.info.as_ref() else {
                    return Ok(());
                };
                let entry = info
                    .functions
                    .iter()
                    .find(|f| f.name.ends_with("branch_loop"))
                    .ok_or("Fixture export missing")?
                    .address;
                if matches!(self.step, SelectLeft) {
                    self.entry = entry;
                    self.hash.clone_from(&info.sha256);
                } else if self.entry != entry
                    || info.sha256 == self.hash
                    || self.comment().is_some()
                    || self.app.searches.current.is_some()
                {
                    return Err("Second program inherited the first program's state".into());
                }
                self.app.navigate(entry, true, ctx);
                if matches!(self.step, SelectLeft) {
                    ToolTabs
                } else {
                    EditRight
                }
            }
            ToolTabs => {
                if !self.entry_ready() {
                    return Ok(());
                }
                if self.app.tool_visible(Tab::Decode) || self.app.tool_visible(Tab::Crypto) {
                    return Err("Unexpected default extension tabs".into());
                }
                self.app.execute_extension("@decode/open", ctx);
                CheckTools
            }
            CheckTools => {
                if self.app.tab != Tab::Decode {
                    return Err("Decode failed to open".into());
                }
                self.app.execute_extension("@crypto/open", ctx);
                CheckCrypto
            }
            CheckCrypto => {
                if self.app.tab != Tab::Crypto || !self.app.tool_visible(Tab::Decode) {
                    return Err("FindCrypt failed to open alongside Decode".into());
                }
                self.app.run_action(commands::Action::Listing, ctx);
                CheckLinks
            }
            CheckLinks | EditRight => {
                if !self.entry_ready() || self.app.linkage.prepared().is_none() {
                    return Ok(());
                }
                if matches!(self.step, CheckLinks) {
                    self.tap(Key::Backtick, Modifiers::CTRL);
                    ConsoleOpen
                } else {
                    if self.app.can_unpin_decompiler() {
                        return Err("Pin leaked".into());
                    }
                    self.edit("right comment");
                    self.tap(Key::W, Modifiers::CTRL);
                    ConfirmClose
                }
            }
            ConsoleOpen => {
                if !self.app.console.open {
                    return Err("Console shortcut did not open".into());
                }
                ConsoleInput
            }
            ConsoleInput => {
                self.events.push(Event::Text("function".into()));
                ConsoleRun
            }
            ConsoleRun => {
                self.tap(Key::Enter, Modifiers::NONE);
                ConsoleClose
            }
            ConsoleClose => {
                if !self.app.console.fixture_result(self.entry) {
                    return Err("Console did not return the selected fixture function".into());
                }
                self.tap(Key::Backtick, Modifiers::CTRL);
                Workflow(analyst::Workflow::ClickMapped(
                    self.select_linked_instruction()?,
                ))
            }
            MarkerPalette | Palette => {
                if !self.app.commands.open() {
                    return Err("Palette shortcut did not open".into());
                }
                if matches!(self.step, MarkerPalette) {
                    MarkerFilter
                } else {
                    Filter
                }
            }
            MarkerFilter => {
                self.events
                    .push(Event::Text("fixture wildcard marker".into()));
                MarkerEnter
            }
            MarkerEnter => {
                self.tap(Key::Enter, Modifiers::NONE);
                MarkerHits
            }
            MarkerHits => {
                let view = self
                    .app
                    .searches
                    .current
                    .as_ref()
                    .ok_or("No extension search")?;
                if view.active() {
                    return Ok(());
                }
                let SearchKind::Memory(memory) = &view.kind else {
                    return Err("Wrong search kind".into());
                };
                let hits = memory.hits();
                if self.app.tab != Tab::Search
                    || view.state() != SearchState::Complete
                    || hits.len() != 2
                    || hits[0].address.checked_add(7) != Some(hits[1].address)
                    || hits.iter().any(|hit| hit.length != 6)
                {
                    return Err("Did not find both wildcard markers at the expected spacing".into());
                }
                self.tap(Key::K, Modifiers::CTRL);
                Palette
            }
            Filter => {
                self.events.push(Event::Text("function graph".into()));
                Enter
            }
            Enter => {
                self.tap(Key::Enter, Modifiers::NONE);
                Graph
            }
            Graph => {
                if self.app.tab != Tab::Graph || self.app.commands.open() {
                    return Err("Graph command failed".into());
                }
                self.tap(Key::Space, Modifiers::NONE);
                Listing
            }
            Listing => {
                if self.app.tab != Tab::Listing {
                    return Err("Space did not restore Listing".into());
                }
                self.app.embed_binary = true;
                self.tap(Key::S, Modifiers::CTRL);
                SaveLeft
            }
            SaveLeft => {
                if self.app.dirty()
                    || self.app.project_path != Some(self.root.join("embedded.grproj"))
                {
                    return Err("Ctrl+S did not commit the embedded project".into());
                }
                self.tap(Key::O, Modifiers::CTRL);
                OpenRight
            }
            OpenRight => SelectRight,
            ConfirmClose => {
                if !matches!(self.app.intent, Some(Intent::Close)) {
                    return Err("Missing unsaved close prompt".into());
                }
                // Egui gives Escape to the preceding frame's topmost modal.
                if ctx.memory(|m| m.top_modal_layer().is_none()) {
                    return Ok(());
                }
                self.tap(Key::Escape, Modifiers::NONE);
                CancelClose
            }
            CancelClose => {
                if !self.app.dirty()
                    || self.comment() != Some("right comment")
                    || self.app.intent.is_some()
                {
                    return Err("Cancel did not preserve dirty edits".into());
                }
                self.app.embed_binary = false;
                self.tap(Key::S, Modifiers::CTRL);
                SubmitAlias
            }
            SubmitAlias => return Err("Expected a save chooser for the alias test".into()),
            CheckAlias => {
                if !self.app.dirty()
                    || self.comment() != Some("right comment")
                    || self.app.project_path.is_some()
                    || !self.app.status.contains("input binary")
                {
                    return Err("A save over the other tab's input alias was not rejected".into());
                }
                self.tap(Key::S, Modifiers::CTRL);
                SaveRight
            }
            SaveRight => {
                if self.app.dirty()
                    || self.app.project_path != Some(self.root.join("external.grproj"))
                {
                    return Err("External save failed".into());
                }
                self.app.start_fixture_comparison()?;
                Compare
            }
            Compare => {
                if !self.app.fixture_comparison_ready(self.entry, TAIL)? {
                    return Ok(());
                }
                Workflow(analyst::Workflow::Structure)
            }
            SwitchLeft => {
                self.tap(Key::PageUp, Modifiers::CTRL);
                CheckLeft
            }
            CheckLeft => {
                if self.comment() != Some("left comment")
                    || !self.app.can_unpin_decompiler()
                    || self
                        .app
                        .searches
                        .current
                        .as_ref()
                        .is_none_or(|v| v.count() != 2)
                {
                    return Err("Tab switch lost annotations, pin or search hits".into());
                }
                self.tap(Key::W, Modifiers::CTRL);
                CloseLeft
            }
            CloseLeft => {
                if self.comment() != Some("right comment") || self.app.multiple_programs() {
                    return Err("Close did not return to the second program".into());
                }
                self.tap(Key::O, Modifiers::CTRL | Modifiers::SHIFT);
                ReopenLeft
            }
            ReopenLeft => CheckEmbedded,
            CheckEmbedded => {
                self.check_markup()?;
                if self.comment() != Some("left comment")
                    || self.app.project_binary.is_none()
                    || self.app.info.as_ref().is_none_or(|i| i.sha256 != self.hash)
                {
                    return Err("Embedded reopen lost input or annotations".into());
                }
                if self.app.program_switchable().is_err() {
                    return Ok(());
                }
                self.tap(Key::PageDown, Modifiers::CTRL);
                SelectExternal
            }
            SelectExternal => {
                if self.comment() != Some("right comment") || self.app.project_binary.is_some() {
                    return Err("Lost external program".into());
                }
                self.tap(Key::W, Modifiers::CTRL);
                CloseRight
            }
            CloseRight => {
                if self.app.multiple_programs() || self.comment() != Some("left comment") {
                    return Err("Close did not return to the embedded project".into());
                }
                self.edit("unsaved before rejected open");
                self.app
                    .open_program(self.root.join("external.grproj"), true, ctx);
                RejectWrongInput
            }
            RejectWrongInput => {
                if !self.app.status.contains("SHA-256 mismatch")
                    || self.app.multiple_programs()
                    || self.app.project_binary.is_none()
                    || self.app.info.as_ref().is_none_or(|i| i.sha256 != self.hash)
                    || !self.app.dirty()
                    || self.comment() != Some("unsaved before rejected open")
                {
                    return Err(
                        "A same-size mismatched input lost the edited embedded project".into(),
                    );
                }
                self.tap(Key::Z, Modifiers::CTRL);
                UndoPending
            }
            UndoPending => {
                if self.comment() != Some("left comment") {
                    return Err("A rejected external open lost the previous undo stack".into());
                }
                self.tap(Key::S, Modifiers::CTRL);
                ResaveEmbedded
            }
            ResaveEmbedded => {
                if self.app.dirty()
                    || self.app.project_path != Some(self.root.join("embedded.grproj"))
                    || self.app.project_binary.is_none()
                {
                    return Err("Embedded project did not resave after undo".into());
                }
                self.app
                    .open_program(self.root.join("external.grproj"), true, ctx);
                ReopenRight
            }
            ReopenRight => CheckExternal,
            CheckExternal => {
                if self.comment() != Some("right comment")
                    || self.app.project_binary.is_some()
                    || self.app.info.as_ref().is_none_or(|i| i.sha256 == self.hash)
                    || !self.app.docks.sidebar_hidden()
                {
                    return Err("External reopen mixed the two projects or reset the layout".into());
                }
                if self.app.program_switchable().is_err() {
                    return Ok(());
                }
                Workflow(analyst::Workflow::Import)
            }
            Mixed(stage) => self.mixed(stage, ctx)?,
            Loader(stage) => self.loader_stage(stage, ctx)?,
            Done => Done,
        };
        Ok(())
    }
}

impl eframe::App for Run {
    fn on_exit(&mut self, gl: Option<&eframe::glow::Context>) {
        eframe::App::on_exit(&mut self.app, gl);
    }

    fn raw_input_hook(&mut self, _: &egui::Context, input: &mut egui::RawInput) {
        self.new_frame = true;
        input.events = std::mem::take(&mut self.events);
        input.dropped_files.clear();
        input.hovered_files.clear();
        input.focused = true;
    }

    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        if self.result.is_none() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        self.app.draw(ui);
        // A discarded egui layout pass can draw twice for one input batch.
        if !std::mem::take(&mut self.new_frame) {
            return;
        }
        let outcome = self
            .tick(&ctx)
            .map_err(|e| format!("{:?}: {e}. {}", self.step, self.app.status));
        if outcome.is_err() || matches!(self.step, Step::Done) {
            self.app.quit_confirmed = true;
            if let Some(tx) = self.result.take() {
                let _ = tx.send(outcome);
            }
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        } else {
            ctx.request_repaint_after(Duration::from_millis(20));
        }
    }
}

fn run_window(root: &std::path::Path, first: Step) -> PathBuf {
    let settings = root.join("desktop.json");
    let preferences = Snapshot::load(settings.clone()).unwrap();
    let (sender, receiver) = mpsc::sync_channel(1);
    let location = root.to_owned();
    let options = eframe::NativeOptions {
        viewport: crate::window_chrome::configure_viewport(
            egui::ViewportBuilder::default()
                .with_inner_size([1160., 760.])
                .with_active(false),
        ),
        renderer: eframe::Renderer::Glow,
        event_loop_builder: Some(Box::new(|builder| {
            builder.with_any_thread(true);
        })),
        ..Default::default()
    };
    eframe::run_native(
        "Ghidra Rust · Desktop fixture check",
        options,
        Box::new(move |cc| {
            theme::install(&cc.egui_ctx);
            let mut app = DesktopApp::empty(None);
            app.finish_preferences(Ok(preferences), Change::Loaded);
            let mut run = Run::new(app, location, sender);
            run.step = first;
            Ok(Box::new(run))
        }),
    )
    .unwrap();
    receiver
        .try_recv()
        .expect("Native viewport closed before completion")
        .unwrap();
    settings
}

#[test]
#[ignore = "requires a Windows x64 desktop, native test worker and original sample.c PE"]
fn native_windows_palette_selection_projects_and_layouts() {
    crate::app::test_worker().unwrap();
    let fixture =
        std::env::var_os("GHIDRA_RUST_TEST_PE").expect("Build the original sample.c fixture first");
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().to_path_buf();
    let (rv, _) = crate::architecture::fixtures::rv64_elf(true);
    fs::write(root.join("rv64.elf"), &rv).unwrap();
    DesktopApp::prepare_native_mixed_project(&root);
    let raw = fs::read(fixture).unwrap();
    // Only the generated fixture is examined here. The desktop continues
    // to obtain all program metadata from its normal isolated worker.
    use object::Object;
    let export = object::File::parse(raw.as_slice())
        .unwrap()
        .exports()
        .unwrap()
        .into_iter()
        .find(|export| export.name().ends_with(b"branch_loop"))
        .unwrap()
        .address();
    fs::write(root.join("export.xml"), format!(
        r#"<PROGRAM NAME="original" IMAGE_BASE="140000000"><PROCESSOR LANGUAGE_PROVIDER="x86:LE:64:default:windows" ENDIAN="little"/><COMMENTS><COMMENT TYPE="plate" ADDRESS="{export:X}">Recovered from XML</COMMENT></COMMENTS><MEMORY_MAP><MEMORY_SECTION NAME="review" START_ADDR="{export:X}" LENGTH="1" PERMISSIONS="rx"/></MEMORY_MAP><MARKUP><MEMORY_REFERENCE ADDRESS="{export:X}" TO_ADDRESS="{export:X}" USER_DEFINED="y" OPERAND_INDEX="0x1"/></MARKUP></PROGRAM>"#
    )).unwrap();
    fs::write(root.join("left.exe"), &raw).unwrap();
    fs::hard_link(root.join("left.exe"), root.join("left-alias.grproj")).unwrap();
    let mut second = raw.clone();
    second.extend_from_slice(TAIL);
    fs::write(root.join("right.exe"), &second).unwrap();
    let mut wrong = second.clone();
    *wrong.last_mut().unwrap() ^= 1;
    fs::write(root.join("mismatch.exe"), &wrong).unwrap();
    fs::write(
        root.join("fixture.grext"),
        include_bytes!("../../../examples/extensions/fixture-inspection.grext"),
    )
    .unwrap();
    let settings = run_window(&root, Step::Arrange(Arrange::First));
    let restored = Snapshot::load(settings).unwrap();
    docking::check_saved(&restored.layouts);
    assert_ne!(restored.appearance, Appearance::default());
    assert!(!restored.themes.is_empty());
    assert_eq!(restored.bindings.label(commands::Action::Palette), "Ctrl+K");
    assert_eq!(
        restored
            .extensions
            .actions()
            .filter(|(key, _)| key.starts_with("fixture.tools/"))
            .count(),
        3
    );
    assert_eq!(fs::read(root.join("left.exe")).unwrap(), raw);
    assert_eq!(fs::read(root.join("left-alias.grproj")).unwrap(), raw);
    assert_eq!(fs::read(root.join("right.exe")).unwrap(), second);
    assert_eq!(fs::read(root.join("rv64.elf")).unwrap(), rv);
    DesktopApp::check_native_mixed_project(&root);
    assert_eq!(fs::read(root.join("mismatch.exe")).unwrap(), wrong);
    for (name, embedded, expected) in [
        ("embedded.grproj", true, "left comment"),
        ("external.grproj", false, "right comment"),
        ("rv64.grproj", true, "RV64 tab"),
    ] {
        let reopened = ProjectData::load(&root.join(name)).unwrap();
        assert_eq!(reopened.binary.is_some(), embedded);
        assert!(
            reopened
                .data
                .session
                .annotations
                .values()
                .any(|a| a.comment == expected)
        );
    }
}
