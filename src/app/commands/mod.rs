//! Application actions shared by menus, the palette, keyboard and Help.
//! Listing movement, editor keys and live-debugger controls remain local.
use super::*;
use egui::Key;
use serde::{Deserialize, Serialize};

mod dialogs;
mod keys;
pub(super) use keys::{Bindings, Chord, Override};

pub(super) fn plain_escape(event: &egui::Event) -> bool {
    Chord::pressed(event) == Some(Chord::plain(Key::Escape))
}

macro_rules! actions {
    ($($id:ident, $group:literal, $label:literal $(, $shortcut:expr)?;)+) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize, Serialize)]
        #[serde(rename_all = "snake_case")]
        pub(super) enum Action { $($id,)+ ListingDraft(listing_commands::Action) }
        impl Action {
            const BASE: &'static [Self] = &[$(Self::$id),+];
            fn label(self) -> &'static str {
                match self { $(Self::$id => $label,)+ Self::ListingDraft(action) => action.label() }
            }
            fn group(self) -> &'static str {
                match self { $(Self::$id => $group,)+ Self::ListingDraft(_) => "Listing" }
            }
            fn default_key(self) -> Option<Chord> {
                match self { $(Self::$id => actions!(@key $($shortcut)?),)+ Self::ListingDraft(_) => None }
            }
        }
    };
    (@key) => { None };
    (@key $shortcut:expr) => { Some($shortcut) };
}

actions! {
    Palette, "View", "Command palette…", Chord::ctrl(Key::P).shifted();
    ConfigureKeys, "View", "Configure shortcuts…";
    Extensions, "Search", "Extensions…";
    ComparePrograms, "Analysis", "Compare programs…";
    Appearance, "View", "Appearance…";
    Layouts, "View", "Desktop layouts…";
    ClassicLayout, "View", "Restore classic layout";
    Open, "File", "Open binary…", Chord::ctrl(Key::O);
    OpenMapped, "File", "Open with loader…";
    OpenProject, "File", "Open project…", Chord::ctrl(Key::O).shifted();
    Save, "File", "Save project…", Chord::ctrl(Key::S);
    SaveAs, "File", "Save project as…";
    Recovery, "File", "Autosave and recovery…";
    ExportAnnotations, "File", "Export annotations (JSON)…";
    LoadAnnotations, "File", "Open annotations…";
    ImportGhidra, "File", "Import Ghidra XML or project…";
    Close, "File", "Close binary", Chord::ctrl(Key::W);
    NextProgram, "Navigation", "Next program", Chord::ctrl(Key::PageDown);
    PreviousProgram, "Navigation", "Previous program", Chord::ctrl(Key::PageUp);
    Undo, "Edit", "Undo project edit", Chord::ctrl(Key::Z);
    Redo, "Edit", "Redo project edit", Chord::ctrl(Key::Y);
    EditListing, "Edit", "Edit listing…";
    Rename, "Edit", "Rename function / label / local…", Chord::plain(Key::L);
    ApplyType, "Edit", "Set data type…", Chord::plain(Key::T);
    Comment, "Edit", "Edit comment…", Chord::plain(Key::Semicolon);
    PreComment, "Edit", "Edit pre comment…", Chord::plain(Key::Semicolon).shifted();
    PostComment, "Edit", "Edit post comment…";
    PlateComment, "Edit", "Edit plate comment…";
    EditMarks, "Edit", "Edit bookmark, colors and tags…";
    GoTo, "Navigation", "Go to…", Chord::plain(Key::G);
    History, "Navigation", "Navigation history…";
    Back, "Navigation", "Back", Chord::alt(Key::ArrowLeft);
    Forward, "Navigation", "Forward", Chord::alt(Key::ArrowRight);
    PreviousFunction, "Navigation", "Previous function", Chord::ctrl(Key::ArrowUp);
    NextFunction, "Navigation", "Next function", Chord::ctrl(Key::ArrowDown);
    Xrefs, "Navigation", "Xrefs to selection", Chord::plain(Key::X);
    FollowPointer, "Navigation", "Follow pointer";
    SearchMemory, "Search", "Search memory", Chord::plain(Key::S);
    SearchText, "Search", "Search program text", Chord::ctrl(Key::F);
    ToggleGraph, "View", "Toggle Listing / Graph", Chord::plain(Key::Space);
    Listing, "View", "Listing";
    Graph, "View", "Function Graph";
    Strings, "View", "Defined Strings";
    Crypto, "View", "FindCrypt";
    Decode, "View", "String Decoder";
    Hex, "View", "Hex / Memory Map";
    References, "View", "References";
    SearchResults, "View", "Search results";
    Types, "View", "Data Type Manager…", Chord::ctrl(Key::T);
    Annotations, "View", "Annotations";
    Console, "View", "Toggle analysis console", Chord::ctrl(Key::Backtick);
    Sidebar, "View", "Toggle sidebar";
    PinDecompiler, "Decompiler", "Pin decompiler tab";
    UnpinDecompiler, "Decompiler", "Unpin decompiler tab";
    ExpandDecompiler, "Decompiler", "Expand all pseudocode";
    Evidence, "Decompiler", "Show decompiler evidence";
    AutoDecompile, "Decompiler", "Automatic decompilation";
    DebugInfo, "Analysis", "Load debug info…";
    LoadPdb, "Analysis", "Load PDB…";
    UnloadPdb, "Analysis", "Unload PDB";
    UseDebugInfo, "Analysis", "Use debug info";
    Analyze, "Analysis", "Auto analyze…";
    ProjectIndex, "Analysis", "Project index…";
    Refresh, "Analysis", "Refresh function";
    Discover, "Analysis", "Discover functions";
    FindStrings, "Analysis", "Find strings";
    FindCrypto, "Analysis", "Find cryptographic constants";
    Rediscover, "Analysis", "Rediscover from scratch";
    Cancel, "Analysis", "Cancel analysis";
    Updates, "Help", "Check for updates…";
    Help, "Help", "Keyboard shortcuts", Chord::plain(Key::F1);
    About, "Help", "About Ghidra Rust";
}

impl Action {
    pub(super) const COUNT: usize = Self::BASE.len() + listing_commands::Action::ALL.len();

    /// Keep the individual drafts beside Edit listing. The dialog owns their
    /// labels, ordering and availability, including architecture restrictions.
    fn all() -> impl Iterator<Item = Self> {
        Self::BASE.iter().copied().flat_map(|action| {
            let drafts = match action {
                Self::EditListing => &listing_commands::Action::ALL[..],
                _ => &[],
            };
            std::iter::once(action).chain(drafts.iter().copied().map(Self::ListingDraft))
        })
    }

    pub(super) fn tab(self) -> Option<Tab> {
        match self {
            Self::Listing => Some(Tab::Listing),
            Self::Graph => Some(Tab::Graph),
            Self::Strings => Some(Tab::Strings),
            Self::Crypto => Some(Tab::Crypto),
            Self::Decode => Some(Tab::Decode),
            Self::Hex => Some(Tab::Hex),
            Self::References => Some(Tab::References),
            Self::SearchResults => Some(Tab::Search),
            _ => None,
        }
    }
}

#[derive(Default)]
pub(super) struct Commands {
    pub bindings: Bindings,
    dialog: Option<dialogs::Dialog>,
}

impl Commands {
    pub fn open(&self) -> bool {
        self.dialog.is_some()
    }

    pub fn tooltip(&self, action: Action) -> String {
        let label = action.label();
        match self.bindings.get(action) {
            Some(_) => format!("{label} ({})", self.bindings.label(action)),
            None => label.to_owned(),
        }
    }
}

impl DesktopApp {
    pub(super) fn active_shortcuts(&self) -> Vec<(String, &'static str)> {
        let keys = &self.commands.bindings;
        Action::all()
            .filter(|&action| self.action_enabled(action) && keys.get(action).is_some())
            .map(|action| (keys.label(action), action.label()))
            .collect()
    }

    /// Recheck the context when invoking an action, including after a
    /// palette has been open while a background operation completes.
    pub(super) fn action_available(&self, action: Action) -> Result<(), String> {
        use Action::*;
        if !self.action_enabled(action) {
            return Err(format!(
                "{} is disabled or unavailable in Extensions",
                action.label()
            ));
        }
        // Canceling a worker start does not start a second file job. Keep
        // the original receiver until its response can be dropped. Keyboard
        // dispatch still yields to every file operation, including that one.
        if action == Cancel && self.opening.is_some() && !self.command_dialog_active() {
            return Ok(());
        }
        if self.navigation_commands_blocked() {
            return Err("Finish the current operation first".into());
        }
        if self.info.is_none()
            && !matches!(
                action,
                Palette
                    | ConfigureKeys
                    | Extensions
                    | Appearance
                    | Layouts
                    | ClassicLayout
                    | Open
                    | OpenMapped
                    | OpenProject
                    | Recovery
                    | Help
                    | About
                    | Updates
                    | Console
                    | Sidebar
                    | AutoDecompile
                    | Annotations
                    | Cancel
            )
            && action.tab().is_none()
        {
            return Err("Open a binary or project first".into());
        }
        let enabled = match action {
            ExportAnnotations | LoadAnnotations if !self.sidecar_supported() => {
                return Err(loader_dialog::PROJECT_REQUIRED.into());
            }
            Save | SaveAs | ExportAnnotations | LoadAnnotations => self.session.is_some(),
            Open | OpenMapped | OpenProject => return self.can_open_program(),
            ImportGhidra if !self.sidecar_supported() => {
                return Err(transfer::MIGRATION_LOADER_ERROR.into());
            }
            ImportGhidra => self.session.is_some() && self.binary_protection.is_some(),
            // A broken or newer settings file disables writes. Analysts
            // must still be able to select a recovery copy explicitly.
            Recovery => !self.preferences.loading(),
            Close => return self.program_switchable(),
            NextProgram | PreviousProgram | ComparePrograms => {
                self.program_switchable()?;
                self.multiple_programs()
            }
            Undo => self.can_undo_edit(),
            Redo => self.can_redo_edit(),
            EditListing => self.listing_selection().is_some(),
            ListingDraft(op) => return self.listing_action_available(op),
            FollowPointer => {
                if self
                    .listing_selection()
                    .and_then(|(pc, _)| self.pointer_destination(pc))
                    .is_none()
                {
                    return Err("Select a defined pointer to a mapped address".into());
                }
                true
            }
            Rename => self.selected.is_some(),
            EditMarks => self.current_comment_address().is_some(),
            Comment | PreComment | PostComment | PlateComment => {
                self.current_comment_address().is_some()
                    || self.comment_origin == super::CommentOrigin::CodeLine(None)
            }
            GoTo | Xrefs => true,
            ApplyType => return self.type_action_available(true),
            Types => return self.type_action_available(false),
            History => !self.history.is_empty(),
            Back => self.history_index > 0,
            Forward => self.history_index + 1 < self.history.len(),
            NextFunction | PreviousFunction => {
                self.adjacent_function(action == NextFunction).is_some()
            }
            SearchMemory | SearchText => self.search_available(),
            SearchResults => self.searches.current.is_some(),
            ToggleGraph => matches!(self.tab, Tab::Graph | Tab::Listing),
            ExpandDecompiler | Evidence if self.docks.decompiler_hidden() => {
                return Err("Show the decompiler in Layouts first".into());
            }
            ExpandDecompiler => self.can_expand_decompiler(),
            Evidence => self.can_toggle_decompiler_evidence(),
            PinDecompiler => self.can_pin_decompiler(),
            UnpinDecompiler => self.can_unpin_decompiler(),
            DebugInfo => {
                self.debug_actions_enabled()
                    && self.info.as_ref().is_some_and(|i| i.format == "Mach-O")
            }
            LoadPdb | UnloadPdb => {
                self.debug_actions_enabled()
                    && self.info.as_ref().is_some_and(|i| i.format == "PE")
                    && (action == LoadPdb || self.debug_path.is_some())
            }
            UseDebugInfo if !self.debug_info_supported() => {
                return Err("DWARF recovery is unavailable for this architecture".into());
            }
            UseDebugInfo => self.debug_actions_enabled(),
            Refresh => self.graph.is_some(),
            Rediscover => self.discovery.is_some() || self.call_index.is_some(),
            Cancel => self.analysis_cancellable(),
            ConfigureKeys | Appearance | Layouts | ClassicLayout | Extensions => {
                self.preferences.ready()
            }
            _ => true,
        };
        enabled
            .then_some(())
            .ok_or_else(|| format!("{} is unavailable here", action.label()))
    }

    pub(super) fn run_action(&mut self, action: Action, context: &egui::Context) {
        use Action::*;
        if let Err(error) = self.action_available(action) {
            self.status = error;
            context.request_repaint();
            return;
        }
        match action {
            Palette => self.commands.dialog = Some(dialogs::Dialog::palette()),
            Extensions => self.extensions.open = true,
            Appearance => self.preferences.edit_appearance(),
            ComparePrograms => self.open_comparison(),
            ConfigureKeys => {
                self.commands.dialog = Some(dialogs::Dialog::editor(self.commands.bindings.clone()))
            }
            Recovery => self.open_recovery_dialog(),
            Open => self.request_intent(Intent::OpenDialog, context),
            OpenMapped => self.choose_loader_input(context),
            OpenProject => self.request_intent(Intent::OpenProjectDialog, context),
            Save | SaveAs => self.save_project(action == SaveAs, context),
            ImportGhidra => self.import_ghidra(context),
            ExportAnnotations => self.save_annotations(context),
            LoadAnnotations => self.request_intent(Intent::LoadAnnotations, context),
            Close => self.request_intent(Intent::Close, context),
            NextProgram | PreviousProgram => self.cycle_program(action == NextProgram, context),
            Undo => self.undo(context),
            Redo => self.redo(context),
            EditListing => self.edit_listing_selection(None),
            ListingDraft(op) => self.edit_listing_selection(Some(op)),
            FollowPointer => {
                if let Some((address, _)) = self.listing_selection() {
                    self.follow_manual_pointer(address, context);
                }
            }
            Rename => self.begin_rename(),
            ApplyType => self.apply_selected_type(),
            Comment => self.begin_comment_edit(),
            PreComment => self.begin_comment_kind(CommentKind::Pre),
            PostComment => self.begin_comment_kind(CommentKind::Post),
            PlateComment => self.begin_comment_kind(CommentKind::Plate),
            EditMarks => self.begin_markings_edit(),
            GoTo => self.begin_go_to(),
            History => self.show_history(),
            Back | Forward => self.history_step(action == Forward, context),
            PreviousFunction | NextFunction => self.step_function(action == NextFunction, context),
            Xrefs => self.show_selection_xrefs(),
            SearchMemory => self.open_search_dialog(DialogKind::Memory),
            SearchText => self.open_search_dialog(DialogKind::Text),
            ToggleGraph => {
                self.comment_origin = super::CommentOrigin::AddressSelection;
                self.flush_cursor_follow(context);
                self.tab = if self.tab == Tab::Listing {
                    Tab::Graph
                } else {
                    Tab::Listing
                };
            }
            Listing | Graph | Strings | Crypto | Decode | Hex | References | SearchResults => {
                if matches!(action, Listing | Graph) {
                    self.comment_origin = super::CommentOrigin::AddressSelection;
                }
                if action == Graph {
                    self.flush_cursor_follow(context);
                }
                self.select_tab(action.tab().expect("view command"));
                if action == Hex {
                    self.focus_hex();
                }
            }
            Types => self.begin_type_manager(),
            Annotations => self.notes.sidebar = !self.notes.sidebar,
            Console => self.console.toggle(),
            Sidebar => self.docks.toggle_sidebar(),
            Layouts => self.edit_layouts(),
            ClassicLayout => self.restore_classic_layout(context),
            ExpandDecompiler => self.expand_decompiler(),
            Evidence => self.toggle_decompiler_evidence(),
            PinDecompiler => self.pin_decompiler(),
            UnpinDecompiler => self.unpin_decompiler(),
            AutoDecompile => self.auto_decompile = !self.auto_decompile,
            DebugInfo | LoadPdb => self.choose_debug_info(context),
            UnloadPdb => {
                self.debug_path = None;
                self.set_debug_info(self.use_debug_info, context);
            }
            UseDebugInfo => self.set_debug_info(!self.use_debug_info, context),
            Analyze => {
                self.analyze_prompt = Some(AnalyzePrompt {
                    generation: self.generation,
                    first_open: false,
                })
            }
            ProjectIndex => self.project_index.open = true,
            Refresh => self.refresh_function(context),
            Discover => self.request(Request::Discover, context),
            FindStrings => self.request(self.string_request(), context),
            FindCrypto => self.request(Request::Crypto, context),
            Rediscover => self.rediscover(context),
            Cancel => self.cancel_analysis(),
            Updates => self.updater.open = true,
            Help => self.help_dialog = Some(crate::help::HelpDialog::Shortcuts),
            About => self.help_dialog = Some(crate::help::HelpDialog::About),
        }
        context.request_repaint();
    }

    pub(super) fn shortcut(&self, event: &egui::Event) -> Option<Action> {
        // A slow startup read must not run a disabled or rebound default.
        if self.preferences.loading() {
            return None;
        }
        // With a program open, dispatch the binding even if its selection
        // expired. run_action reports the reason instead of silently eating
        // T after a decompiler refresh. Focus and modal guards run first.
        self.commands
            .bindings
            .lookup(event)
            .filter(|&action| self.action_enabled(action))
            .filter(|&action| self.info.is_some() || self.action_available(action).is_ok())
    }

    pub(super) fn handle_shortcuts(&mut self, context: &egui::Context) {
        if self.commands.open() {
            self.command_dialog(context);
            return;
        }
        if self.navigation_shortcuts_blocked(context) {
            return;
        }
        #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
        self.live_debugger.shortcuts(context);
        let action = context.input_mut(|input| {
            let (index, action) = input
                .events
                .iter()
                .enumerate()
                .find_map(|(i, event)| self.shortcut(event).map(|a| (i, a)))?;
            input.events.remove(index);
            Some(action)
        });
        if let Some(action) = action {
            self.run_action(action, context);
        }
    }

    fn items(&mut self, ui: &mut egui::Ui, actions: &[Action]) {
        use Action::*;
        for &action in actions {
            if !self.action_enabled(action)
                || (action == SearchResults && self.searches.current.is_none())
            {
                continue;
            }
            let selected = match action {
                Console => self.console.open,
                Annotations => self.notes.sidebar,
                Evidence => self.decompiler_evidence_open(),
                AutoDecompile => self.auto_decompile,
                UseDebugInfo => self.use_debug_info && self.debug_info_supported(),
                _ => action.tab() == Some(self.tab),
            };
            let enabled = self.action_available(action);
            let history;
            let label: &str = match action {
                Undo | Redo => {
                    history = self.history_label(action == Redo);
                    &history
                }
                SearchMemory => "Memory…",
                SearchText => "Program text…",
                SearchResults => "Search",
                _ => action.label(),
            };
            let button = egui::Button::new(label)
                .selected(selected)
                .shortcut_text(self.commands.bindings.label(action));
            let mut response = ui.add_enabled(enabled.is_ok(), button);
            if matches!(action, DebugInfo | LoadPdb) {
                response = response.on_hover_text("Choose a local companion. Verify the PE CodeView GUID and age or the Mach-O UUID before use.");
            }
            if let Err(error) = enabled {
                response.on_disabled_hover_text(error);
            } else if response.clicked() {
                ui.close();
                self.run_action(action, ui.ctx());
                break;
            }
        }
    }

    pub(super) fn command_menus(&mut self, ui: &mut egui::Ui) {
        use Action::*;
        ui.menu_button("File", |ui| {
            self.items(ui, &[Open, OpenMapped, OpenProject]);
            ui.separator();
            self.items(ui, &[Save, SaveAs, Recovery]);
            ui.add_enabled_ui(self.info.is_some() && self.file_job.is_none(), |ui| {
                ui.checkbox(&mut self.embed_binary, "Include binary in project")
                    .on_hover_text("Embed binary for portability; otherwise locate it on reopen.");
            });
            ui.separator();
            self.items(
                ui,
                &[ExportAnnotations, LoadAnnotations, ImportGhidra, Close],
            );
        });
        ui.menu_button("Edit", |ui| {
            self.items(ui, &[Undo, Redo]);
            ui.separator();
            self.items(ui, &[Rename, EditListing]);
            ui.menu_button("Listing actions", |ui| {
                self.items(ui, &listing_commands::Action::ALL.map(ListingDraft));
            });
            self.items(
                ui,
                &[
                    ApplyType,
                    Comment,
                    PreComment,
                    PostComment,
                    PlateComment,
                    EditMarks,
                ],
            );
        });
        ui.menu_button("Navigation", |ui| {
            self.items(ui, &[GoTo, Back, Forward, History, Xrefs, FollowPointer]);
            ui.separator();
            self.items(ui, &[PreviousFunction, NextFunction]);
            self.items(ui, &[PreviousProgram, NextProgram]);
        });
        ui.menu_button("Search", |ui| {
            self.items(ui, &[SearchMemory, SearchText, Extensions])
        });
        ui.menu_button("View", |ui| {
            self.items(
                ui,
                &[
                    Palette,
                    ConfigureKeys,
                    Appearance,
                    Layouts,
                    ClassicLayout,
                    Sidebar,
                    Console,
                ],
            );
            ui.separator();
            self.items(
                ui,
                &[
                    Listing,
                    Graph,
                    Strings,
                    Crypto,
                    Decode,
                    Hex,
                    References,
                    SearchResults,
                ],
            );
            ui.separator();
            self.items(
                ui,
                &[
                    Types,
                    Annotations,
                    AutoDecompile,
                    PinDecompiler,
                    UnpinDecompiler,
                    ExpandDecompiler,
                    Evidence,
                ],
            );
            #[cfg(feature = "test-hooks")]
            ui.checkbox(&mut self.debugger.open, "Debugger simulator");
        });
        ui.menu_button("Analysis", |ui| {
            if let Some(source) = &self.debug_source {
                let description = if source.pdb_age.is_some() {
                    format!("Matching PDB · {} function names", self.debug_names.len())
                } else {
                    "Matching dSYM".to_string()
                };
                ui.weak(description).on_hover_text(source.description());
            }
            if let Some(reason) = self.debug_companion_warning() {
                let warning = if reason.starts_with("PDB indexing") {
                    "Partial PDB index"
                } else {
                    "Debug companion rejected"
                };
                ui.colored_label(theme::WARNING, warning)
                    .on_hover_text(reason);
            }
            if self.info.as_ref().is_some_and(|i| i.format == "PE") {
                self.items(ui, &[LoadPdb]);
                if self.debug_path.is_some() {
                    self.items(ui, &[UnloadPdb]);
                }
            } else {
                self.items(ui, &[DebugInfo]);
            }
            self.items(ui, &[UseDebugInfo, Analyze, ProjectIndex, ComparePrograms]);
            ui.separator();
            self.items(
                ui,
                &[
                    Refresh,
                    Discover,
                    FindStrings,
                    FindCrypto,
                    Rediscover,
                    Cancel,
                ],
            );
        });
        #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
        self.live_debugger.menu(ui);
        ui.menu_button("Help", |ui| self.items(ui, &[Updates, Help, About]));
    }
}

#[cfg(test)]
mod tests;
