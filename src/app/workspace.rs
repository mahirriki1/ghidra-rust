//! A program owns its whole analysis state, channels and egui widget memory.
//! Only the active program may own a worker. Tab IDs are never addresses or
//! file names: two different projects can have identical binaries and PCs.
use super::*;
use crate::save_guards::Capture;
use std::mem::swap;

mod compare;
mod dropped;
pub(super) mod recovery;
mod review;
mod workers;

const MAX_PROGRAMS: usize = 4;
const LIMIT: &str = "Four programs are already open. Close a program first.";

pub(super) fn file_label(path: &Path, width: usize) -> Option<String> {
    let name = crop(&path.file_name()?.to_string_lossy(), width);
    if name.chars().any(theme::label_control) {
        Some(crop(&theme::display_label(&name), width))
    } else {
        Some(name)
    }
}

#[derive(Default)]
pub(super) struct Workspace {
    pub(super) workers: workers::Workers,
    comparison: compare::Comparison,
    /// At most one partially copied inventory across all tabs.
    recovery_capture: Option<recovery::Preparation>,
    /// The active file job can be saving a parked program.
    recovery_job: Option<(u64, u64)>,
    /// Paths explicitly dropped by the user. No image data or open file jobs.
    dropped: Vec<PathBuf>,
    active: u64,
    serial: u64,
    parked: Vec<Parked>,
    /// Until a new open succeeds, an error or cancellation returns to the
    /// unchanged previous program, even if that program had unsaved edits.
    fallback: Option<u64>,
    /// Decisions are scoped to a single Quit attempt. Cancel forgets them.
    discarded: Vec<u64>,
    pub(super) reviewing_quit: bool,
    resume: Option<Request>,
}

struct Parked {
    id: u64,
    program: Box<DesktopApp>,
    widgets: egui::util::IdTypeMap,
    resume: Option<Request>,
}

impl Parked {
    fn new(id: u64, program: DesktopApp) -> Self {
        Self {
            id,
            program: Box::new(program),
            widgets: Default::default(),
            resume: None,
        }
    }
}

impl DesktopApp {
    pub(super) fn other_tab_guards(&self) -> Capture {
        let mut guards = Capture::default();
        // A recorded executable remains protected even when it is not the
        // current static input. Portable traces never supply paths or handles.
        #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
        for app in
            std::iter::once(self).chain(self.workspace.parked.iter().map(|p| p.program.as_ref()))
        {
            for source in app.live_debugger.history.recorded_inputs() {
                guards.binary(Some(source), None);
            }
        }
        self.recovery.protect_source(&mut guards);
        for path in &self.workspace.dropped {
            guards.path(Some(path));
        }
        for slot in &self.workspace.parked {
            let program = &slot.program;
            guards.binary(program.binary_protection.as_ref(), program.info.as_ref());
            guards.path(program.project_path.as_ref());
            program.recovery.protect_source(&mut guards);
            guards.path(program.session_path.as_ref());
        }
        guards
    }

    pub(super) fn program_by_id(&self, id: u64) -> Option<&Self> {
        if id == self.workspace.active {
            Some(self)
        } else {
            self.workspace
                .parked
                .iter()
                .find(|slot| slot.id == id)
                .map(|slot| slot.program.as_ref())
        }
    }

    pub(super) fn active_program_id(&self) -> u64 {
        self.workspace.active
    }

    pub(super) fn multiple_programs(&self) -> bool {
        !self.workspace.parked.is_empty()
    }

    pub(super) fn program_label(&self) -> String {
        self.project_path
            .as_deref()
            .or_else(|| self.info.as_ref().map(|i| Path::new(&i.path)))
            .or(self.binary_path.as_deref())
            .and_then(|path| file_label(path, 48))
            .unwrap_or_else(|| "Opening…".to_owned())
    }

    /// Two open projects may have both the same basename and the same image.
    /// Keep the workspace number visible even when a quit prompt changes tabs.
    pub(super) fn save_prompt(&self, ui: &mut egui::Ui) {
        let label = self.program_label();
        if !self.multiple_programs() {
            ui.label(format!("Save {label} before continuing?"));
            return;
        }
        let number = self.workspace.active + 1;
        ui.label(format!(
            "Save program {number} ({label}) before continuing?"
        ));
        if let Some(path) = self.project_path.as_ref().or(self.binary_path.as_ref()) {
            let text = theme::display_label(&crop(&path.to_string_lossy(), 512));
            ui.set_max_width((ui.ctx().content_rect().width() - 60.).clamp(300., 520.));
            ui.add(egui::Label::new(RichText::new(&text).weak()).truncate())
                .on_hover_text(text);
        }
    }

    fn program_names(&self) -> Vec<(u64, String)> {
        let mut names: Vec<_> = self
            .workspace
            .parked
            .iter()
            .map(|slot| (slot.id, slot.program.as_ref()))
            .chain(std::iter::once((self.workspace.active, self)))
            .map(|(id, program)| {
                (
                    id,
                    format!(
                        "{}  {}{}",
                        id + 1,
                        program.program_label(),
                        if program.dirty() { " *" } else { "" }
                    ),
                )
            })
            .collect();
        names.sort_unstable_by_key(|(id, _)| *id);
        names
    }

    pub(super) fn other_program_names(&self) -> impl Iterator<Item = (u64, String)> {
        self.program_names()
            .into_iter()
            .filter(|(id, _)| *id != self.workspace.active)
    }

    pub(super) fn program_switchable(&self) -> Result<(), String> {
        if self.navigation_commands_blocked()
            || self.updater.installing()
            || self.deferred_restore.is_some()
            || self.opening_project.is_some()
            || self.signature_replay.is_some()
            || self.after_save.is_some()
            || self
                .graph_preparation
                .awaits(|c| matches!(c, graph_preparation::Continuation::Saved(_)))
        {
            return Err("Finish the current operation before changing programs".into());
        }
        #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
        if self.live_debugger.history.verifying() {
            return Err("Finish or cancel coverage verification before changing programs".into());
        }
        #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
        if self.info.is_some()
            && self
                .live_debugger
                .snapshot()
                .is_some_and(|s| s.status != crate::debugger::live::Status::Ended)
        {
            return Err("End the local debug session before changing programs".into());
        }
        Ok(())
    }

    pub(super) fn can_open_program(&self) -> Result<(), String> {
        self.program_switchable()?;
        if self.info.is_some() && self.workspace.parked.len() + 1 >= MAX_PROGRAMS {
            return Err(LIMIT.into());
        }
        Ok(())
    }

    pub(super) fn program_tabs(&mut self, ui: &mut egui::Ui) {
        self.dropped_choices(ui);
        if !self.multiple_programs() {
            return;
        }
        let mut selected = self.workspace.active;
        let names = self.program_names();
        let tabs: Vec<_> = names
            .iter()
            .map(|(id, name)| (*id, name.as_str()))
            .collect();
        let available = self.program_switchable();
        let changed = ui.add_enabled_ui(available.is_ok(), |ui| {
            theme::dock_tabs(ui, &mut selected, &tabs, None, |_| {})
        });
        if let Err(reason) = available {
            changed.response.on_disabled_hover_text(reason);
        } else if changed.inner {
            self.activate_program(selected, ui.ctx());
        }
    }

    pub(super) fn cycle_program(&mut self, forward: bool, context: &egui::Context) {
        let names = self.program_names();
        let Some(index) = names
            .iter()
            .position(|(id, _)| *id == self.workspace.active)
        else {
            return;
        };
        let offset = if forward { 1 } else { names.len() - 1 };
        self.activate_program(names[(index + offset) % names.len()].0, context);
    }

    pub(super) fn activate_program(&mut self, id: u64, context: &egui::Context) {
        if let Err(message) = self.program_switchable() {
            self.status = message;
            return;
        }
        self.switch_to(id, false, context);
    }

    fn switch_to(&mut self, id: u64, close: bool, context: &egui::Context) {
        let Some(index) = self.workspace.parked.iter().position(|p| p.id == id) else {
            return;
        };
        let slot = self.workspace.parked.remove(index);
        self.exchange(slot, close, context);
    }

    /// A queued graph or decompilation may be the only way to populate the
    /// current selection. Resume that one missing component through the normal
    /// identity-checked Open path. Do not resume background scans or searches.
    fn interrupted_view(&self) -> Option<Request> {
        let entry = self.result_scope?;
        let mut requests = self
            .pending
            .iter()
            .map(|p| &p.request)
            .chain(self.queue.iter().map(|q| &q.request));
        if self.graph.is_none()
            && self.data_location.is_none()
            && (self.index_tasks.reading(self.active_program_id(), entry)
                || requests
                    .clone()
                    .any(|r| matches!(r, Request::Graph { address } if *address == entry)))
        {
            return Some(Request::Graph { address: entry });
        }
        if self.view().is_some_and(|view| view.address == entry)
            && self.code.is_none()
            && (self.preparing_baseline.is_some()
                || requests.any(|request| match request {
                    Request::Decompile { address } => *address == entry,
                    // A rename clears the old pseudocode before the worker
                    // acknowledges it and requests the replacement.
                    Request::Rename { .. } => {
                        self.data_location.is_none() && self.wants_decompilation(entry)
                    }
                    _ => false,
                }))
        {
            return Some(Request::Decompile { address: entry });
        }
        None
    }

    fn exchange(&mut self, mut slot: Parked, close: bool, context: &egui::Context) {
        debug_assert!(slot.program.workspace.parked.is_empty());
        debug_assert!(slot.program.client.is_none());
        self.forget_drawn_panes();
        let incoming = slot.resume.take();
        let outgoing = self
            .workspace
            .resume
            .take()
            .or_else(|| self.interrupted_view());
        let canceled =
            self.discovery_running || self.analysis_plan.is_some() || self.index_tasks.busy();
        self.cancel_project_index();
        self.cancel_search();
        self.stop_worker();
        self.program.follow = None;
        self.listing_cursor = Default::default();
        self.menus = Default::default();
        if canceled {
            self.status = "Background analysis stopped when switching programs".into();
        }
        // Egui's text undo, scroll and selection state can use the same IDs
        // for unrelated programs. Exchange it too, without cloning user text.
        context.stop_dragging();
        if egui::DragAndDrop::has_payload_of_type::<theme::DockPane>(context) {
            egui::DragAndDrop::clear_payload(context);
        }
        context.memory_mut(|m| {
            m.stop_text_input();
            swap(&mut m.data, &mut slot.widgets);
        });
        let other = &mut *slot.program;
        swap(self, other);
        // These are the only application-wide fields. All analysis channels,
        // history, saved/dirty revisions and pin lists stay with their owner.
        swap(&mut self.workspace, &mut other.workspace);
        swap(&mut self.index_tasks, &mut other.index_tasks);
        swap(&mut self.commands, &mut other.commands);
        swap(&mut self.console, &mut other.console);
        self.console.program_changed();
        swap(&mut self.extensions, &mut other.extensions);
        swap(&mut self.docks, &mut other.docks);
        swap(&mut self.preferences, &mut other.preferences);
        self.reconcile_tools(false);
        swap(&mut self.updater, &mut other.updater);
        swap(&mut self.restart, &mut other.restart);
        swap(&mut self.workspace.active, &mut slot.id);
        self.docks.reapply();
        if !close {
            slot.resume = outgoing;
            self.workspace.parked.push(slot);
        }
        self.workspace.resume = incoming;
        self.resume_program(context);
        context.request_repaint();
    }

    pub(super) fn resume_program(&mut self, context: &egui::Context) {
        if !self.workspace.reviewing_quit
            && self.file_job.is_none()
            && self.opening.is_none()
            && let Some(request) = self.workspace.resume.take()
        {
            self.request(request, context);
        }
    }

    fn open_program_id(&self, path: &Path, project: bool) -> Option<u64> {
        self.open_interpretation_id(path, project, &Default::default())
    }

    pub(super) fn open_interpretation_id(
        &self,
        path: &Path,
        project: bool,
        choice: &loader_dialog::Selection,
    ) -> Option<u64> {
        let already_open = |app: &Self| {
            if project {
                app.project_path.as_deref() == Some(path)
            } else {
                app.project_path.is_none()
                    && app.binary_path.as_deref() == Some(path)
                    && app.info.as_ref().is_some_and(|info| {
                        info.loader == choice.loader
                            && choice.source.as_ref().is_none_or(|source| {
                                app.binary_protection
                                    .as_ref()
                                    .is_some_and(|p| source.matches(p, info))
                            })
                    })
            }
        };
        if already_open(self) {
            return Some(self.workspace.active);
        }
        self.workspace
            .parked
            .iter()
            .find(|p| already_open(&p.program))
            .map(|p| p.id)
    }

    /// All user-selected files open alongside an existing program. The
    /// single-program replacement intent remains guarded for internal callers.
    pub(super) fn open_program(&mut self, path: PathBuf, project: bool, ctx: &egui::Context) {
        self.open_interpretation(path, project, Default::default(), ctx);
    }

    pub(super) fn open_interpretation(
        &mut self,
        path: PathBuf,
        project: bool,
        choice: loader_dialog::Selection,
        ctx: &egui::Context,
    ) {
        self.open_program_source(path, project, choice, None, ctx);
    }

    fn open_program_source(
        &mut self,
        path: PathBuf,
        project: bool,
        choice: loader_dialog::Selection,
        recovery: Option<Box<recovery::Source>>,
        ctx: &egui::Context,
    ) {
        if let Err(error) = self.program_switchable() {
            self.status = error;
            return;
        }
        if !choice.loader.automatic() && choice.source.is_none() {
            self.status = "Choose the input again to verify its contents.".into();
            return;
        }
        let project = project || (choice.loader.automatic() && is_project_path(&path));
        if let Some(id) = self.open_interpretation_id(&path, project, &choice) {
            self.workspace.dropped.retain(|p| p != &path);
            self.activate_program(id, ctx);
            return;
        }
        if let Err(error) = self.can_open_program() {
            self.status = error;
            return;
        }
        self.workspace.dropped.retain(|p| p != &path);
        if self.info.is_some() {
            self.workspace.serial += 1;
            self.workspace.fallback = Some(self.workspace.active);
            self.exchange(
                Parked::new(self.workspace.serial, Self::empty(None)),
                false,
                ctx,
            );
        }
        self.recovery.opening = recovery;
        if !choice.loader.automatic() {
            self.start_loaded_at(path, false, None, self.request_origin(), ctx, choice);
            return;
        }
        self.request_intent(
            if project {
                Intent::OpenProjectPath(path)
            } else {
                Intent::OpenPath(path)
            },
            ctx,
        );
    }

    pub(super) fn settle_program_open(&mut self, context: &egui::Context) {
        if self.file_job.is_some() || self.opening.is_some() {
            return;
        }
        if self.opening_project.is_none() {
            self.recovery.finish_open_attempt();
        }
        if let Some(id) = self.workspace.fallback.take()
            && self.info.is_none()
        {
            let message = std::mem::take(&mut self.status);
            self.switch_to(id, true, context);
            self.status = message;
        }
    }

    pub(super) fn close_program(&mut self, context: &egui::Context) {
        if let Some(slot) = self.workspace.parked.last() {
            self.switch_to(slot.id, true, context);
        } else {
            self.forget_drawn_panes();
            self.clear_binary();
            self.reset_tool_tabs();
            #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
            {
                // Close is disabled during a live session. Ended sessions,
                // retained traces and launch settings belong to this tab.
                self.live_debugger = Default::default();
                self.debug_follow = Default::default();
            }
            // This is the one case where the same DesktopApp survives its
            // program. Retire private data even when the next image supplies
            // no symbol table or debug companion to replace it.
            self.symbol_names = None;
            self.symbol_fetch = None;
            self.symbol_failed = None;
            self.peer_functions = None;
            self.debug_source = None;
            self.debug_names = Vec::new();
            self.debug_path = None;
            self.debug_state.clear();
            self.debug_skip.clear();
            self.debug_open_override = None;
            self.debug_fallback_pending = false;
            self.comment_rows = Default::default();
            self.menus = Default::default();
            self.function_filter.clear();
            self.filter_query.clear();
            self.linkage_filters = Default::default();
            self.string_filter.clear();
            self.go_error = None;
            self.address.clear();
            context.memory_mut(|m| {
                m.stop_text_input();
                m.data = Default::default();
            });
            self.docks.reapply();
        }
    }

    pub(super) fn viewport_close(&mut self, context: &egui::Context) {
        if !context.input(|i| i.viewport().close_requested()) || self.quit_confirmed {
            return;
        }
        if let Err(reason) = self.program_switchable() {
            self.status = reason;
            context.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            return;
        }
        if self.needs_confirmation(&Intent::Quit)
            || self
                .workspace
                .parked
                .iter()
                .any(|p| p.program.needs_confirmation(&Intent::Quit))
        {
            context.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.workspace.discarded.clear();
            self.workspace.reviewing_quit = true;
            self.request_intent(Intent::Quit, context);
        }
    }

    pub(super) fn continue_quit(&mut self, context: &egui::Context) {
        self.workspace.reviewing_quit = true;
        if self.needs_confirmation(&Intent::Quit) {
            self.workspace.discarded.push(self.workspace.active);
        }
        if let Some(next) = self.workspace.parked.iter().find(|p| {
            !self.workspace.discarded.contains(&p.id) && p.program.needs_confirmation(&Intent::Quit)
        }) {
            // A canceled Quit must leave even previously discarded programs
            // available. No program is actually closed until the final answer.
            let id = next.id;
            self.switch_to(id, false, context);
            self.intent = Some(Intent::Quit);
        } else {
            self.quit_confirmed = true;
            context.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    pub(super) fn cancel_intent(&mut self) {
        self.intent = None;
        self.workspace.reviewing_quit = false;
        self.workspace.discarded.clear();
    }
}

#[cfg(test)]
mod tests;
