mod record;
pub(crate) mod timeline;
mod views;
mod workspace;
use super::live::{Command, LiveSession, Snapshot, Status, Target};
use crate::theme::{self, icons::Icon};
use eframe::egui::{self, Key, Modifiers};
use std::time::Duration;

#[derive(Default)]
pub(crate) struct LivePanel {
    open: bool,
    collapsed: bool,
    analysis: bool,
    library: bool,
    pub(crate) session_epoch: u64,
    pub(crate) manual: bool,
    pub(crate) static_request: Option<(u64, u64)>,
    pub(crate) mapping: String,
    pub(crate) recent: std::collections::VecDeque<(u64, u64, u64)>,
    views: views::Views,
    attach: bool,
    program: String,
    pid: String,
    args: String,
    directory: String,
    env: String,
    session: Option<LiveSession>,
    #[cfg(target_os = "linux")]
    wsl_redraw: Option<WslRedraw>,
    error: Option<String>,
    setup_recording: Option<record::Setup>,
    pub(crate) history: timeline::Timeline,
}

// WSLg can leave the penultimate frame visible when a burst of repaints
// ends. Keep a delayed redraw scheduled through that burst, then go idle.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct WslRedraw {
    revision: u64,
    mapping: String,
    until: f64,
}

#[cfg(target_os = "linux")]
impl WslRedraw {
    fn observe(&mut self, ctx: &egui::Context, revision: u64, mapping: &str) {
        let now = ctx.input(|input| input.time);
        // Static verification can finish after the stop has been displayed.
        if revision != self.revision || mapping != self.mapping {
            self.revision = revision;
            mapping.clone_into(&mut self.mapping);
            self.until = now + 0.14;
        }
        if now < self.until {
            ctx.request_repaint_after_secs(((self.until - now) as f32).max(0.04));
        }
    }
}

impl Drop for LivePanel {
    fn drop(&mut self) {
        if let Some(session) = &mut self.session {
            session.shutdown();
        }
    }
}

impl LivePanel {
    pub(crate) fn snapshot(&self) -> Option<Snapshot> {
        self.session.as_ref().map(LiveSession::snapshot)
    }

    pub(crate) fn unexported_recordings(&self) -> bool {
        let latest = self.session.as_ref().and_then(|s| s.recording().trace);
        self.history.needs_export(latest.as_ref())
    }

    pub fn menu(&mut self, ui: &mut egui::Ui) {
        if ui.button("Debug").clicked() {
            self.history.open = false;
            self.open = true;
            self.collapsed = false;
            self.analysis = false;
        }
    }

    pub fn workspaces(&mut self, ui: &mut egui::Ui, enabled: bool) {
        let snapshot = self.snapshot();
        let recording = self
            .session
            .as_ref()
            .map(LiveSession::recording)
            .unwrap_or_default();
        self.history.observe(self.session_epoch, &recording);
        let live = self.open && !self.analysis;
        if Icon::Analysis
            .button(ui, "Analysis", enabled, !live && !self.history.open)
            .clicked()
        {
            self.history.open = false;
            self.open = snapshot.is_some();
            self.analysis = true;
        }
        if Icon::Debug
            .button(ui, "Debug", enabled, live && !self.history.open)
            .clicked()
        {
            self.history.open = false;
            self.analysis = false;
            self.open = true;
            self.collapsed = false;
        }
        let ready = snapshot.as_ref().is_none_or(|s| {
            !s.pending
                && matches!(s.status, Status::Paused(_) | Status::Ended)
                && recording.trace.is_some()
        });
        let tip = if ready {
            "Timeline · browse recorded stops"
        } else {
            "Timeline · record stops and pause first"
        };
        if Icon::Timeline
            .button(ui, tip, enabled && ready, self.history.open)
            .clicked()
            && !self.history.open
        {
            if let Some(s) = &snapshot {
                self.cancel_preview(s);
                self.static_request = None;
            }
            self.history.enter();
            if !self.history.open {
                self.open = true;
                self.history.file = Some(timeline::FileAction::Open);
            }
        }
    }

    pub fn show(&mut self, ctx: &egui::Context, enabled: bool, source: Option<&std::path::Path>) {
        self.recording_dialog(ctx, enabled);
        if !self.open || self.session.is_some() || self.history.open {
            return;
        }
        let mut open = true;
        egui::Window::new(if cfg!(windows) {
            "Start debugging · Windows x64"
        } else {
            "Start debugging · Linux GDB"
        })
        .open(&mut open)
        .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
        .default_width(480.)
        .show(ctx, |ui| {
            ui.add_enabled_ui(enabled, |ui| self.setup(ui, source));
            if let Some(e) = &self.error {
                ui.colored_label(theme::ERROR, e);
            }
        });
        self.open = open;
    }

    pub fn expanded(&self) -> bool {
        // Only the live inspector has a collapse toggle. A trace opened from
        // New session can inherit a collapsed inspector from the last run.
        self.history.open
            || (self.open && self.session.is_some() && !self.collapsed && !self.analysis)
    }

    pub fn toolbar(&mut self, ui: &mut egui::Ui, enabled: bool) {
        if self.history.open {
            egui::Panel::top("debug-controls")
                .frame(theme::toolbar_frame(ui.style()))
                .show(ui, |ui| {
                    ui.add_enabled_ui(enabled, |ui| {
                        if self.history.toolbar(ui, self.snapshot().as_ref()) {
                            self.open = self.session.is_some();
                            self.analysis = false;
                        }
                    });
                });
        }
    }

    pub fn control_width(&self) -> f32 {
        if self.session.is_some() && !self.history.open {
            // Keep the transport in one group when the Go field occupies
            // most of a narrow window.
            462.
        } else {
            0.
        }
    }

    pub fn controls(&mut self, ui: &mut egui::Ui, enabled: bool) {
        let Some(s) = self.snapshot() else { return };
        #[cfg(target_os = "linux")]
        if let Some(redraw) = &mut self.wsl_redraw {
            redraw.observe(ui.ctx(), s.revision, &self.mapping);
        }
        if let Some(view) = &s.view
            && !s.pending
            && matches!(s.status, Status::Paused(_))
        {
            self.views.observe(s.revision, view);
        }
        if self.history.open || !self.open {
            return;
        }
        // A preview reply can arrive after the inspector was hidden.
        if self.analysis || self.collapsed || self.views.output() {
            self.cancel_preview(&s);
        }
        let recording = self
            .session
            .as_ref()
            .map(LiveSession::recording)
            .unwrap_or_default();
        if self.compact() {
            self.transport(ui, enabled, &s);
            return;
        }
        if ui.available_size_before_wrap().x < self.control_width()
            && ui.max_rect().width() >= self.control_width()
        {
            ui.end_row();
        }
        ui.spacing_mut().item_spacing.x = 3.;
        let (color, state) = match s.status {
            Status::Paused(r) => (
                theme::WARNING,
                format!(
                    "{}  {:08x}",
                    if s.message == "breakpoint-hit" {
                        "Breakpoint"
                    } else {
                        "Paused"
                    },
                    r.rip
                ),
            ),
            Status::Running => (theme::EDGE_TRUE, "Running".into()),
            Status::Starting => (theme::BLUE, "Starting".into()),
            Status::Ended => (theme::MUTED, "Ended".into()),
        };
        ui.separator();
        // A paused/running transition must not slide Stop under the pointer.
        ui.add_sized(
            [180., theme::ROW_HEIGHT],
            egui::Label::new(egui::RichText::new(state).monospace().color(color)).truncate(),
        )
        .on_hover_text(format!(
            "{}\n{}",
            s.message,
            match s.status {
                Status::Paused(r) => format!("RIP {:#x}", r.rip),
                _ => String::new(),
            }
        ));
        ui.add_enabled_ui(enabled, |ui| {
            if s.status == Status::Ended {
                self.record_controls(ui, &s, &recording);
                self.end_controls(ui);
                if self.analysis || self.collapsed {
                    ui.label(&s.message);
                }
            } else {
                self.execution_controls(ui, &s);
                ui.separator();
                if Icon::Follow
                    .button(ui, "Follow RIP", true, !self.manual)
                    .clicked()
                {
                    self.manual = !self.manual;
                }
                self.record_controls(ui, &s, &recording);
                if s.pending {
                    ui.spinner();
                }
            }
            if !(self.views.classic() && self.expanded())
                && Icon::Inspector
                    .button(ui, "Show or hide debug inspector", true, self.expanded())
                    .clicked()
            {
                self.collapsed = self.expanded();
                self.analysis = false;
                if self.collapsed {
                    self.cancel_preview(&s);
                }
            }
            if self.views.classic() && self.expanded() {
                self.views.layout_menu(
                    ui,
                    !s.pending && s.view.as_ref().is_none_or(|v| v.tools.preview.is_none()),
                    &mut self.collapsed,
                );
            }
            if let Some(e) = &self.error {
                ui.colored_label(theme::ERROR, e);
            }
        });
    }

    fn execution_controls(&mut self, ui: &mut egui::Ui, s: &Snapshot) {
        for (cmd, icon, label) in [
            if s.status == Status::Running {
                (Command::Pause, Icon::Pause, "Pause (F6)")
            } else {
                (Command::Resume, Icon::Resume, "Continue (F5)")
            },
            (Command::Next, Icon::Over, "Step over (F10)"),
            (Command::Step, Icon::Into, "Step into (F11)"),
            (Command::Finish, Icon::Out, "Step out (Shift+F11)"),
            if s.attached {
                (Command::Detach, Icon::Detach, "Detach (Shift+F5)")
            } else {
                (Command::Terminate, Icon::Stop, "Stop (Shift+F5)")
            },
        ] {
            if icon.button(ui, label, s.allows(&cmd), false).clicked() {
                self.request(s, cmd);
            }
        }
    }

    fn started(&mut self, session: LiveSession, ctx: &egui::Context) {
        self.session_epoch = self.session_epoch.wrapping_add(1);
        #[cfg(target_os = "linux")]
        {
            self.wsl_redraw = std::env::var_os("WSL_DISTRO_NAME").map(|_| WslRedraw::default());
        }
        self.setup_recording = None;
        self.views = views::Views::default();
        self.analysis = false;
        self.library = false;
        self.mapping.clear();
        self.static_request = None;
        self.collapsed = false;
        self.session = Some(session);
        self.error = None;
        ctx.request_repaint();
    }

    pub fn session_sidebar(&mut self, ui: &mut egui::Ui, enabled: bool) -> bool {
        if self.analysis || self.history.open || !self.open {
            return false;
        }
        let Some(s) = self.snapshot() else {
            return false;
        };
        theme::dock_tabs(
            ui,
            &mut self.library,
            &[(false, "Session"), (true, "Browser")],
            None,
            |_| {},
        );
        if self.library {
            return false;
        }
        if let Some(pid) = s.pid {
            ui.weak(format!("PID {pid}")).on_hover_text(&self.program);
        }
        if let Some(view) = s
            .view
            .as_ref()
            .filter(|_| matches!(s.status, Status::Paused(_)))
        {
            if let Some(action) = ui
                .add_enabled_ui(
                    enabled && !s.pending && view.tools.preview.is_none(),
                    |ui| self.views.sidebar(ui, view, &mut self.collapsed),
                )
                .inner
            {
                self.collapsed = false;
                self.request(&s, Command::Inspect(action));
            }
        } else {
            ui.label(&s.message);
        }
        true
    }

    pub fn dock(&mut self, ui: &mut egui::Ui, enabled: bool) {
        let max = (ui.available_height() * 0.62).max(150.);
        egui::Panel::bottom("debug-inspection")
            .default_size(254.)
            .size_range(150.0..=max)
            .resizable(true)
            .frame(theme::view_frame())
            .show(ui, |ui| {
                // Keep the chosen height across short output and empty tabs.
                ui.set_min_height(ui.available_height());
                ui.add_enabled_ui(enabled, |ui| {
                    if self.history.open {
                        self.history.show(ui);
                        return;
                    }
                    let Some(s) = self.snapshot() else { return };
                    if let (Status::Paused(r), Some(v)) = (s.status, &s.view) {
                        ui.horizontal_wrapped(|ui| {
                            ui.colored_label(theme::WARNING, &s.message);
                            ui.weak(format!("T{} · Frame {}", v.thread, v.frame));
                            ui.separator();
                            ui.label(&self.mapping);
                            if !self.recent.is_empty() {
                                ui.menu_button("Recent stops", |ui| {
                                    ui.weak("Verified stops · newest first");
                                    for (stop, pc, block) in self.recent.iter().rev() {
                                        ui.monospace(format!(
                                            "#{stop}  {pc:#x}   block {block:#x}"
                                        ));
                                    }
                                });
                            }
                        });
                        let action = ui
                            .add_enabled_ui(!s.pending, |ui| self.views.show(ui, v, r.rip))
                            .inner;
                        self.dispatch(&s, action);
                        if !self.views.output() {
                            return;
                        }
                    }
                    self.console(ui, &s);
                });
            });
    }
    fn end_controls(&mut self, ui: &mut egui::Ui) {
        if let Some(session) = &self.session
            && session.can_relaunch()
            && Icon::Restart
                .button(ui, "Relaunch with breakpoints", true, false)
                .clicked()
        {
            match session.relaunch() {
                Ok(next) => self.started(next, ui.ctx()),
                Err(e) => self.error = Some(e.to_string()),
            }
        }
        let new = Icon::Add.button(ui, "New session", true, false).clicked();
        if new
            || Icon::Close
                .button(ui, "Close session", true, false)
                .clicked()
        {
            self.session = None;
            self.static_request = None;
            self.error = None;
            self.open = new;
            self.analysis = false;
        }
    }

    fn console(&self, ui: &mut egui::Ui, s: &Snapshot) {
        if !s.attached || cfg!(windows) || self.views.output() || s.status == Status::Ended {
            // Console text can arrive without a change of state.
            // Refresh it at a bounded rate only while it is visible.
            if s.status != Status::Ended {
                ui.ctx().request_repaint_after(Duration::from_millis(60));
            }
            ui.weak(if cfg!(windows) {
                "Debug strings and logpoints · last 32 KiB"
            } else if s.attached {
                "Logpoints · last 32 KiB"
            } else {
                "Program output and logpoints · last 32 KiB"
            });
            if !matches!(s.status, Status::Paused(_)) {
                ui.label(&s.message);
            }
            egui::ScrollArea::both()
                .id_salt("debug-output")
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    if let Some(session) = &self.session {
                        ui.monospace(session.output());
                    }
                });
        } else {
            ui.label(&s.message);
        }
    }

    fn dispatch(&mut self, s: &Snapshot, action: Option<super::live::Inspect>) {
        if let Some(action) = action {
            self.request(s, Command::Inspect(action));
        }
        if let Some(pc) = self.views.run_to.take() {
            self.request(s, Command::RunTo(pc));
        }
        if let Some(pc) = self.views.open_static.take() {
            self.request(s, Command::Inspect(super::live::Inspect::Listing(pc)));
            if self.error.is_none() {
                self.manual = true;
                self.static_request = Some((pc, s.revision + 1));
            }
        }
    }

    fn setup(&mut self, ui: &mut egui::Ui, source: Option<&std::path::Path>) {
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.attach, false, "Launch");
            ui.selectable_value(&mut self.attach, true, "Attach");
            ui.separator();
            self.history.offline_controls(ui);
        });
        self.history.offline_notice(ui);
        ui.separator();
        if self.attach {
            ui.label("Local PID · only attach to a process you control");
            ui.add(egui::TextEdit::singleline(&mut self.pid).char_limit(10));
            ui.label("Attaching pauses the process. Detach to leave it running.");
        } else {
            ui.horizontal(|ui| {
                ui.label("Executable · absolute path");
                if let Some(path) = source.and_then(|p| p.to_str())
                    && ui
                        .small_button("Use open file")
                        .on_hover_text(path)
                        .clicked()
                {
                    self.program = path.into();
                }
            });
            ui.add(
                egui::TextEdit::singleline(&mut self.program)
                    .desired_width(f32::INFINITY)
                    .char_limit(4096),
            );
            ui.label("Arguments · one per line, no shell quoting");
            ui.add(
                egui::TextEdit::multiline(&mut self.args)
                    .desired_rows(2)
                    .desired_width(f32::INFINITY)
                    .char_limit(16384),
            );
            ui.label("Working directory · blank to inherit");
            ui.add(
                egui::TextEdit::singleline(&mut self.directory)
                    .desired_width(f32::INFINITY)
                    .char_limit(4096),
            );
            ui.label("Environment overrides · one NAME=value per line");
            ui.add(
                egui::TextEdit::multiline(&mut self.env)
                    .desired_rows(2)
                    .desired_width(f32::INFINITY)
                    .char_limit(16384),
            );
            ui.colored_label(ui.visuals().warn_fg_color,"Runs with your user permissions outside the analysis sandbox. Choose a trusted executable.");
        }
        if ui
            .button(if self.attach {
                "Attach and pause"
            } else {
                "Launch to program entry"
            })
            .clicked()
        {
            let target = if self.attach {
                Target::Attach(self.pid.trim().parse().unwrap_or(0))
            } else {
                Target::Launch {
                    program: self.program.clone().into(),
                    arguments: self.args.lines().map(str::to_owned).collect(),
                    directory: (!self.directory.is_empty()).then(|| self.directory.clone().into()),
                    environment: self
                        .env
                        .lines()
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect(),
                }
            };
            let wake = ui.ctx().clone();
            match LiveSession::start_notifying(target, move || wake.request_repaint()) {
                Ok(session) => self.started(session, ui.ctx()),
                Err(e) => self.error = Some(e.to_string()),
            }
        }
    }
    fn cancel_preview(&mut self, s: &Snapshot) {
        if !s.pending && s.view.as_ref().is_some_and(|v| v.tools.preview.is_some()) {
            self.request(s, Command::Inspect(super::live::Inspect::Cancel));
        }
    }
    fn request(&mut self, s: &Snapshot, cmd: Command) {
        self.static_request = None;
        if let Some(session) = &self.session {
            self.error = session
                .request_at(s.revision, cmd)
                .err()
                .map(|e| e.to_string());
        }
    }
    pub(crate) fn console_control(&mut self, state: &Snapshot, cmd: Command) -> Result<(), String> {
        if self.history.open || self.setup_recording.is_some() || !state.allows(&cmd) {
            return Err("Control unavailable in this debugger state".into());
        }
        self.request(state, cmd);
        self.error.clone().map_or(Ok(()), Err)
    }

    pub fn shortcuts(&mut self, ctx: &egui::Context) {
        if !self.open || self.history.open || self.setup_recording.is_some() {
            return;
        }
        let Some(state) = self.session.as_ref().map(LiveSession::snapshot) else {
            return;
        };
        let action = ctx.input(|i| {
            i.events.iter().find_map(|event| {
                let egui::Event::Key {
                    pressed: true,
                    repeat: false,
                    key,
                    modifiers,
                    ..
                } = event
                else {
                    return None;
                };
                match (*key, *modifiers) {
                    (Key::F5, Modifiers::NONE) => Some(Command::Resume),
                    (Key::F6, Modifiers::NONE) => Some(Command::Pause),
                    (Key::F9, Modifiers::NONE) if !self.views.output() && self.expanded() => state
                        .view
                        .as_deref()
                        .and_then(|v| self.views.f9(v))
                        .map(Command::Inspect),
                    (Key::F10, Modifiers::NONE) => Some(Command::Next),
                    (Key::F11, Modifiers::NONE) => Some(Command::Step),
                    (Key::F11, Modifiers::SHIFT) => Some(Command::Finish),
                    (Key::F5, Modifiers::SHIFT) => Some(if state.attached {
                        Command::Detach
                    } else {
                        Command::Terminate
                    }),
                    _ => None,
                }
            })
        });
        if let Some(cmd) = action
            && state.allows(&cmd)
        {
            self.request(&state, cmd);
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn delayed_redraw_survives_busy_frames_and_stops_after_each_change() {
    let ctx = egui::Context::default();
    let mut redraw = WslRedraw::default();
    let mut frame = |time, revision, mapping, busy| {
        let input = egui::RawInput {
            time: Some(time),
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| {
            if busy {
                ui.ctx().request_repaint();
            }
            redraw.observe(ui.ctx(), revision, mapping);
        });
        output.textures_delta.clear();
        output.viewport_output[&egui::ViewportId::ROOT].repaint_delay
    };
    let delayed = |delay: Duration| !delay.is_zero() && delay < Duration::from_millis(250);
    frame(0.0, 1, "Checking image", true);
    frame(0.02, 1, "Checking image", false);
    assert!(delayed(frame(0.04, 1, "Checking image", false)));
    assert_eq!(frame(0.3, 1, "Checking image", false), Duration::MAX);
    assert!(delayed(frame(0.5, 1, "Static 0x1054", false)));
    assert_eq!(frame(0.8, 1, "Static 0x1054", false), Duration::MAX);
    assert!(delayed(frame(1.0, 2, "Static 0x1054", false)));
    assert_eq!(frame(1.3, 2, "Static 0x1054", false), Duration::MAX);
}
