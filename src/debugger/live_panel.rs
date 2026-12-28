mod record;
pub(crate) mod timeline;
mod views;
use super::live::{Command, LiveSession, Snapshot, Status, Target};
use crate::theme;
use eframe::egui::{self, Key, Modifiers};
use std::time::Duration;

#[derive(Default)]
pub(crate) struct LivePanel {
    open: bool,
    collapsed: bool,
    output: bool,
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

    pub fn menu(&mut self, ui: &mut egui::Ui) {
        let text = match self.session.as_ref().map(|s| s.snapshot().status) {
            Some(Status::Running) => "Debug · Running",
            Some(Status::Paused(_)) => "Debug · Paused",
            Some(Status::Starting) => "Debug · Starting",
            _ => "Debug",
        };
        if ui.button(text).clicked() {
            self.open = true;
            self.collapsed = false;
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
        self.history.open || (self.open && self.session.is_some() && !self.collapsed)
    }

    pub fn toolbar(&mut self, ui: &mut egui::Ui, enabled: bool) {
        let snapshot = self.snapshot();
        #[cfg(target_os = "linux")]
        if let (Some(redraw), Some(s)) = (&mut self.wsl_redraw, &snapshot) {
            redraw.observe(ui.ctx(), s.revision, &self.mapping);
        }
        let recording = self
            .session
            .as_ref()
            .map(LiveSession::recording)
            .unwrap_or_default();
        self.history.observe(self.session_epoch, &recording);
        if self.history.open {
            egui::Panel::top("debug-controls")
                .frame(theme::toolbar_frame(ui.style()))
                .show(ui, |ui| {
                    ui.add_enabled_ui(enabled, |ui| {
                        if self.history.toolbar(ui, snapshot.as_ref()) {
                            self.open = self.session.is_some();
                        }
                    });
                });
            return;
        }
        let Some(s) = snapshot else {
            return;
        };
        if !self.open {
            return;
        }
        // A preview reply can arrive after the inspector was hidden.
        if self.collapsed || self.output {
            self.cancel_preview(&s);
        }
        egui::Panel::top("debug-controls")
            .frame(theme::toolbar_frame(ui.style()))
            .show(ui, |ui| {
                ui.add_enabled_ui(enabled, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        let (color, state) = match s.status {
                            Status::Paused(_) => (theme::ACCENT, "Paused"),
                            Status::Running => (theme::EDGE_TRUE, "Running"),
                            Status::Starting => (theme::BLUE, "Starting"),
                            Status::Ended => (theme::MUTED, "Ended"),
                        };
                        ui.colored_label(color, egui::RichText::new(state).strong());
                        if let Some(pid) = s.pid {
                            ui.weak(format!("PID {pid}")).on_hover_text(&self.program);
                        }
                        ui.separator();
                        if s.status == Status::Ended {
                            self.record_controls(ui, &s, &recording);
                            if let Some(session) = &self.session
                                && session.can_relaunch()
                                && ui.button("Relaunch with breakpoints").clicked()
                            {
                                match session.relaunch() {
                                    Ok(next) => self.started(next, ui.ctx()),
                                    Err(e) => self.error = Some(e.to_string()),
                                }
                            }
                            if ui.button("New session").clicked() {
                                self.session = None;
                                self.static_request = None;
                                self.error = None;
                            }
                            if ui.button("Close").clicked() {
                                self.session = None;
                                self.static_request = None;
                                self.error = None;
                                self.open = false;
                            }
                            ui.label(&s.message);
                        } else {
                            let running = s.status == Status::Running;
                            for (cmd, label, key) in [
                                if running {
                                    (Command::Pause, "Pause", "F6")
                                } else {
                                    (Command::Resume, "Continue", "F5")
                                },
                                (Command::Next, "Over", "F10"),
                                (Command::Step, "Into", "F11"),
                                (Command::Finish, "Out", "Shift+F11"),
                                if s.attached {
                                    (Command::Detach, "Detach", "Shift+F5")
                                } else {
                                    (Command::Terminate, "Stop", "Shift+F5")
                                },
                            ] {
                                if control(ui, &cmd, label, key, s.allows(&cmd)) {
                                    self.request(&s, cmd);
                                }
                            }
                            ui.separator();
                            let mut follow = !self.manual;
                            if ui.checkbox(&mut follow, "Follow RIP").changed() {
                                self.manual = !follow;
                            }
                            self.record_controls(ui, &s, &recording);
                            if s.pending {
                                ui.spinner();
                            }
                            if let Some(v) = &s.view {
                                ui.weak(format!("Thread {} · Frame {}", v.thread, v.frame));
                            }
                        }
                        if ui
                            .selectable_label(!self.collapsed, "Debug panel")
                            .on_hover_text("Show or hide the lower panel")
                            .clicked()
                        {
                            self.collapsed = !self.collapsed;
                            if self.collapsed {
                                self.cancel_preview(&s);
                            }
                        }
                        if let Some(e) = &self.error {
                            ui.colored_label(theme::ERROR, e);
                        }
                    })
                });
            });
    }

    fn started(&mut self, session: LiveSession, ctx: &egui::Context) {
        self.session_epoch = self.session_epoch.wrapping_add(1);
        #[cfg(target_os = "linux")]
        {
            self.wsl_redraw = std::env::var_os("WSL_DISTRO_NAME").map(|_| WslRedraw::default());
        }
        self.setup_recording = None;
        self.views = views::Views::default();
        self.mapping.clear();
        self.static_request = None;
        self.collapsed = false;
        self.output = false;
        self.session = Some(session);
        self.error = None;
        ctx.request_repaint();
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
                            ui.colored_label(theme::ACCENT, &s.message);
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
                            if ui.selectable_label(self.output, "Output").clicked() {
                                self.output = !self.output;
                                self.cancel_preview(&s);
                            }
                        });
                        ui.separator();
                        if !self.output {
                            if let Some(action) = ui
                                .add_enabled_ui(!s.pending, |ui| self.views.show(ui, v, r.rip))
                                .inner
                            {
                                self.request(&s, Command::Inspect(action));
                            }
                            if let Some(pc) = self.views.run_to.take() {
                                self.request(&s, Command::RunTo(pc));
                            }
                            if let Some(pc) = self.views.open_static.take() {
                                self.request(
                                    &s,
                                    Command::Inspect(super::live::Inspect::Listing(pc)),
                                );
                                if self.error.is_none() {
                                    self.manual = true;
                                    self.static_request = Some((pc, s.revision + 1));
                                }
                            }
                            return;
                        }
                    }
                    if !s.attached || cfg!(windows) || self.output || s.status == Status::Ended {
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
                });
            });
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
                    (Key::F9, Modifiers::NONE) if !self.output && !self.collapsed => state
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

fn control(ui: &mut egui::Ui, cmd: &Command, label: &str, key: &str, enabled: bool) -> bool {
    use egui::{Shape, Stroke, vec2};
    let button = egui::Button::new(format!("     {label}"));
    let response = ui
        .add_enabled(enabled, button)
        .on_hover_text(format!("{label}  {key}"));
    let p = ui.painter();
    let c = response.rect.left_center() + vec2(11., 0.);
    let color = if !enabled {
        theme::MUTED
    } else {
        match cmd {
            Command::Resume => egui::Color32::from_rgb(120, 202, 133),
            Command::Terminate | Command::Detach => theme::ERROR,
            _ => theme::BLUE,
        }
    };
    let line = Stroke::new(1.6, color);
    match cmd {
        Command::Resume => {
            p.add(Shape::convex_polygon(
                vec![c + vec2(-4., -6.), c + vec2(5., 0.), c + vec2(-4., 6.)],
                color,
                Stroke::NONE,
            ));
        }
        Command::Pause => {
            for x in [-2., 2.] {
                p.line_segment([c + vec2(x, -5.), c + vec2(x, 5.)], line);
            }
        }
        Command::Terminate | Command::Detach => {
            p.rect_filled(egui::Rect::from_center_size(c, vec2(10., 10.)), 1., color);
        }
        Command::Next => {
            p.add(Shape::line(
                vec![
                    c + vec2(-6., 0.),
                    c + vec2(-4., -4.),
                    c + vec2(0., -5.),
                    c + vec2(4., -4.),
                    c + vec2(6., 0.),
                ],
                line,
            ));
            p.line_segment([c + vec2(6., 0.), c + vec2(2., -1.)], line);
            p.circle_filled(c + vec2(0., 4.), 1.8, color);
        }
        _ => {
            let dy = if *cmd == Command::Step { 1. } else { -1. };
            p.arrow(c - vec2(0., 6. * dy), vec2(0., 8. * dy), line);
            p.circle_filled(c + vec2(0., 5. * dy), 1.6, color);
        }
    }
    response.clicked()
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
