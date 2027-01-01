//! Drive only our own Windows viewport. Keep the first Open, renderer
//! initialization, text edit and navigation in the same native session.
use super::*;
use egui::{Event, Key, Modifiers};
use std::sync::mpsc;
use winit::platform::windows::EventLoopBuilderExtWindows;

#[derive(Debug, Clone, Copy)]
enum Stage {
    Open,
    Prefix,
    Name,
    Address,
    Navigate,
}

struct Run {
    app: Box<DesktopApp>,
    stage: Stage,
    events: Vec<Event>,
    deadline: Instant,
    result: Option<mpsc::Sender<Result<(), String>>>,
}

impl Run {
    fn advance(&mut self, ctx: &egui::Context) -> Result<bool, String> {
        if Instant::now() >= self.deadline {
            return Err("Timed out waiting for a usable listing".into());
        }
        if self.app.analyze_prompt.take().is_some()
            || self.app.opening.is_some()
            || self.app.file_job.is_some()
            || self.app.filter_cursor.is_some()
            || self.app.pending.is_some()
            || self.app.view().is_none()
        {
            return Ok(false);
        }
        let info = self.app.info.as_ref().ok_or("Missing inventory")?;
        let index = info
            .functions
            .iter()
            .position(|f| f.name.ends_with("branch_loop"))
            .ok_or("Missing branch_loop export")?;
        let target = info.functions[index].address;
        let hex = format!("{target:x}");
        let field = egui::Id::unique("function-filter");
        if !self.app.filtered_functions.contains(&index) {
            return Err("Filter lost the expected export".into());
        }
        match self.stage {
            Stage::Open => {
                ctx.memory_mut(|m| m.request_focus(field));
                self.events.push(Event::Text("BRANCH_".into()));
                self.stage = Stage::Prefix;
            }
            Stage::Prefix if self.app.function_filter == "BRANCH_" => {
                self.events.push(Event::Text("loop".into()));
                self.stage = Stage::Name;
            }
            Stage::Name if self.app.function_filter == "BRANCH_loop" => {
                let mut select = key_event(
                    Key::A,
                    Modifiers {
                        command: true,
                        ..Modifiers::CTRL
                    },
                );
                self.events.push(select.clone());
                if let Event::Key { pressed, .. } = &mut select {
                    *pressed = false;
                }
                self.events.extend([select, Event::Text(hex)]);
                self.stage = Stage::Address;
            }
            Stage::Address if self.app.function_filter == hex => {
                ctx.memory_mut(|m| m.surrender_focus(field));
                self.app.navigate(target, true, ctx);
                self.stage = Stage::Navigate;
            }
            Stage::Navigate => return Ok(self.app.view().is_some_and(|v| v.address == target)),
            _ => return Err(format!("Unexpected filter {:?}", self.app.function_filter)),
        }
        Ok(false)
    }
}

impl eframe::App for Run {
    fn raw_input_hook(&mut self, _: &egui::Context, input: &mut egui::RawInput) {
        input.events = std::mem::take(&mut self.events);
        input.focused = true;
        input.dropped_files.clear();
        input.hovered_files.clear();
    }

    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        if self.result.is_some() {
            eframe::App::ui(&mut *self.app, ui, frame);
            if ctx.will_discard() {
                return;
            }
            let step = self.advance(&ctx);
            if matches!(step, Ok(false)) {
                ctx.request_repaint_after(Duration::from_millis(20));
                return;
            }
            let outcome = step
                .map(|_| ())
                .map_err(|e| format!("{:?}: {e}. {}", self.stage, self.app.status));
            self.app.quit_confirmed = true;
            let _ = self.result.take().unwrap().send(outcome);
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
    }

    fn on_exit(&mut self, gl: Option<&eframe::glow::Context>) {
        eframe::App::on_exit(&mut *self.app, gl);
    }
}

#[test]
#[ignore = "requires a Windows desktop, matching worker and original sample.c PE"]
fn native_windows_open_filter_and_navigate() {
    let path = std::env::var_os("GHIDRA_RUST_TEST_PE").expect("original PE fixture");
    let (ctx, app) = DesktopApp::preload_binary(path.into());
    let launch = launch_open::Launch::start(app, ctx.clone());
    let (sender, receiver) = mpsc::channel();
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
    eframe::run_native_ext(
        "Ghidra Rust · Function filter fixture",
        options,
        Some(ctx),
        Box::new(move |cc| {
            // Use the normal launch handoff without reading user preferences.
            let mut app = launch.take();
            theme::install(&cc.egui_ctx);
            app.poll_worker(&cc.egui_ctx);
            app.launch_graph = launch_graph::Ticket::new(&app, &cc.egui_ctx);
            Ok(Box::new(Run {
                app,
                stage: Stage::Open,
                events: Vec::new(),
                deadline: Instant::now() + DEADLINE * 2,
                result: Some(sender),
            }))
        }),
    )
    .unwrap();
    receiver
        .try_recv()
        .expect("window closed before verification")
        .unwrap();
}
