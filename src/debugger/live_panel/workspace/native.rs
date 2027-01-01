//! Opt-in smoke test for a real paused session in our own native viewport.
use super::*;
use std::{sync::mpsc, time::Instant};
use winit::platform::windows::EventLoopBuilderExtWindows;

struct Fixture {
    panel: LivePanel,
    deadline: Instant,
    first: Option<u64>,
    done: Option<mpsc::Sender<Result<(), String>>>,
}

impl eframe::App for Fixture {
    fn raw_input_hook(&mut self, _: &egui::Context, input: &mut egui::RawInput) {
        input.events.clear();
        input.dropped_files.clear();
        input.hovered_files.clear();
    }
    fn ui(&mut self, ui: &mut Ui, _: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        egui::Panel::top("transport")
            .frame(theme::toolbar_frame(ui.style()))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    self.panel.workspaces(ui, true);
                    self.panel.controls(ui, true);
                });
            });
        let code = self.panel.workspace(ui, true, false);
        if ctx.will_discard() {
            return;
        }
        let snapshot = self.panel.snapshot().unwrap();
        let outcome = if Instant::now() > self.deadline
            || snapshot.status == Status::Ended
            || self.panel.error.is_some()
        {
            Err(format!("{} {:?}", snapshot.message, self.panel.error))
        } else if !snapshot.pending
            && matches!(snapshot.status, Status::Paused(_))
            && let Some(v) = &snapshot.view
            && !v.listing.is_empty()
            && !v.registers.is_empty()
            && v.memory.is_some()
            && code.is_none()
        {
            match self.first {
                None => {
                    self.first = Some(v.stop_number);
                    self.panel.request(&snapshot, Command::Step);
                    ctx.request_repaint();
                    return;
                }
                Some(first) if v.stop_number > first => Ok(()),
                _ => {
                    ctx.request_repaint_after(Duration::from_millis(20));
                    return;
                }
            }
        } else {
            ctx.request_repaint_after(Duration::from_millis(20));
            return;
        };
        if let Some(done) = self.done.take() {
            let _ = done.send(outcome);
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
    }
}

#[test]
#[ignore = "requires Windows desktop and the original windows_debug_session.c fixture"]
fn native_debugger_workspace_steps_at_entry() {
    let program =
        std::env::var_os("GHIDRA_RUST_DEBUG_FIXTURE").expect("original Windows debug fixture");
    let (tx, rx) = mpsc::channel();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1200., 720.])
            .with_active(false),
        renderer: eframe::Renderer::Glow,
        event_loop_builder: Some(Box::new(|b| {
            b.with_any_thread(true);
        })),
        ..Default::default()
    };
    eframe::run_native(
        "Debugger fixture",
        options,
        Box::new(move |cc| {
            theme::install(&cc.egui_ctx);
            let mut panel = LivePanel::default();
            panel.open = true;
            panel.program = program.to_string_lossy().into_owned();
            let session = LiveSession::start(Target::Launch {
                program: program.into(),
                arguments: vec![],
                directory: None,
                environment: vec![],
            })?;
            panel.started(session, &cc.egui_ctx);
            Ok(Box::new(Fixture {
                panel,
                deadline: Instant::now() + Duration::from_secs(25),
                first: None,
                done: Some(tx),
            }))
        }),
    )
    .unwrap();
    rx.recv().unwrap().unwrap();
}
