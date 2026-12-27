use super::{Action, Session, State};
use eframe::egui;
use std::time::Duration;

#[derive(Default)]
pub(crate) struct Panel {
    pub open: bool,
    session: Option<Session>,
    error: Option<String>,
}

impl Panel {
    pub fn show(&mut self, ctx: &egui::Context) {
        if !self.open {
            self.session = None;
            self.error = None;
            return;
        }
        let mut open = true;
        egui::Window::new("Debugger simulator")
            .open(&mut open)
            .resizable(false)
            .show(ctx, |ui| {
                ui.label("Synthetic x86-64 registers. No program is executed.");
                if let Err(error) = self.controls(ui) {
                    self.error = Some(error.to_string());
                    self.session = None;
                }
                if let Some(error) = &self.error {
                    ui.colored_label(ui.visuals().error_fg_color, error);
                }
            });
        if !open {
            *self = Self::default();
        }
    }

    fn controls(&mut self, ui: &mut egui::Ui) -> std::io::Result<()> {
        if let Some(session) = &mut self.session {
            session.poll()?;
            if session.state() != State::Exited {
                ui.ctx()
                    .request_repaint_after(Duration::from_millis(if session.pending() {
                        16
                    } else {
                        250
                    }));
                ui.horizontal(|ui| {
                    for (label, action) in [
                        ("Resume", Action::Resume),
                        ("Pause", Action::Pause),
                        ("Step", Action::Step),
                        ("Stop", Action::Stop),
                    ] {
                        if ui
                            .add_enabled(
                                !session.pending() && session.state().allows(action),
                                egui::Button::new(label),
                            )
                            .clicked()
                        {
                            session.request(action)?;
                            ui.ctx().request_repaint();
                        }
                    }
                    Ok::<_, std::io::Error>(())
                })
                .inner?;
                if session.pending() {
                    ui.label("Waiting for simulator…");
                } else {
                    match session.state() {
                        State::Paused(r) => {
                            ui.strong("Paused");
                            ui.monospace(format!(
                                "RIP  {:016X}\nRSP  {:016X}\nRAX  {:016X}",
                                r.rip, r.rsp, r.rax
                            ));
                        }
                        State::Running => {
                            ui.strong("Running");
                        }
                        _ => {}
                    }
                }
                return Ok(());
            }
            ui.label("Exited");
        }
        if ui.button("Start simulation").clicked() {
            self.error = None;
            self.session = Some(Session::start(std::env::current_exe()?)?);
            ui.ctx().request_repaint();
        }
        Ok(())
    }
}
