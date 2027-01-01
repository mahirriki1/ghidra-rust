//! The live workspace owns only presentation. All commands still go through
//! the revision that supplied the visible stop.
use super::*;
use egui::{RichText, Ui};

#[cfg(all(test, windows))]
mod native;

impl LivePanel {
    pub(crate) fn compact(&self) -> bool {
        self.expanded() && !self.history.open && !self.views.classic()
    }

    pub(super) fn transport(&mut self, ui: &mut Ui, enabled: bool, s: &Snapshot) {
        let pid = s.pid.map(|id| format!("PID {id}")).unwrap_or_default();
        let name = if s.attached {
            &pid
        } else {
            std::path::Path::new(&self.program)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&pid)
        };
        let (color, state) = match s.status {
            Status::Paused(_) => (theme::WARNING, "Paused"),
            Status::Running => (theme::EDGE_TRUE, "Running"),
            Status::Starting => (theme::BLUE, "Starting"),
            Status::Ended => (theme::MUTED, "Ended"),
        };
        ui.separator();
        let width = ui.available_size_before_wrap().x;
        let label = (width * 0.5 - 156.).clamp(55., 180.);
        ui.add_sized(
            [label, 24.],
            egui::Label::new(RichText::new(theme::display_label(name)).strong()).truncate(),
        )
        .on_hover_text(if s.attached {
            pid
        } else {
            format!("{}\n{pid}", self.program)
        });
        ui.add_sized(
            [68., 24.],
            egui::Label::new(RichText::new(format!("●  {state}")).color(color)).truncate(),
        )
        .on_hover_text(&s.message);
        ui.add_space((width * 0.5 - label - 155.).max(0.));
        ui.add_enabled_ui(enabled, |ui| {
            if s.status == Status::Ended {
                self.end_controls(ui);
                return;
            }
            self.execution_controls(ui, s);
            ui.add_space((ui.available_size_before_wrap().x - 119.).max(0.));
            if Icon::Follow
                .button(ui, "Follow RIP", true, !self.manual)
                .clicked()
            {
                self.manual = !self.manual;
            }
            let ready = !s.pending
                && matches!(s.status, Status::Paused(_))
                && s.view.as_ref().is_some_and(|v| v.tools.preview.is_none());
            self.views.breakpoints_button(
                ui,
                s.view.as_deref().map_or(0, |v| v.breakpoints.len()),
                ready,
            );
            self.views.layout_menu(ui, ready, &mut self.collapsed);
        });
    }

    pub(crate) fn workspace(&mut self, ui: &mut Ui, enabled: bool, has_image: bool) -> Option<Ui> {
        let s = self.snapshot()?;
        let recording = self.session.as_ref()?.recording();
        egui::Panel::bottom("live-recording")
            .exact_size(34.)
            .frame(theme::toolbar_frame(ui.style()))
            .show(ui, |ui| {
                ui.add_enabled_ui(enabled, |ui| {
                    ui.horizontal(|ui| {
                        self.record_controls(ui, &s, &recording);
                        if let Some(trace) = &recording.trace {
                            let ready =
                                !s.pending && matches!(s.status, Status::Paused(_) | Status::Ended);
                            if self.history.rail(ui, trace, ready) {
                                self.cancel_preview(&s);
                                self.static_request = None;
                            }
                        } else {
                            ui.add(egui::Label::new(RichText::new(&s.message).weak()).truncate())
                                .on_hover_text(&s.message);
                            if let Some(v) = &s.view {
                                ui.weak(format!("T{}  ·  #{}", v.thread, v.stop_number));
                            }
                        }
                    })
                });
            });
        if let Some(error) = &self.error {
            ui.colored_label(theme::ERROR, error);
        }
        if let (Status::Paused(r), Some(v)) = (s.status, &s.view) {
            if !v.warnings.is_empty() || self.views.error_message().is_some() {
                egui::ScrollArea::vertical()
                    .id_salt("live-warnings")
                    .max_height(48.)
                    .show(ui, |ui| {
                        if let Some(error) = self.views.error_message() {
                            ui.colored_label(theme::ERROR, error);
                        }
                        for warning in &v.warnings {
                            ui.colored_label(theme::WARNING, warning);
                        }
                    });
            }
            ui.painter()
                .rect_filled(ui.available_rect_before_wrap(), 0, theme::VIEW);
            let mut body = ui.new_child(
                egui::UiBuilder::new()
                    .id_salt("live-workspace")
                    .max_rect(ui.available_rect_before_wrap()),
            );
            if !enabled || s.pending {
                body.disable();
            }
            let (action, code) = self.views.workspace(
                &mut body,
                v,
                r.rip,
                has_image.then_some(self.mapping.as_str()),
            );
            if enabled && !s.pending {
                self.dispatch(&s, action);
                if self.static_request.is_some() {
                    self.analysis = true;
                    return None;
                }
            }
            if !self.views.output() {
                return code;
            }
            self.console(&mut body, &s);
        } else {
            self.console(ui, &s);
        }
        None
    }
}
