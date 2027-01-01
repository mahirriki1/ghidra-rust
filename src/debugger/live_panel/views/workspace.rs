use super::*;
use egui::{Align, Layout as Flow};

mod inspectors;
mod listing;

#[derive(Default, PartialEq, Clone, Copy)]
pub(super) enum Layout {
    #[default]
    Adaptive,
    Tabbed,
    Split,
    Focus,
    Classic,
}

fn header(ui: &mut Ui, body: impl FnOnce(&mut Ui)) {
    egui::Frame::NONE
        .fill(theme::CHROME)
        .inner_margin(egui::Margin::symmetric(7, 3))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.set_height(26.);
                ui.spacing_mut().item_spacing.x = 3.;
                body(ui);
            });
        });
}
fn right(ui: &mut Ui, body: impl FnOnce(&mut Ui)) {
    ui.with_layout(Flow::right_to_left(Align::Center), body);
}
fn surface() -> egui::Frame {
    egui::Frame::NONE.fill(theme::VIEW)
}

impl Views {
    pub(in crate::debugger::live_panel) fn classic(&self) -> bool {
        self.layout == Layout::Classic
    }
    pub(in crate::debugger::live_panel) fn error_message(&self) -> Option<&str> {
        self.error.as_deref()
    }

    pub(in crate::debugger::live_panel) fn layout_menu(
        &mut self,
        ui: &mut Ui,
        ready: bool,
        collapsed: &mut bool,
    ) {
        let button = Icon::Inspector.button(ui, "Debugger layout", ready, false);
        egui::Popup::menu(&button).show(|ui| {
            for (layout, name) in [
                (Layout::Adaptive, "Adaptive"),
                (Layout::Tabbed, "Tabbed"),
                (Layout::Split, "Side by side"),
                (Layout::Focus, "Focus code"),
                (Layout::Classic, "Classic"),
            ] {
                if ui
                    .selectable_value(&mut self.layout, layout, name)
                    .clicked()
                {
                    self.tab = Tab::Listing;
                    self.source = false;
                    self.error = None;
                    ui.close();
                }
            }
            ui.separator();
            if ui.button("Hide inspector").clicked() {
                *collapsed = true;
                ui.close();
            }
        });
    }

    pub(in crate::debugger::live_panel) fn breakpoints_button(
        &mut self,
        ui: &mut Ui,
        count: usize,
        ready: bool,
    ) {
        let button = ui.add_enabled(
            ready,
            egui::Button::new(RichText::new(format!("●  {count}")).color(theme::ERROR))
                .frame_when_inactive(false)
                .selected(self.tab == Tab::Breakpoints),
        );
        if button.on_hover_text("Manage breakpoints").clicked() {
            self.tab = if self.tab == Tab::Breakpoints {
                Tab::Listing
            } else {
                Tab::Breakpoints
            };
            self.error = None;
        }
    }

    /// The desktop supplies pseudocode after we lay out its viewport. Keep
    /// the live controller independent of the static analysis and its jobs.
    pub(in crate::debugger::live_panel) fn workspace(
        &mut self,
        ui: &mut Ui,
        view: &StopView,
        rip: u64,
        mapping: Option<&str>,
    ) -> (Option<Inspect>, Option<Ui>) {
        if view.tools.preview.is_some() {
            self.tab = Tab::Edits;
        }
        let tool = match self.tab {
            Tab::Map => Some("Memory map"),
            Tab::Output => Some("Output"),
            Tab::Breakpoints => Some("Breakpoints"),
            Tab::Edits => Some("Edits"),
            #[cfg(windows)]
            Tab::Modules => Some("Modules"),
            _ => None,
        };
        if let Some(title) = tool {
            let mut close = false;
            header(ui, |ui| {
                ui.strong(title);
                right(ui, |ui| {
                    close = Icon::Close
                        .button(ui, "Back to disassembly", true, false)
                        .clicked()
                });
            });
            if close {
                self.tab = Tab::Listing;
                self.source = false;
                self.error = None;
                return (view.tools.preview.as_ref().map(|_| Inspect::Cancel), None);
            }
            let action = theme::view_frame()
                .show(ui, |ui| self.content(ui, view, rip))
                .inner;
            return (action, None);
        }
        self.tab = Tab::Listing;
        let mut action = None;
        let mut code = None;
        let height = ui.available_height();
        let width = ui.available_width();
        let bottom = (height * 0.34).max(108.);
        if self.layout != Layout::Focus {
            egui::Panel::right("live-inspectors")
                .resizable(true)
                .default_size((width * 0.27).clamp(236., 390.))
                .size_range(190f32.min(width * 0.36)..=(width * 0.46).max(1.))
                .frame(surface())
                .show(ui, |ui| {
                    egui::Panel::bottom("live-stack")
                        .resizable(true)
                        .default_size(bottom)
                        .size_range(72f32.min(height * 0.2)..=height * 0.54)
                        .frame(surface())
                        .show(ui, |ui| {
                            self.stack(ui, view, &mut action);
                        });
                    let room = ui.available_height();
                    egui::Panel::bottom("live-watches")
                        .resizable(true)
                        .default_size((room * 0.31).max(86.))
                        .size_range(56f32.min(room * 0.3)..=room * 0.65)
                        .frame(surface())
                        .show(ui, |ui| {
                            self.watch_list(ui, view, &mut action);
                        });
                    self.registers(ui, view, &mut action);
                });
            egui::Panel::bottom("live-memory")
                .resizable(true)
                .default_size(bottom)
                .size_range(72f32.min(height * 0.2)..=height * 0.65)
                .frame(surface())
                .show(ui, |ui| {
                    self.memory(ui, view, &mut action);
                });
        }
        let available = ui.available_width();
        let split = match self.layout {
            Layout::Split => available >= 520.,
            Layout::Tabbed => false,
            _ => available >= 750. && mapping.is_some(),
        };
        let mapping = mapping.unwrap_or("Open the same executable in Analysis to link pseudocode.");
        if split {
            self.source = false;
            egui::Panel::right("live-source")
                .resizable(true)
                .default_size(available * 0.45)
                .size_range(210. ..=available - 265.)
                .frame(surface())
                .show(ui, |ui| {
                    header(ui, |ui| {
                        ui.strong("Decompiler");
                    });
                    code = Some(source_area(ui));
                });
        }
        header(ui, |ui| {
            if split {
                ui.strong("Disassembly");
            } else {
                theme::tab(ui, &mut self.source, false, "Disassembly");
                theme::tab(ui, &mut self.source, true, "Decompiler");
            }
            right(ui, |ui| {
                let menu = Icon::More.button(ui, "More debugger tools", true, false);
                egui::Popup::menu(&menu).show(|ui| {
                    if ui.button("Go to RIP").clicked() {
                        action = Some(Inspect::Listing(rip));
                        ui.close();
                    }
                    for (tab, label) in [
                        (Tab::Breakpoints, "Breakpoints"),
                        (Tab::Map, "Memory map"),
                        (Tab::Edits, "Edits"),
                        (Tab::Output, "Output"),
                        #[cfg(windows)]
                        (Tab::Modules, "Modules"),
                    ] {
                        if ui.button(label).clicked() {
                            self.tab = tab;
                            self.error = None;
                            ui.close();
                        }
                    }
                    ui.separator();
                    ui.weak(mapping);
                });
                if Icon::Split
                    .button(ui, "Toggle split view", available >= 520., split)
                    .clicked()
                {
                    self.layout = if split { Layout::Tabbed } else { Layout::Split };
                }
                if ui.available_width() > 52.
                    && let Some(frame) = view.frames.iter().find(|f| f.level == view.frame)
                {
                    ui.add(
                        egui::Label::new(
                            RichText::new(&frame.function)
                                .monospace()
                                .color(theme::BLUE),
                        )
                        .truncate(),
                    )
                    .on_hover_text(mapping);
                }
            });
        });
        if self.source {
            code = Some(source_area(ui));
        } else {
            self.disassembly(ui, view, rip, &mut action);
        }
        if let Some(cmd) = &action {
            if self.layout == Layout::Focus && matches!(cmd, Inspect::Memory(_)) {
                self.layout = Layout::Adaptive;
            }
            self.reveal(cmd);
        }
        (action, code)
    }
}

fn source_area(ui: &mut Ui) -> Ui {
    let rect = ui.available_rect_before_wrap();
    ui.allocate_rect(rect, egui::Sense::hover());
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .id_salt("live-pseudocode")
            .max_rect(rect),
    );
    child.shrink_clip_rect(rect);
    child
}
