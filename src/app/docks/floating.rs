//! Each detached group renders the same live program and command bindings.
//! Closing its viewport restores the group in the main window.
use super::*;

pub(super) const PANES: [(DockPane, &str); 5] = [
    (DockPane::Sidebar, "Sidebar"),
    (DockPane::Decompiler, "Decompiler"),
    (DockPane::Tree, "Trees"),
    (DockPane::Analysis, "Analysis tabs"),
    (DockPane::Annotations, "Annotations"),
];

pub(super) fn placement(ui: &mut egui::Ui, pane: DockPane, layout: &mut Layout) {
    let grouped = !matches!(pane, DockPane::Sidebar | DockPane::Decompiler);
    let default_label = if pane == DockPane::Annotations {
        "Window"
    } else {
        "Group"
    };
    if grouped
        && ui
            .selectable_label(layout.in_default_group(pane), default_label)
            .clicked()
    {
        layout.place(pane, None);
    }
    for position in POSITIONS
        .into_iter()
        .chain((!grouped).then_some(Dock::Hidden))
    {
        if ui
            .selectable_label(layout.dock(pane) == Some(position), position.label())
            .clicked()
        {
            layout.place(pane, Some(position));
        }
    }
}

impl Layout {
    pub(super) fn pane_size(&mut self, pane: DockPane) -> Option<&mut Option<f32>> {
        Some(match pane {
            DockPane::Tree => &mut self.tree_size,
            DockPane::Analysis => &mut self.analysis_size,
            DockPane::Annotations => &mut self.annotations.as_mut()?.size,
            DockPane::Tab(tab) => &mut self.panels.0[tab as usize].as_mut()?.size,
            DockPane::Sidebar | DockPane::Decompiler => return None,
        })
    }
}

impl DesktopApp {
    pub(super) fn separate_dock(
        &mut self,
        ui: &mut egui::Ui,
        pane: DockPane,
        slot: usize,
        id: &'static str,
    ) {
        let Some(dock) = self.docks.current.dock(pane) else {
            return;
        };
        let Some(panel) = dock.panel(id) else { return };
        let horizontal = dock.horizontal();
        let span = if horizontal {
            ui.available_height()
        } else {
            ui.available_width()
        }
        .max(0.);
        let Some(size) = self.docks.current.pane_size(pane) else {
            return;
        };
        let fraction = *size;
        let range = egui::Rangef::new((span * 0.24).min(150.), span * 0.55);
        let size = fraction.unwrap_or(0.36) * span;
        let frame = divided(panel, size, range, &mut self.docks.restore_separate[slot])
            .frame(theme::view_frame())
            .show(ui, |ui| {
                if horizontal {
                    ui.set_min_height(ui.available_height());
                }
                self.pane_contents(ui, pane);
            });
        let rect = frame.response.rect;
        let Some(field) = self.docks.current.pane_size(pane) else {
            return;
        };
        record(
            field,
            if horizontal {
                rect.height()
            } else {
                rect.width()
            },
            span,
        );
    }

    fn pane_contents(&mut self, ui: &mut egui::Ui, pane: DockPane) {
        match pane {
            DockPane::Sidebar => self.navigation_panel(ui),
            DockPane::Decompiler => self.side_panel(ui),
            DockPane::Tree => self.tree_contents(ui),
            DockPane::Annotations => self.annotations_panel(ui),
            DockPane::Analysis | DockPane::Tab(_) => self.main_tabs(ui, Some(pane)),
        }
    }

    pub(super) fn floating_panes(&mut self, ctx: &egui::Context) {
        let layout = self.docks.current;
        let panels = Tab::ALL
            .into_iter()
            .map(|tab| (DockPane::Tab(tab), tab.title()));
        for (pane, title) in PANES.into_iter().chain(panels) {
            if layout.dock(pane) != Some(Dock::Floating)
                || (pane == DockPane::Annotations
                    && (!self.annotations_open || self.notes.editing()))
                || (matches!(pane, DockPane::Tab(_) | DockPane::Analysis)
                    && self.panel_selection(Some(pane)).is_none())
            {
                continue;
            }
            let id = egui::ViewportId::from_hash_of(("analyst-pane", title));
            let label = if matches!(pane, DockPane::Tab(_)) {
                self.panel_selection(Some(pane))
                    .map_or(title, |(tab, _)| tab.title())
            } else {
                title
            };
            let builder = egui::ViewportBuilder::default()
                .with_title(format!("{label} · Ghidra Rust"))
                .with_inner_size(if matches!(pane, DockPane::Tree | DockPane::Sidebar) {
                    [370., 610.]
                } else {
                    [760., 610.]
                })
                .with_min_inner_size([260., 180.]);
            let blocked = self.navigation_commands_blocked()
                || self.updater.installing()
                || ctx.memory(|m| m.top_modal_layer().is_some());
            let mut target = Some(Dock::Floating);
            ctx.show_viewport_immediate(id, builder, |ui, class| {
                let native = class != egui::ViewportClass::EmbeddedWindow;
                if native && ui.input(|i| i.viewport().close_requested()) {
                    target = None;
                    return;
                }
                if blocked {
                    ui.disable();
                }
                ui.horizontal_wrapped(|ui| {
                    ui.label("Dock");
                    let mut next = layout;
                    placement(ui, pane, &mut next);
                    target = next.dock(pane);
                });
                ui.separator();
                egui::CentralPanel::default()
                    .frame(theme::view_frame())
                    .show(ui, |ui| self.pane_contents(ui, pane));
                #[cfg(all(test, windows, target_arch = "x86_64"))]
                if native {
                    self.docks.rendered_native |= pane == DockPane::Decompiler;
                    self.docks.rendered_annotations |= pane == DockPane::Annotations;
                }
                if native && !blocked && ui.input(|i| i.focused) && !self.commands.open() {
                    self.handle_shortcuts(ui.ctx());
                }
            });
            if target != Some(Dock::Floating) {
                self.docks.current.place(pane, target);
                self.docks.reapply();
                ctx.request_repaint();
            }
        }
    }
}
