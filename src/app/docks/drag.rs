//! Dragging a pane changes only live placement. The normal layout editor
//! saves it explicitly. Render the targets after all docks so they never
//! change panel measurements or consume a click on a different control.
use super::*;
use egui::{DragAndDrop, Rect, pos2};

#[derive(Clone, Copy)]
enum Edge {
    Left,
    Right,
    Bottom,
    Top,
    Detach,
    Group,
}

impl Edge {
    fn label(self) -> &'static str {
        match self {
            Self::Left => "Dock left",
            Self::Right => "Dock right",
            Self::Bottom => "Dock below",
            Self::Top => "Dock above",
            Self::Detach => "Detach",
            Self::Group => "Group",
        }
    }

    fn region(self, bounds: Rect) -> Rect {
        let width = bounds.width() * 0.22;
        match self {
            Self::Left => {
                Rect::from_min_max(bounds.min, pos2(bounds.left() + width, bounds.bottom()))
            }
            Self::Right => {
                Rect::from_min_max(pos2(bounds.right() - width, bounds.top()), bounds.max)
            }
            Self::Top => Rect::from_min_max(
                pos2(bounds.left() + width, bounds.top()),
                pos2(
                    bounds.right() - width,
                    bounds.top() + bounds.height() * 0.25,
                ),
            ),
            Self::Detach => Rect::from_center_size(
                pos2(bounds.center().x, bounds.top() + bounds.height() * 0.36),
                egui::vec2(bounds.width() * 0.25, bounds.height() * 0.14),
            ),
            Self::Group => Rect::from_center_size(
                pos2(bounds.center().x, bounds.top() + bounds.height() * 0.64),
                egui::vec2(bounds.width() * 0.25, bounds.height() * 0.14),
            ),
            Self::Bottom => Rect::from_min_max(
                pos2(
                    bounds.left() + width,
                    bounds.bottom() - bounds.height() * 0.25,
                ),
                pos2(bounds.right() - width, bounds.bottom()),
            ),
        }
    }
}

impl DesktopApp {
    pub(in crate::app) fn draggable_pane(
        &self,
        ctx: &egui::Context,
        pane: DockPane,
    ) -> Option<DockPane> {
        (ctx.viewport_id() == egui::ViewportId::ROOT
            && !self.navigation_commands_blocked()
            && !self.updater.installing()
            && !self.menu_owns_input(ctx)
            && !egui::Popup::is_any_open(ctx)
            && ctx.memory(|memory| memory.top_modal_layer().is_none()))
        .then_some(pane)
    }

    pub(super) fn pane_targets(&mut self, ctx: &egui::Context, bounds: Rect) {
        let Some(pane) = DragAndDrop::payload::<DockPane>(ctx) else {
            return;
        };
        let (pointer, released, held, focused) = ctx.input(|i| {
            (
                i.pointer.hover_pos(),
                i.pointer.primary_released(),
                i.pointer.primary_down(),
                i.focused,
            )
        });
        if !focused
            || !(held || released)
            || !bounds.is_positive()
            || self.draggable_pane(ctx, *pane).is_none()
        {
            DragAndDrop::clear_payload(ctx);
            return;
        }

        let painter = ctx.layer_painter(egui::LayerId::new(
            egui::Order::Tooltip,
            egui::Id::unique("pane-targets"),
        ));
        if let DockPane::Tab(tab) = *pane
            && let Some((host, rect)) = self.docks.stack_target(tab, pointer)
            && let Some(label) = self.docks.current.stack_label(host, self)
        {
            if released {
                DragAndDrop::clear_payload(ctx);
                self.docks.current.join(tab, host);
                self.tab = tab;
                self.docks.reapply();
                ctx.request_repaint();
            } else {
                let area = painter.with_clip_rect(rect);
                area.rect_filled(rect, 3., theme::ACCENT);
                area.text(
                    rect.center(),
                    egui::Align2::CENTER_CENTER,
                    format!("Join {}", label.title()),
                    egui::FontId::proportional(14.),
                    theme::VIEW,
                );
                ctx.set_cursor_icon(egui::CursorIcon::Grabbing);
            }
            return;
        }
        let mut destination = None;
        for edge in [
            Edge::Left,
            Edge::Right,
            Edge::Top,
            Edge::Bottom,
            Edge::Detach,
            Edge::Group,
        ] {
            if matches!(edge, Edge::Group)
                && (matches!(*pane, DockPane::Sidebar | DockPane::Decompiler)
                    || self.docks.current.in_default_group(*pane))
            {
                continue;
            }
            let region = edge.region(bounds);
            let hovered = pointer.is_some_and(|pos| region.contains(pos));
            if hovered {
                destination = Some(edge);
            }
            if released {
                continue;
            }
            let stroke = if hovered { theme::ACCENT } else { theme::MUTED };
            let color = if hovered {
                theme::ACCENT.linear_multiply(0.2)
            } else {
                theme::CHROME.linear_multiply(0.55)
            };
            let area = painter.with_clip_rect(region);
            area.rect(
                region.shrink(4.),
                4.,
                color,
                egui::Stroke::new(1.5, stroke),
                egui::StrokeKind::Inside,
            );
            area.rect_filled(
                Rect::from_center_size(region.center(), egui::vec2(102., 30.)),
                4.,
                theme::CHROME,
            );
            area.text(
                region.center(),
                egui::Align2::CENTER_CENTER,
                if matches!(edge, Edge::Group) && *pane == DockPane::Annotations {
                    "Window"
                } else {
                    edge.label()
                },
                egui::FontId::proportional(14.),
                if hovered { theme::ACCENT } else { theme::TEXT },
            );
        }

        if !released {
            ctx.set_cursor_icon(if destination.is_some() {
                egui::CursorIcon::Grabbing
            } else {
                egui::CursorIcon::NotAllowed
            });
            return;
        }
        DragAndDrop::clear_payload(ctx);
        let Some(edge) = destination else { return };
        let dock = match edge {
            Edge::Left => Some(Dock::Left),
            Edge::Right => Some(Dock::Right),
            Edge::Bottom => Some(Dock::Bottom),
            Edge::Top => Some(Dock::Top),
            Edge::Detach => Some(Dock::Floating),
            Edge::Group => None,
        };
        self.docks.current.place(*pane, dock);
        if let DockPane::Tab(tab) = *pane {
            self.tab = tab;
        }
        self.docks.reapply();
        ctx.request_repaint();
    }
}
