//! Small vector glyphs on native buttons. Keep the hit area independent of the ink.
use super::{ACCENT, BLUE, EDGE_TRUE, ERROR, HEADER, MUTED, TEXT};
use eframe::egui::{self, Rect, Shape, Stroke, StrokeKind, vec2};

#[derive(Clone, Copy)]
#[cfg_attr(
    not(all(any(target_os = "linux", windows), target_arch = "x86_64")),
    allow(dead_code)
)]
pub(crate) enum Icon {
    Terminal,
    History,
    Clear,
    Maximize,
    Restore,
    Sidebar,
    Puzzle,
    Analysis,
    Debug,
    Timeline,
    Open,
    Save,
    Go,
    Annotate,
    Follow,
    Inspector,
    Resume,
    Pause,
    Stop,
    Detach,
    Over,
    Into,
    Out,
    Record,
    EndRecording,
    Filter,
    Restart,
    Close,
    Memory,
    Code,
    Add,
    Remove,
    Swap,
    Compare,
    Split,
    More,
    Pin,
}

impl Icon {
    pub(crate) fn button(
        self,
        ui: &mut egui::Ui,
        name: &str,
        enabled: bool,
        selected: bool,
    ) -> egui::Response {
        let size = if ui.max_rect().height() <= super::ROW_HEIGHT {
            vec2(23., super::ROW_HEIGHT)
        } else {
            vec2(27., 25.)
        };
        let response = ui.add_enabled(
            enabled,
            egui::Button::new("")
                .min_size(size)
                .frame_when_inactive(false),
        );
        response.widget_info(|| {
            egui::WidgetInfo::labeled(egui::Role::Button, response.enabled(), name)
        });
        if ui.is_rect_visible(response.rect) {
            let p = ui.painter();
            if selected {
                p.rect_filled(response.rect, 1, HEADER);
                p.hline(
                    response.rect.x_range(),
                    response.rect.bottom() - 1.,
                    Stroke::new(2., ACCENT),
                );
            }
            let color = if !response.enabled() {
                MUTED.gamma_multiply(0.5)
            } else if selected {
                ACCENT
            } else {
                match self {
                    Self::Resume | Self::Restart => EDGE_TRUE,
                    Self::Stop | Self::Record | Self::EndRecording => ERROR,
                    Self::Into | Self::Out | Self::Over | Self::Pause | Self::Detach => BLUE,
                    _ => TEXT,
                }
            };
            let c = response.rect.center();
            let stroke = Stroke::new(1.45, color);
            let at = |x, y| c + vec2(x, y);
            let line = |points: &[(i8, i8)]| {
                p.add(Shape::line(
                    points
                        .iter()
                        .map(|&(x, y)| at(x as f32, y as f32))
                        .collect(),
                    stroke,
                ));
            };
            let frame = |w, h, r| {
                p.rect_stroke(
                    Rect::from_center_size(c, vec2(w, h)),
                    r,
                    stroke,
                    StrokeKind::Middle,
                );
            };
            match self {
                Self::Puzzle => {
                    line(&[
                        (-7, -6),
                        (-3, -6),
                        (-3, -8),
                        (-2, -9),
                        (0, -9),
                        (1, -8),
                        (1, -6),
                        (6, -6),
                        (6, -2),
                        (8, -2),
                        (9, -1),
                        (9, 1),
                        (8, 2),
                        (6, 2),
                        (6, 7),
                        (1, 7),
                        (1, 5),
                        (0, 4),
                        (-2, 4),
                        (-3, 5),
                        (-3, 7),
                        (-7, 7),
                        (-7, 2),
                        (-5, 2),
                        (-4, 1),
                        (-4, -1),
                        (-5, -2),
                        (-7, -2),
                        (-7, -6),
                    ]);
                }
                Self::Split => {
                    frame(14., 12., 1);
                    line(&[(0, -6), (0, 6)]);
                }
                Self::Pin => {
                    line(&[
                        (-4, -7),
                        (4, -7),
                        (3, -1),
                        (6, 2),
                        (-6, 2),
                        (-3, -1),
                        (-4, -7),
                    ]);
                    line(&[(0, 2), (0, 7)]);
                }
                Self::More => {
                    for x in [-5., 0., 5.] {
                        p.circle_filled(at(x, 0.), 1.35, color);
                    }
                }
                Self::Swap => {
                    line(&[(-7, -3), (7, -3), (4, -6)]);
                    line(&[(7, 3), (-7, 3), (-4, 6)]);
                }
                Self::Compare => {
                    frame(14., 14., 1);
                    line(&[(0, -7), (0, 7)]);
                    line(&[(-5, -2), (-3, -2)]);
                    line(&[(3, 2), (5, 2)]);
                }
                Self::Sidebar => {
                    frame(15., 13., 1);
                    line(&[(-3, -6), (-3, 6)]);
                }
                Self::Inspector => {
                    frame(15., 13., 1);
                    line(&[(-7, 2), (7, 2)]);
                }
                Self::Analysis => {
                    line(&[(-7, -4), (-7, 7), (5, 7)]);
                    line(&[(-3, 3), (-2, -1), (5, -8), (8, -5), (1, 2), (-3, 3)]);
                }
                Self::Debug => {
                    frame(9., 12., 4);
                    line(&[(-5, -8), (-2, -5)]);
                    line(&[(5, -8), (2, -5)]);
                    line(&[(0, 0), (0, 6)]);
                    for x in [-1, 1] {
                        for y in [-1, 0, 1] {
                            line(&[(4 * x, 3 * y), (8 * x, 5 * y)]);
                        }
                    }
                }
                Self::Restart | Self::Timeline => {
                    line(&[
                        (-7, -1),
                        (-5, -5),
                        (-1, -7),
                        (4, -6),
                        (7, -2),
                        (7, 2),
                        (4, 6),
                        (-1, 7),
                        (-5, 5),
                    ]);
                    line(&[(-8, -6), (-7, -1), (-3, -2)]);
                    if matches!(self, Self::Timeline) {
                        line(&[(0, -4), (0, 0), (3, 2)]);
                    }
                }
                Self::Open => {
                    line(&[(-7, 6), (-7, -6), (-2, -6), (0, -4), (6, -4), (6, -1)]);
                    line(&[(-7, 6), (-4, -1), (8, -1), (5, 6), (-7, 6)]);
                }
                Self::Save => {
                    line(&[(-7, -7), (4, -7), (7, -4), (7, 7), (-7, 7), (-7, -7)]);
                    line(&[(-4, -7), (-4, -2), (3, -2), (3, -7)]);
                    line(&[(-4, 7), (-4, 2), (4, 2), (4, 7)]);
                }
                Self::Go => {
                    line(&[(-7, 0), (6, 0)]);
                    line(&[(1, -5), (6, 0), (1, 5)]);
                }
                Self::Annotate => line(&[
                    (-7, -6),
                    (7, -6),
                    (7, 4),
                    (-1, 4),
                    (-5, 7),
                    (-5, 4),
                    (-7, 4),
                    (-7, -6),
                ]),
                Self::Follow => {
                    p.circle_stroke(c, 5.5, stroke);
                    p.circle_filled(c, 1.6, color);
                    for x in [-1, 1] {
                        line(&[(5 * x, 0), (8 * x, 0)]);
                        line(&[(0, 5 * x), (0, 8 * x)]);
                    }
                }
                Self::Resume => {
                    p.add(Shape::convex_polygon(
                        vec![at(-5., -7.), at(6., 0.), at(-5., 7.)],
                        color,
                        Stroke::NONE,
                    ));
                }
                Self::Pause => {
                    for x in [-3, 3] {
                        line(&[(x, -6), (x, 6)]);
                    }
                }
                Self::Stop | Self::EndRecording => {
                    p.rect_filled(Rect::from_center_size(c, vec2(10., 10.)), 1, color);
                    if matches!(self, Self::EndRecording) {
                        p.circle_stroke(c, 8., stroke);
                    }
                }
                Self::Detach => {
                    line(&[(0, -6), (-6, -6), (-6, 6), (0, 6)]);
                    line(&[(-2, 0), (7, 0)]);
                    line(&[(3, -4), (7, 0), (3, 4)]);
                }
                Self::Over => {
                    line(&[(-7, 0), (-5, -4), (0, -6), (5, -4), (7, 0), (3, -1)]);
                    line(&[(7, 0), (8, -4)]);
                    p.circle_filled(at(0., 5.), 1.7, color);
                }
                Self::Into | Self::Out => {
                    let d = if matches!(self, Self::Into) { 1 } else { -1 };
                    line(&[(0, -7 * d), (0, 2 * d)]);
                    line(&[(-4, -2 * d), (0, 2 * d), (4, -2 * d)]);
                    p.circle_filled(at(0., 6. * d as f32), 1.6, color);
                }
                Self::Record => {
                    p.circle_filled(c, 5., color);
                }
                Self::Filter => line(&[
                    (-7, -6),
                    (7, -6),
                    (2, 0),
                    (2, 5),
                    (-2, 7),
                    (-2, 0),
                    (-7, -6),
                ]),
                Self::Close => {
                    line(&[(-5, -5), (5, 5)]);
                    line(&[(-5, 5), (5, -5)]);
                }
                Self::Terminal => {
                    frame(16., 13., 2);
                    line(&[(-5, -3), (-2, 0), (-5, 3)]);
                    line(&[(0, 3), (5, 3)]);
                }
                Self::History => {
                    p.circle_stroke(c, 6., stroke);
                    line(&[(0, -4), (0, 0), (3, 2)]);
                    line(&[(-7, -6), (-7, -2), (-3, -2)]);
                }
                Self::Clear => {
                    line(&[(-5, -3), (-4, 6), (4, 6), (5, -3)]);
                    line(&[(-6, -4), (6, -4)]);
                    line(&[(-2, -6), (2, -6)]);
                    for x in [-1, 1] {
                        line(&[(x, -1), (x, 3)]);
                    }
                }
                Self::Maximize => line(&[(-6, 3), (0, -3), (6, 3)]),
                Self::Restore => line(&[(-6, -3), (0, 3), (6, -3)]),
                Self::Memory => {
                    frame(14., 10., 1);
                    for x in [-5, 0, 5] {
                        line(&[(x, -2), (x, 2)]);
                    }
                }
                Self::Code => {
                    line(&[(-3, -4), (-7, 0), (-3, 4)]);
                    line(&[(3, -4), (7, 0), (3, 4)]);
                }
                Self::Add | Self::Remove => {
                    line(&[(-5, 0), (5, 0)]);
                    if matches!(self, Self::Add) {
                        line(&[(0, -5), (0, 5)]);
                    }
                }
            }
        }
        response.on_hover_text(name).on_disabled_hover_text(name)
    }
}
