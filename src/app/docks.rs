//! A fixed set of panes with user-controlled edges and split positions.
//! Fractions of the available area adapt the saved layout to a new viewport.
use super::*;
use serde::{Deserialize, Serialize};

mod drag;

const MAX_LAYOUTS: usize = 12;
const MAX_NAME: usize = 40;

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Sidebar {
    #[default]
    Left,
    Right,
    Hidden,
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Decompiler {
    Left,
    #[default]
    Right,
    Bottom,
    Hidden,
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Layout {
    sidebar: Sidebar,
    decompiler: Decompiler,
    tree_below: bool,
    sidebar_width: Option<f32>,
    tree_height: Option<f32>,
    code_width: Option<f32>,
    code_height: Option<f32>,
}

impl Layout {
    fn valid(self) -> bool {
        [
            self.sidebar_width,
            self.tree_height,
            self.code_width,
            self.code_height,
        ]
        .into_iter()
        .flatten()
        .all(|v| v.is_finite() && v > 0. && v < 1.)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Named {
    name: String,
    layout: Layout,
}

#[derive(Clone, Default, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Layouts {
    active: Layout,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_LAYOUTS>")]
    saved: Vec<Named>,
}

fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.trim() == name
        && name.chars().count() <= MAX_NAME
        && !name.chars().any(theme::label_control)
        && !name.eq_ignore_ascii_case("Classic")
}

impl Layouts {
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.saved.iter().map(|preset| preset.name.as_str())
    }

    pub fn named(&self, name: &str) -> Option<Self> {
        let preset = self.saved.iter().find(|preset| preset.name == name)?;
        Some(Self {
            active: preset.layout,
            saved: self.saved.clone(),
        })
    }

    pub fn classic(&mut self) {
        self.active = Layout::default();
    }
    pub fn validate(&self) -> Result<(), String> {
        if !self.active.valid()
            || self.saved.len() > MAX_LAYOUTS
            || self.saved.iter().enumerate().any(|(i, item)| {
                !name_ok(&item.name)
                    || !item.layout.valid()
                    || self.saved[..i]
                        .iter()
                        .any(|prior| prior.name.eq_ignore_ascii_case(&item.name))
            })
        {
            return Err("Invalid or duplicate desktop layout".into());
        }
        Ok(())
    }

    fn remember(&mut self, name: &str) -> Result<(), String> {
        if !name_ok(name) {
            return Err("Use a name of 1–40 characters other than Classic.".into());
        }
        if let Some(item) = self
            .saved
            .iter_mut()
            .find(|item| item.name.eq_ignore_ascii_case(name))
        {
            item.layout = self.active;
        } else if self.saved.len() < MAX_LAYOUTS {
            self.saved.push(Named {
                name: name.into(),
                layout: self.active,
            });
        } else {
            return Err(format!(
                "Remove a layout before saving more than {MAX_LAYOUTS}."
            ));
        }
        Ok(())
    }
}

struct Editor {
    draft: Layouts,
    name: String,
    error: Option<String>,
}

#[derive(Default)]
pub(super) struct Docks {
    current: Layout,
    editor: Option<Editor>,
    // Apply saved sizes once, including panes which are hidden at load.
    restore_sidebar: bool,
    restore_tree: bool,
    restore_code: bool,
    last_sidebar: Sidebar,
}

impl Docks {
    pub fn dialog_open(&self) -> bool {
        self.editor.is_some()
    }

    pub fn restore(&mut self, layouts: &Layouts) {
        self.current = layouts.active;
        self.reapply();
    }

    pub fn reapply(&mut self) {
        self.restore_sidebar = true;
        self.restore_tree = true;
        self.restore_code = true;
        if !self.sidebar_hidden() {
            self.last_sidebar = self.current.sidebar;
        }
    }

    pub(super) fn decompiler_hidden(&self) -> bool {
        self.current.decompiler == Decompiler::Hidden
    }

    pub fn sidebar_hidden(&self) -> bool {
        self.current.sidebar == Sidebar::Hidden
    }

    pub fn toggle_sidebar(&mut self) {
        self.current.sidebar = if self.sidebar_hidden() {
            self.last_sidebar
        } else {
            self.last_sidebar = self.current.sidebar;
            Sidebar::Hidden
        }
    }

    pub fn edit(&mut self, mut draft: Layouts) {
        draft.active = self.current;
        self.editor = Some(Editor {
            draft,
            name: String::new(),
            error: None,
        });
    }
}

fn divided(panel: egui::Panel, target: f32, range: egui::Rangef, reset: &mut bool) -> egui::Panel {
    let target = target.clamp(range.min, range.max);
    let panel = panel.resizable(true).default_size(target);
    if std::mem::take(reset) {
        panel.exact_size(target)
    } else {
        panel.size_range(range)
    }
}

fn record(slot: &mut Option<f32>, size: f32, span: f32) {
    if span > 0. && size > 0. && size < span {
        *slot = Some(size / span);
    }
}

impl DesktopApp {
    pub(super) fn layout_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut editor) = self.docks.editor.take() else {
            return;
        };
        let mut apply = false;
        let mut cancel = false;
        let modal = egui::Modal::new(egui::Id::unique("desktop-layouts")).show(ctx, |ui| {
            ui.set_width((ctx.content_rect().width() - 48.).clamp(300., 510.));
            ui.heading("Desktop layouts");
            ui.weak("Drag pane edges in the desktop, then apply here to keep their sizes.");
            ui.separator();
            let layout = &mut editor.draft.active;
            ui.horizontal_wrapped(|ui| {
                ui.label("Sidebar");
                ui.selectable_value(&mut layout.sidebar, Sidebar::Left, "Left");
                ui.selectable_value(&mut layout.sidebar, Sidebar::Right, "Right");
                ui.selectable_value(&mut layout.sidebar, Sidebar::Hidden, "Hidden");
            });
            ui.checkbox(&mut layout.tree_below, "Show trees below the function list");
            ui.horizontal_wrapped(|ui| {
                ui.label("Decompiler");
                ui.selectable_value(&mut layout.decompiler, Decompiler::Left, "Left");
                ui.selectable_value(&mut layout.decompiler, Decompiler::Right, "Right");
                ui.selectable_value(&mut layout.decompiler, Decompiler::Bottom, "Bottom");
                ui.selectable_value(&mut layout.decompiler, Decompiler::Hidden, "Hidden");
            });
            ui.separator();
            ui.horizontal(|ui| {
                if ui.button("Classic").clicked() {
                    editor.draft.active = Layout::default();
                    editor.name.clear();
                    editor.error = None;
                }
                if ui.button("Current desktop").clicked() {
                    editor.draft.active = self.docks.current;
                    editor.name.clear();
                    editor.error = None;
                }
            });
            let mut remove = None;
            ScrollArea::vertical()
                .max_height(ctx.content_rect().height() * 0.24)
                .show(ui, |ui| {
                    for (i, item) in editor.draft.saved.iter().enumerate() {
                        ui.horizontal(|ui| {
                            if ui.small_button("Remove").clicked() {
                                remove = Some(i);
                            }
                            if ui
                                .selectable_label(editor.name == item.name, &item.name)
                                .clicked()
                            {
                                editor.draft.active = item.layout;
                                editor.name.clone_from(&item.name);
                                editor.error = None;
                            }
                        });
                    }
                });
            if let Some(i) = remove {
                editor.draft.saved.remove(i);
                editor.name.clear();
                editor.error = None;
            }
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    TextEdit::singleline(&mut editor.name)
                        .hint_text("Layout name")
                        .char_limit(MAX_NAME)
                        .desired_width(230.),
                );
                let name = editor.name.trim();
                let exists = editor
                    .draft
                    .saved
                    .iter()
                    .any(|n| n.name.eq_ignore_ascii_case(name));
                if ui
                    .add_enabled(
                        !name.is_empty(),
                        egui::Button::new(if exists {
                            "Update preset"
                        } else {
                            "Add preset"
                        }),
                    )
                    .clicked()
                {
                    editor.error = editor.draft.remember(name).err();
                }
            });
            if let Some(error) = &editor.error {
                ui.colored_label(theme::WARNING, error);
            }
            ui.separator();
            ui.horizontal(|ui| {
                apply = ui.button("Apply and save").clicked();
                cancel = ui.button("Cancel").clicked();
                ui.weak("Active layout and presets apply to all programs.");
            });
        });
        if !cancel && !modal.should_close() {
            if apply {
                self.save_layouts(editor.draft, ctx);
            } else {
                self.docks.editor = Some(editor);
            }
        }
    }

    pub(super) fn desktop_panes(&mut self, ui: &mut egui::Ui) {
        let bounds = ui.available_rect_before_wrap();
        let width = ui.available_width();
        let (sidebar_range, code_range) = dock_ranges(width);
        #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
        let debugging = self.live_debugger.expanded();
        #[cfg(not(all(target_arch = "x86_64", any(target_os = "linux", windows))))]
        let debugging = false;

        // Preserve the debugger's full-height decompiler and its lower
        // inspector spanning navigation + listing. Bottom code stacks above it.
        let full_height = debugging
            && matches!(
                self.docks.current.decompiler,
                Decompiler::Left | Decompiler::Right
            );
        if full_height {
            let remaining = width
                - if self.docks.sidebar_hidden() {
                    0.
                } else {
                    sidebar_range.max
                };
            self.decompiler_dock(ui, code_range(remaining), (width - 260.).max(0.));
        }
        #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
        if debugging {
            self.live_debugger
                .dock(ui, !self.navigation_commands_blocked());
            if let Some((address, revision)) = self.live_debugger.static_request.take() {
                self.browse_live_address(address, revision);
            }
        }
        if !self.docks.sidebar_hidden() {
            let panel = if self.docks.current.sidebar == Sidebar::Left {
                egui::Panel::left("navigation-dock-v2")
            } else {
                egui::Panel::right("navigation-dock-v2")
            };
            let size = self
                .docks
                .current
                .sidebar_width
                .map_or(260., |ratio| width * ratio);
            let response = divided(panel, size, sidebar_range, &mut self.docks.restore_sidebar)
                .frame(theme::view_frame())
                .show(ui, |ui| self.navigation_panel(ui))
                .response;
            record(
                &mut self.docks.current.sidebar_width,
                response.rect.width(),
                width,
            );
        }
        if !full_height {
            self.decompiler_dock(ui, code_range(ui.available_width()), ui.available_width());
        }
        egui::CentralPanel::default()
            .frame(theme::view_frame())
            .show(ui, |ui| self.main_panel(ui));
        self.pane_targets(ui.ctx(), bounds);
    }

    fn decompiler_dock(&mut self, ui: &mut egui::Ui, range: egui::Rangef, width: f32) {
        let layout = self.docks.current;
        let panel = match layout.decompiler {
            Decompiler::Left => egui::Panel::left("decompiler-dock-v2"),
            Decompiler::Right => egui::Panel::right("decompiler-dock-v2"),
            Decompiler::Bottom => egui::Panel::bottom("decompiler-below"),
            Decompiler::Hidden => return,
        };
        let bottom = layout.decompiler == Decompiler::Bottom;
        let (range, size, span) = if bottom {
            let height = ui.available_height();
            (
                egui::Rangef::new(110f32.min(height * 0.35), height * 0.7),
                layout.code_height.unwrap_or(0.42) * height,
                height,
            )
        } else {
            (range, layout.code_width.unwrap_or(0.48) * width, width)
        };
        let response = divided(panel, size, range, &mut self.docks.restore_code)
            .frame(theme::view_frame())
            .show(ui, |ui| {
                if bottom {
                    ui.set_min_height(ui.available_height());
                }
                self.side_panel(ui);
            })
            .response;
        if bottom {
            record(
                &mut self.docks.current.code_height,
                response.rect.height(),
                span,
            );
        } else {
            record(
                &mut self.docks.current.code_width,
                response.rect.width(),
                span,
            );
        }
    }

    pub(super) fn tree_dock(&mut self, ui: &mut egui::Ui) {
        let height = ui.available_height();
        let panel = if self.docks.current.tree_below {
            egui::Panel::bottom("symbol-tree-dock")
        } else {
            egui::Panel::top("symbol-tree-dock")
        };
        let size = self
            .docks
            .current
            .tree_height
            .map_or_else(|| (height * 0.36).clamp(160., 450.), |v| v * height);
        let range = egui::Rangef::new(100f32.min(height * 0.35), height * 0.75);
        let response = divided(panel, size, range, &mut self.docks.restore_tree)
            .frame(theme::inner_frame())
            .show(ui, |ui| {
                ui.set_min_height(ui.available_height());
                let cached = self.cached_functions || self.cached_strings || self.cached_crypto;
                let pane = self.draggable_pane(ui.ctx(), theme::DockPane::Sidebar);
                theme::pane_tabs(
                    ui,
                    &mut self.program_tree,
                    &[(false, "Symbol Tree"), (true, "Program Trees")],
                    cached.then_some((
                        "Saved",
                        "Saved tree results; recompute each analysis to verify.",
                    )),
                    pane,
                    |_| {},
                );
                self.symbol_tree(ui);
            })
            .response;
        record(
            &mut self.docks.current.tree_height,
            response.rect.height(),
            height,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::tests::keyboard_app;
    use egui::{Event, FullOutput, Pos2, pos2};

    fn frame(app: &mut DesktopApp, ctx: &egui::Context, events: Vec<Event>) -> FullOutput {
        crate::app::tests::test_ui(
            ctx,
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    Pos2::ZERO,
                    egui::vec2(1400., 900.),
                )),
                events,
                ..Default::default()
            },
            |ui| app.desktop_panes(ui),
        )
    }

    fn position(out: &FullOutput, label: &str) -> Pos2 {
        out.shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::epaint::Shape::Text(text) if text.galley.text() == label => Some(text.pos),
                _ => None,
            })
            .unwrap_or_else(|| panic!("Missing {label}"))
    }

    #[test]
    fn saved_placement_survives_a_fresh_context_and_classic_can_be_reapplied() {
        let mut app = keyboard_app();
        let mut book = Layouts {
            active: Layout {
                sidebar: Sidebar::Right,
                decompiler: Decompiler::Bottom,
                tree_below: true,
                code_height: Some(0.4),
                tree_height: Some(0.45),
                ..Layout::default()
            },
            ..Layouts::default()
        };
        book.remember("Review").unwrap();
        let bytes = serde_json::to_vec(&book).unwrap();
        let loaded: Layouts = serde_json::from_slice(&bytes).unwrap();
        loaded.validate().unwrap();
        let ctx = egui::Context::default();
        theme::install(&ctx);
        app.save_layouts(loaded, &ctx);
        frame(&mut app, &ctx, vec![]);
        let alternate = frame(&mut app, &ctx, vec![]);
        assert!(position(&alternate, "Decompiler").y > 500.);
        assert!(position(&alternate, "Functions").x > 1000.);
        assert!(position(&alternate, "Symbol Tree").y > position(&alternate, "Functions").y);
        for _ in 0..2 {
            app.restore_classic_layout(&ctx);
            frame(&mut app, &ctx, vec![]);
            let classic = frame(&mut app, &ctx, vec![]);
            assert!(position(&classic, "Decompiler").x > position(&classic, "Listing").x);
            assert!(position(&classic, "Functions").x < 250.);
            assert!(position(&classic, "Symbol Tree").y < position(&classic, "Functions").y);
            app.docks.toggle_sidebar();
        }
        assert!(!app.dirty());
    }

    fn pointer(pos: Pos2, pressed: bool) -> Event {
        Event::PointerButton {
            pos,
            pressed,
            button: egui::PointerButton::Primary,
            modifiers: egui::Modifiers::NONE,
        }
    }

    fn drag_title(app: &mut DesktopApp, ctx: &egui::Context, title: &str, to: Pos2) -> FullOutput {
        frame(app, ctx, vec![]);
        let rendered = frame(app, ctx, vec![]);
        let from = position(&rendered, title) + egui::vec2(6., 6.);
        frame(app, ctx, vec![Event::PointerMoved(from)]);
        frame(app, ctx, vec![pointer(from, true)]);
        frame(app, ctx, vec![Event::PointerMoved(to)])
    }

    #[test]
    fn a_title_drop_reorders_real_panes_and_the_editor_can_save_the_arrangement() {
        use crate::app::tests::{pointer_events, rendered_text};
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let mut app = keyboard_app();
        frame(&mut app, &ctx, vec![]);
        let tabs = frame(&mut app, &ctx, vec![]);
        let title = position(&tabs, "Program Trees") + egui::vec2(5., 5.);
        frame(&mut app, &ctx, pointer_events(title));
        assert!(app.program_tree, "a click still activates the tab");

        let right = pos2(1360., 410.);
        let overlay = drag_title(&mut app, &ctx, "Functions", right);
        assert!(!rendered_text(&overlay).iter().any(|s| s == "Dock below"));
        position(&overlay, "Dock right");
        assert!(app.navigation_shortcuts_blocked(&ctx));
        frame(&mut app, &ctx, vec![pointer(right, false)]);
        assert!(app.program_tree);
        let below = pos2(650., 830.);
        let overlay = drag_title(&mut app, &ctx, "Decompiler", below);
        position(&overlay, "Dock below");
        frame(&mut app, &ctx, vec![pointer(below, false)]);
        assert!(!app.dirty());
        app.edit_layouts();
        let mut book = app.docks.editor.take().unwrap().draft;
        book.remember("Triage").unwrap();
        app.save_layouts(book, &ctx);
        app.restore_classic_layout(&ctx);
        frame(&mut app, &ctx, vec![]);
        app.apply_named_layout("Triage", &ctx);
        frame(&mut app, &ctx, vec![]);
        let result = frame(&mut app, &ctx, vec![]);
        assert!(position(&result, "Functions").x > 1000.);
        assert!(position(&result, "Decompiler").y > 400.);
        assert!(position(&result, "Listing").x < 300.);

        let left = pos2(35., 520.);
        drag_title(&mut app, &ctx, "Decompiler", left);
        frame(&mut app, &ctx, vec![pointer(left, false)]);
        frame(&mut app, &ctx, vec![]);
        let result = frame(&mut app, &ctx, vec![]);
        assert!(position(&result, "Decompiler").x < position(&result, "Listing").x);
        assert!(!app.dirty());
    }

    #[test]
    fn escape_file_jobs_and_drops_outside_a_target_leave_layout_unchanged() {
        use crate::app::tests::key_event;
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let mut app = keyboard_app();
        let target = pos2(1350., 450.);
        drag_title(&mut app, &ctx, "Symbol Tree", target);
        frame(
            &mut app,
            &ctx,
            vec![key_event(egui::Key::Escape, egui::Modifiers::NONE)],
        );
        frame(&mut app, &ctx, vec![pointer(target, false)]);
        assert_eq!(app.docks.current.sidebar, Sidebar::Left);

        let center = pos2(680., 430.);
        drag_title(&mut app, &ctx, "Decompiler", center);
        frame(&mut app, &ctx, vec![pointer(center, false)]);
        assert_eq!(app.docks.current.decompiler, Decompiler::Right);

        drag_title(&mut app, &ctx, "Symbol Tree", target);
        let (_sender, receiver) = mpsc::channel();
        app.file_job = Some(receiver);
        frame(&mut app, &ctx, vec![pointer(target, false)]);
        assert_eq!(app.docks.current.sidebar, Sidebar::Left);
        assert!(!egui::DragAndDrop::has_any_payload(&ctx));
        app.file_job = None;
        assert!(!app.dirty());
    }

    #[test]
    fn restored_dividers_accept_a_real_pointer_drag() {
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let mut app = keyboard_app();
        app.restore_classic_layout(&ctx);
        for _ in 0..3 {
            frame(&mut app, &ctx, vec![]);
        }
        let width = app.docks.current.sidebar_width.unwrap() * 1400.;
        let start = pos2(width - 1., 415.);
        let end = start + egui::vec2(58., 0.);
        frame(&mut app, &ctx, vec![Event::PointerMoved(start)]);
        frame(&mut app, &ctx, vec![pointer(start, true)]);
        frame(&mut app, &ctx, vec![Event::PointerMoved(end)]);
        frame(&mut app, &ctx, vec![pointer(end, false)]);
        frame(&mut app, &ctx, vec![]);
        let new_width = app.docks.current.sidebar_width.unwrap() * 1400.;
        assert!(
            new_width > width + 40.,
            "sidebar width {width} became {new_width}"
        );
    }

    #[test]
    fn presets_are_bounded_and_do_not_replace_classic() {
        let mut layouts = Layouts::default();
        assert!(layouts.remember("classic").is_err());
        assert!(layouts.remember("a\nb").is_err());
        assert!(layouts.remember("a\u{202e}b").is_err());
        for n in 0..MAX_LAYOUTS {
            layouts.remember(&format!("preset {n}")).unwrap();
        }
        assert!(layouts.remember("one more").is_err());
        layouts.active.decompiler = Decompiler::Hidden;
        layouts.remember("PRESET 0").unwrap();
        assert_eq!(layouts.saved[0].layout.decompiler, Decompiler::Hidden);
        layouts.validate().unwrap();
        let mut oversized = layouts.clone();
        oversized.saved.push(layouts.saved[0].clone());
        let bytes = serde_json::to_vec(&oversized).unwrap();
        assert!(serde_json::from_slice::<Layouts>(&bytes).is_err());
        layouts.saved[0].layout.tree_height = Some(2.);
        assert!(layouts.validate().is_err());
    }
}
