//! Feed events to controls located from the rendered text in this viewport.
//! Positions follow the current DPI, window size and font metrics.
use super::*;
use crate::app::tests::pointer_events;
use egui::Pos2;

#[derive(Debug, Clone, Copy)]
pub(super) enum Arrange {
    First,
    Locate,
    Grab(Pos2),
    Move,
    Drop(Pos2),
    Placed,
    WaitDialog,
    HideSidebar,
    SelectName,
    TypeName,
    Add,
    WaitResize,
    Apply,
    Saved,
    Shortcut,
    Capture,
    Bind,
    Verify,
}

pub(super) fn label(ctx: &egui::Context, text: &str) -> Result<Pos2, String> {
    find_label(ctx, text, |s| s == text)
}

pub(super) fn starts_with(ctx: &egui::Context, text: &str) -> Result<Pos2, String> {
    find_label(ctx, text, |s| s.starts_with(text))
}

fn find_label(
    ctx: &egui::Context,
    text: &str,
    matches: impl Fn(&str) -> bool,
) -> Result<Pos2, String> {
    let mut layers = ctx.memory(|m| m.layer_ids().collect::<Vec<_>>());
    layers.reverse();
    layers.push(egui::LayerId::background());
    ctx.graphics(|graphics| {
        layers.into_iter().find_map(|id| {
            graphics.get(id)?.all_entries().find_map(|clipped| {
                let egui::epaint::Shape::Text(shape) = &clipped.shape else {
                    return None;
                };
                let center = shape.pos + 0.5 * shape.galley.size();
                (matches(shape.galley.text()) && clipped.clip_rect.contains(center))
                    .then_some(center)
            })
        })
    })
    .ok_or_else(|| format!("Missing visible control: {text}"))
}

fn primary(pos: Pos2, pressed: bool) -> Event {
    Event::PointerButton {
        pos,
        pressed,
        button: egui::PointerButton::Primary,
        modifiers: Modifiers::NONE,
    }
}

impl Run {
    pub(super) fn arrange(&mut self, stage: Arrange, ctx: &egui::Context) -> Result<Step, String> {
        use Arrange::*;
        let next = match stage {
            First => Locate,
            Locate => {
                let title = label(ctx, "Decompiler")?;
                if title.y >= ctx.content_rect().center().y {
                    return Err("Expected the classic decompiler at startup".into());
                }
                self.events.push(Event::PointerMoved(title));
                Grab(title)
            }
            Grab(title) => {
                self.events.push(primary(title, true));
                Move
            }
            Move => {
                let area = ctx.content_rect();
                let below = egui::pos2(area.center().x, area.bottom() - 0.15 * area.height());
                self.events.push(Event::PointerMoved(below));
                Drop(below)
            }
            Drop(below) => {
                if !egui::DragAndDrop::has_payload_of_type::<theme::DockPane>(ctx) {
                    return Err("The decompiler title did not start a pane drag".into());
                }
                self.events.push(primary(below, false));
                Placed
            }
            Placed => WaitDialog,
            WaitDialog => {
                if label(ctx, "Decompiler")?.y <= ctx.content_rect().center().y {
                    return Err("The decompiler did not dock below the listing".into());
                }
                self.app.run_action(commands::Action::Layouts, ctx);
                HideSidebar
            }
            HideSidebar => {
                if !self.app.docks.dialog_open() {
                    return Err("Layout editor did not open".into());
                }
                // The first sizing pass does not paint the dialog.
                if ctx.memory(|m| m.top_modal_layer().is_none()) {
                    return Ok(Step::Arrange(stage));
                }
                self.events.extend(pointer_events(label(ctx, "Hidden")?));
                SelectName
            }
            SelectName => {
                self.events
                    .extend(pointer_events(label(ctx, "Layout name")?));
                TypeName
            }
            TypeName => {
                self.events.push(Event::Text("Review".into()));
                Add
            }
            Add => {
                self.events
                    .extend(pointer_events(label(ctx, "Add preset")?));
                WaitResize
            }
            WaitResize => Apply,
            Apply => {
                label(ctx, "Update preset")?;
                self.events
                    .extend(pointer_events(label(ctx, "Apply and save")?));
                Saved
            }
            Saved => {
                if self.app.docks.dialog_open()
                    || !self.app.docks.sidebar_hidden()
                    || self.app.preferences.layout_names().next() != Some("Review")
                {
                    return Err("Layout dialog did not save the dragged preset".into());
                }
                if ctx.memory(|m| m.top_modal_layer().is_some()) {
                    return Ok(Step::Arrange(stage));
                }
                self.app.run_action(commands::Action::ConfigureKeys, ctx);
                Shortcut
            }
            Shortcut => {
                if !self.app.commands.open() {
                    return Err("Shortcut editor did not open".into());
                }
                if ctx.memory(|m| m.top_modal_layer().is_none()) {
                    return Ok(Step::Arrange(stage));
                }
                self.events
                    .extend(pointer_events(label(ctx, "Ctrl+Shift+P")?));
                Capture
            }
            Capture => {
                self.tap(Key::K, Modifiers::CTRL);
                Bind
            }
            Bind => {
                label(ctx, "Ctrl+K")?;
                self.events.extend(pointer_events(label(ctx, "Apply")?));
                Verify
            }
            Verify => {
                let original = key_event(Key::P, Modifiers::CTRL | Modifiers::SHIFT);
                if self.app.commands.open()
                    || self.app.shortcut(&original).is_some()
                    || self.app.shortcut(&key_event(Key::K, Modifiers::CTRL))
                        != Some(commands::Action::Palette)
                {
                    return Err("The saved palette shortcut was not installed".into());
                }
                return Ok(Step::LoadExtension);
            }
        };
        Ok(Step::Arrange(next))
    }
}

pub(super) fn check_saved(layouts: &docks::Layouts) {
    let book = serde_json::to_value(layouts).unwrap();
    assert_eq!(book["saved"].as_array().unwrap().len(), 1);
    assert_eq!(book["saved"][0]["name"], "Review");
    assert_eq!(book["saved"][0]["layout"], book["active"]);
    assert_eq!(book["active"]["sidebar"], "hidden");
    assert_eq!(book["active"]["decompiler"], "bottom");
    let height = book["active"]["code_height"].as_f64().unwrap();
    assert!((0.30..0.55).contains(&height));
}

#[test]
fn arranging_a_scaled_viewport_drives_the_same_controls_as_the_native_run() {
    let ctx = egui::Context::default();
    theme::install(&ctx);
    ctx.set_pixels_per_point(1.5);
    let root = tempfile::tempdir().unwrap();
    let (sender, _receiver) = mpsc::sync_channel(1);
    let mut run = Run::new(DesktopApp::empty(None), root.path().to_owned(), sender);
    for _ in 0..48 {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                Pos2::ZERO,
                egui::vec2(1160., 760.),
            )),
            events: std::mem::take(&mut run.events),
            ..Default::default()
        };
        let mut first = true;
        let _ = crate::app::tests::test_ui(&ctx, input, |ui| {
            run.app.draw(ui);
            if std::mem::take(&mut first) {
                run.tick(&ctx)
                    .unwrap_or_else(|e| panic!("{:?}: {e}", run.step));
            }
        });
        if matches!(run.step, Step::LoadExtension) {
            let settings = run.app.preferences.current.as_ref().unwrap();
            check_saved(&settings.layouts);
            assert_eq!(settings.bindings.label(commands::Action::Palette), "Ctrl+K");
            return;
        }
    }
    panic!("The layout check did not finish at {:?}", run.step);
}
