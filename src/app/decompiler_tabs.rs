//! Pins are navigation state. They never hold a graph, a worker, or a reference
//! that could keep an evicted result alive.
use super::*;

const MAX_PINS: usize = 8;

#[derive(Default)]
pub(super) struct Tabs {
    pins: Vec<Pin>,
    /// Explicit tab activation requests code even when Auto is off. Only
    /// this navigation can restore the old PC, after the graph is checked.
    activation: Option<(u64, u64)>,
}

struct Pin {
    entry: u64,
    pc: Option<u64>,
}

impl Tabs {
    fn get(&self, entry: u64) -> Option<&Pin> {
        self.pins.iter().find(|pin| pin.entry == entry)
    }

    pub(super) fn requested(&self, entry: u64, selection: u64) -> bool {
        self.activation == Some((entry, selection)) && self.get(entry).is_some()
    }
}

impl DesktopApp {
    fn tab_entry(&self) -> Option<u64> {
        self.view().map(|view| view.address).or(self.result_scope)
    }

    pub(crate) fn can_pin_decompiler(&self) -> bool {
        self.file_job.is_none()
            && self.decompiler_tabs.pins.len() < MAX_PINS
            && self.view().is_some_and(|view| {
                self.decompiler_tabs.get(view.address).is_none()
                    && self
                        .code
                        .as_ref()
                        .is_some_and(|c| c.address() == view.address)
            })
    }

    pub(crate) fn can_unpin_decompiler(&self) -> bool {
        self.file_job.is_none()
            && self
                .tab_entry()
                .is_some_and(|entry| self.decompiler_tabs.get(entry).is_some())
    }

    pub(crate) fn pin_decompiler(&mut self) {
        if self.can_pin_decompiler()
            && let Some(entry) = self.tab_entry()
        {
            let pc = self.selected.filter(|&pc| self.listing().contains(pc));
            self.decompiler_tabs.pins.push(Pin { entry, pc });
        }
    }

    pub(crate) fn unpin_decompiler(&mut self) {
        if self.can_unpin_decompiler()
            && let Some(entry) = self.tab_entry()
        {
            self.decompiler_tabs.pins.retain(|pin| pin.entry != entry);
        }
    }

    pub(crate) fn activate_decompiler_pin(&mut self, entry: u64, context: &egui::Context) {
        if self.file_job.is_some()
            || self.signature_change.is_some()
            || self.decompiler_tabs.get(entry).is_none()
            || self.view().is_some_and(|v| v.address == entry)
            || self
                .info
                .as_ref()
                .is_none_or(crate::packing::has_upx_warning)
        {
            return;
        }
        self.decompiler_tabs.activation = Some((entry, self.selection_generation.wrapping_add(1)));
        self.navigate(entry, true, context);
    }

    pub(super) fn remember_pin_instruction(&mut self, pc: u64) {
        if !self.decompiler_tabs.pins.is_empty()
            && let Some(entry) = self.view().map(|v| v.address)
            && self.listing().contains(pc)
            && let Some(pin) = self
                .decompiler_tabs
                .pins
                .iter_mut()
                .find(|pin| pin.entry == entry)
        {
            pin.pc = Some(pc);
        }
    }

    pub(super) fn restore_decompiler_pin(&mut self, entry: u64) {
        if self
            .decompiler_tabs
            .requested(entry, self.selection_generation)
            && self.selected == Some(entry)
            && let Some(pc) = self.decompiler_tabs.get(entry).and_then(|pin| pin.pc)
            && let Some(row) = self.listing().position(pc)
        {
            self.select_instruction(pc);
            self.pending_listing_scroll = Some(row);
            self.program.reveal = Some(program_listing::Reveal::Address(pc));
            if let Some(canvas) = &mut self.canvas {
                canvas.reveal_instruction(pc);
            }
        }
    }

    pub(super) fn show_decompiler_tabs(&mut self, ui: &mut egui::Ui) {
        if self.decompiler_tabs.pins.is_empty() {
            return;
        }
        let mut current = self.tab_entry();
        let mut names = Vec::with_capacity(MAX_PINS + 1);
        if current.is_none_or(|entry| self.decompiler_tabs.get(entry).is_none()) {
            names.push((current, "Current".to_owned()));
        }
        for pin in &self.decompiler_tabs.pins {
            let entry = pin.entry;
            let name = self.function_names(entry).map_or_else(
                || format!("{entry:#x}"),
                |(name, _)| {
                    format!(
                        "{} · {entry:x}",
                        crate::annotation_display::preview(name, 24)
                    )
                },
            );
            names.push((Some(entry), name));
        }
        let tabs = names
            .iter()
            .map(|(a, name)| (*a, name.as_str()))
            .collect::<Vec<_>>();
        let enabled = self.file_job.is_none() && self.signature_change.is_none();
        let changed = ui
            .add_enabled_ui(enabled, |ui| {
                theme::dock_tabs(ui, &mut current, &tabs, None, |_| {})
            })
            .inner;
        if changed && let Some(entry) = current {
            self.activate_decompiler_pin(entry, ui.ctx());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::tests::{semantic_app, show_code, show_view};

    #[test]
    fn pins_have_an_explicit_limit_and_never_keep_result_allocations() {
        let mut app = semantic_app();
        let initial = app.results.usage();
        let mut view = app.view().unwrap().clone();
        app.pin_decompiler();
        app.pin_decompiler();
        assert_eq!(app.decompiler_tabs.pins.len(), 1);
        assert_eq!(app.results.usage(), initial);
        for n in 1..=MAX_PINS {
            view.address = 0x1000 + n as u64 * 4;
            show_view(&mut app, view.clone());
            show_code(&mut app, "return;", vec![], SemanticInfo::default());
            assert!(!app.can_unpin_decompiler());
            app.pin_decompiler();
        }
        assert_eq!(app.decompiler_tabs.pins.len(), MAX_PINS);
        assert!(app.decompiler_tabs.get(0x1000).is_some());
        assert!(!app.can_pin_decompiler());
        app.clear_views();
        assert!(app.decompiler_tabs.pins.is_empty());
    }

    #[test]
    fn clicking_a_pinned_tab_uses_the_entry_even_with_duplicate_visible_names() {
        use crate::app::tests::{pointer_events, rendered_text, text_position};
        let mut app = semantic_app();
        for function in &mut app.info.as_mut().unwrap().functions {
            function.name = "repeated\ntitle".into();
        }
        app.pin_decompiler();
        app.select_instruction(0x1004);
        let mut other = app.view().unwrap().clone();
        other.address = 0x1040;
        show_view(&mut app, other);
        show_code(&mut app, "return;", vec![], SemanticInfo::default());
        app.selected = Some(0x1040);
        app.pin_decompiler();
        app.auto_decompile = false;
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let frame = |app: &mut DesktopApp, events| {
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(950.0, 200.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ui| app.show_decompiler_tabs(ui),
            );
            output.textures_delta.clear();
            output
        };
        let output = frame(&mut app, Vec::new());
        let titles = rendered_text(&output);
        for label in ["repeated title · 1000", "repeated title · 1040"] {
            assert!(titles.iter().any(|t| t == label), "{titles:?}");
        }
        let point = text_position(&output, "repeated title · 1000", 4);
        frame(&mut app, pointer_events(point));
        assert!(app.wants_decompilation(0x1000));
        assert_eq!(app.selected, Some(0x1000));
        assert!(app.code.is_none());
        assert!(app.semantic.mappings.is_empty());
        assert_eq!(app.decompiler_tabs.pins.len(), 2);
    }

    #[test]
    fn only_the_requested_tab_recovers_a_still_visible_instruction() {
        let mut app = semantic_app();
        let graph = app.graph.clone().unwrap();
        app.pin_decompiler();
        app.select_instruction(0x1004);
        let mut other = app.view().unwrap().clone();
        other.address = 0x1040;
        show_view(&mut app, other);
        app.selected = Some(0x1040);
        app.auto_decompile = false;
        let context = egui::Context::default();
        app.activate_decompiler_pin(0x1008, &context);
        assert_eq!(app.selected, Some(0x1040));
        app.activate_decompiler_pin(0x1000, &context);
        assert!(app.wants_decompilation(0x1000));
        assert!(app.code.is_none() && app.semantic.mappings.is_empty());
        assert_eq!(app.history.last().unwrap().address(), 0x1000);
        app.adopt_graph(graph.clone(), ResultOrigin::Computed);
        assert_eq!(app.selected, Some(0x1004));
        assert_eq!(app.pending_listing_scroll, Some(1));
        app.decompiler_tabs.pins[0].pc = Some(0x1002);
        app.selected = Some(0x1000);
        app.adopt_graph(graph.clone(), ResultOrigin::Computed);
        assert_eq!(app.selected, Some(0x1000));
        app.decompiler_tabs.pins[0].pc = Some(0x1008);
        app.selection_generation += 1;
        app.adopt_graph(graph, ResultOrigin::Computed);
        assert_eq!(app.selected, Some(0x1000));
        assert!(!app.wants_decompilation(0x1000));
        app.unpin_decompiler();
        assert!(!app.can_unpin_decompiler());
    }
}
