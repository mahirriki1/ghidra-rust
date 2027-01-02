//! Docked and native detached pane groups with per-layout split positions.
//! Fractions of the available area adapt the saved layout to a new viewport.
use super::*;
use serde::{Deserialize, Serialize};

mod drag;
mod floating;
mod stacks;
use floating::{PANES, placement};
use stacks::Tabs;

pub(super) const GROUPS: usize = 2 + Tab::ALL.len();

pub(super) fn initial_tabs() -> [Tab; GROUPS] {
    let mut tabs = [Tab::Listing; GROUPS];
    tabs[1] = Tab::Strings;
    tabs[2..].copy_from_slice(&Tab::ALL);
    tabs
}

const MAX_LAYOUTS: usize = 12;
const MAX_NAME: usize = 40;

use crate::theme::DockPane;

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Dock {
    #[default]
    Left,
    Right,
    Top,
    Bottom,
    Floating,
    Hidden,
}

impl Dock {
    fn panel(self, id: &'static str) -> Option<egui::Panel> {
        Some(match self {
            Self::Top => egui::Panel::top(id),
            Self::Bottom => egui::Panel::bottom(id),
            Self::Left => egui::Panel::left(id),
            Self::Right => egui::Panel::right(id),
            Self::Floating | Self::Hidden => return None,
        })
    }

    fn horizontal(self) -> bool {
        matches!(self, Self::Top | Self::Bottom)
    }

    fn label(self) -> &'static str {
        match self {
            Self::Top => "Top",
            Self::Bottom => "Bottom",
            Self::Left => "Left",
            Self::Right => "Right",
            Self::Floating => "Detach",
            Self::Hidden => "Hidden",
        }
    }
}

const POSITIONS: [Dock; 5] = [
    Dock::Left,
    Dock::Right,
    Dock::Top,
    Dock::Bottom,
    Dock::Floating,
];

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Layout {
    #[serde(default, skip_serializing_if = "Panels::grouped")]
    panels: Panels,
    #[serde(default, skip_serializing_if = "Tabs::classic")]
    tabs: Tabs,
    sidebar: Dock,
    decompiler: Dock,
    tree_below: bool,
    sidebar_width: Option<f32>,
    tree_height: Option<f32>,
    code_width: Option<f32>,
    code_height: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tree: Option<Dock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    analysis: Option<Dock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    annotations: Option<Position>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tree_size: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    analysis_size: Option<f32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Position {
    dock: Dock,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    size: Option<f32>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
struct Panels([Option<Position>; Tab::ALL.len()]);

impl Panels {
    fn grouped(&self) -> bool {
        self.0.iter().all(Option::is_none)
    }
}

impl Default for Layout {
    fn default() -> Self {
        Self {
            panels: Panels::default(),
            tabs: Tabs::default(),
            sidebar: Dock::Left,
            decompiler: Dock::Right,
            tree_below: false,
            sidebar_width: None,
            tree_height: None,
            code_width: None,
            code_height: None,
            tree: None,
            analysis: None,
            annotations: None,
            tree_size: None,
            analysis_size: None,
        }
    }
}

impl Layout {
    fn dock(&self, pane: DockPane) -> Option<Dock> {
        match pane {
            DockPane::Sidebar => Some(self.sidebar),
            DockPane::Decompiler => Some(self.decompiler),
            DockPane::Tree => self.tree,
            DockPane::Analysis => self.analysis,
            DockPane::Annotations => self.annotations.map(|p| p.dock),
            DockPane::Tab(tab) => self.panels.0[tab as usize].map(|p| p.dock),
        }
    }

    fn place(&mut self, pane: DockPane, target: Option<Dock>) {
        match pane {
            DockPane::Sidebar => self.sidebar = target.unwrap_or(Dock::Left),
            DockPane::Decompiler => self.decompiler = target.unwrap_or(Dock::Right),
            DockPane::Tree => self.tree = target,
            DockPane::Analysis => self.analysis = target,
            DockPane::Annotations => {
                self.annotations = target.map(|dock| Position {
                    dock,
                    size: self.annotations.and_then(|p| p.size),
                });
            }
            DockPane::Tab(tab) => {
                self.tabs.detach(tab, target.is_none());
                let position = &mut self.panels.0[tab as usize];
                *position = target.map(|dock| Position {
                    dock,
                    size: position.and_then(|p| p.size),
                });
            }
        }
    }

    fn valid(self) -> bool {
        [
            self.sidebar_width,
            self.tree_height,
            self.code_width,
            self.code_height,
            self.analysis_size,
            self.tree_size,
        ]
        .into_iter()
        .flatten()
        .all(|v| v.is_finite() && v > 0. && v < 1.)
            && self
                .panels
                .0
                .iter()
                .flatten()
                .chain(self.annotations.iter())
                .all(|p| {
                    p.dock != Dock::Hidden
                        && p.size.is_none_or(|v| v.is_finite() && v > 0. && v < 1.)
                })
            && self.tabs.valid(&self.panels)
            && self.analysis != Some(Dock::Hidden)
            && self.tree != Some(Dock::Hidden)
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
    last_sidebar: Dock,
    restore_separate: [bool; GROUPS + 1],
    headers: [Option<egui::Rect>; Tab::ALL.len()],
    #[cfg(all(test, windows, target_arch = "x86_64"))]
    rendered_native: bool,
    #[cfg(all(test, windows, target_arch = "x86_64"))]
    rendered_annotations: bool,
}

impl Docks {
    #[cfg(all(test, windows, target_arch = "x86_64"))]
    pub(super) fn detach_fixture(&mut self) {
        self.current
            .place(DockPane::Decompiler, Some(Dock::Floating));
        self.current.place(DockPane::Tree, Some(Dock::Left));
        self.current.place(DockPane::Analysis, Some(Dock::Bottom));
        self.current
            .place(DockPane::Annotations, Some(Dock::Floating));
        self.reapply();
        self.rendered_native = false;
        self.rendered_annotations = false;
    }

    #[cfg(all(test, windows, target_arch = "x86_64"))]
    pub(super) fn rendered_fixture(&self) -> bool {
        self.rendered_native
            && self.rendered_annotations
            && self.separate_tree()
            && self.split_analysis()
    }

    pub(super) fn annotations_docked(&self) -> bool {
        self.current.annotations.is_some()
    }

    pub fn separate_tree(&self) -> bool {
        self.current.tree.is_some()
    }

    pub(super) fn host(&self, tab: Tab) -> Option<DockPane> {
        if let Some(host) = self.current.tabs.host(tab) {
            Some(DockPane::Tab(host))
        } else if self.current.panels.0[tab as usize].is_some() {
            Some(DockPane::Tab(tab))
        } else if self.split_analysis() && !matches!(tab, Tab::Listing | Tab::Graph) {
            Some(DockPane::Analysis)
        } else {
            None
        }
    }

    pub fn split_analysis(&self) -> bool {
        self.current.analysis.is_some()
    }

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
        self.restore_separate.fill(true);
        if !self.sidebar_hidden() {
            self.last_sidebar = self.current.sidebar;
        }
    }

    pub(super) fn decompiler_hidden(&self) -> bool {
        self.current.decompiler == Dock::Hidden
    }

    pub fn sidebar_hidden(&self) -> bool {
        self.current.sidebar == Dock::Hidden
    }

    pub fn toggle_sidebar(&mut self) {
        self.current.sidebar = if self.sidebar_hidden() {
            self.last_sidebar
        } else {
            self.last_sidebar = self.current.sidebar;
            Dock::Hidden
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
            ui.set_width((ctx.content_rect().width() - 48.).clamp(220., 510.));
            ui.heading("Desktop layouts");
            ScrollArea::vertical()
                .id_salt("layout-choices")
                .max_height((ctx.content_rect().height() - 145.).max(54.))
                .show(ui, |ui| {
                    ui.weak("Drag pane edges in the desktop, then apply here to keep their sizes.");
                    ui.separator();
                    let layout = &mut editor.draft.active;
                    for (pane, title) in PANES {
                        ui.push_id(title, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(title);
                                placement(ui, pane, layout);
                            });
                        });
                    }
                    ui.collapsing("Individual panels", |ui| {
                        layout.arrange_tabs(ui, self);
                    });
                    if layout.tree.is_none() {
                        ui.checkbox(&mut layout.tree_below, "Show trees below the function list");
                    }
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
                });
            ui.separator();
            ui.horizontal_wrapped(|ui| {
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

    pub(super) fn tab_belongs_to(&self, tab: Tab, pane: Option<DockPane>) -> bool {
        self.docks.host(tab) == pane && self.tab_visible(tab)
    }

    fn tab_visible(&self, tab: Tab) -> bool {
        self.tool_visible(tab) && (tab != Tab::Search || self.searches.current.is_some())
    }

    /// Focus is global, but a split group continues drawing its selected tab.
    /// The renderer and on-demand Listing jobs must agree about visibility.
    pub(super) fn panel_selection(&self, pane: Option<DockPane>) -> Option<(Tab, Option<usize>)> {
        let group = match pane {
            None => Some(0),
            Some(DockPane::Analysis) => Some(1),
            Some(DockPane::Tab(tab)) => Some(2 + tab as usize),
            _ => None,
        };
        let focus = if self.tab == Tab::Search && self.searches.current.is_none() {
            Tab::Listing
        } else {
            self.tab
        };
        let tab = std::iter::once(focus)
            .chain(group.map(|index| self.split_tabs[index]))
            .chain(self.docks.tab_order())
            .find(|&tab| self.tab_belongs_to(tab, pane))?;
        Some((tab, group))
    }

    pub(super) fn listing_visible(&self) -> bool {
        self.panel_selection(self.docks.host(Tab::Listing))
            .is_some_and(|(selected, _)| selected == Tab::Listing)
    }

    pub(super) fn desktop_panes(&mut self, ui: &mut egui::Ui) {
        self.docks.headers.fill(None);
        let bounds = ui.available_rect_before_wrap();
        let width = ui.available_width();
        let (sidebar_range, code_range) = dock_ranges(width);
        #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
        if self.live_debugger.compact() {
            let enabled = !self.navigation_commands_blocked();
            if let Some(mut code) = self
                .live_debugger
                .workspace(ui, enabled, self.info.is_some())
            {
                self.debug_source_view(&mut code);
            }
            if let Some((address, revision)) = self.live_debugger.static_request.take() {
                self.browse_live_address(address, revision);
            }
            return;
        }
        #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
        let debugging = self.live_debugger.expanded();
        #[cfg(not(all(target_arch = "x86_64", any(target_os = "linux", windows))))]
        let debugging = false;

        // Preserve the debugger's full-height decompiler and its lower
        // inspector spanning navigation + listing. Bottom code stacks above it.
        let full_height =
            debugging && matches!(self.docks.current.decompiler, Dock::Left | Dock::Right);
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
        let sidebar = self.docks.current.sidebar;
        if let Some(panel) = sidebar.panel("navigation-dock-v2") {
            let horizontal = sidebar.horizontal();
            let (span, sidebar_range) = if horizontal {
                let height = ui.available_height().max(0.);
                (
                    height,
                    egui::Rangef::new(120f32.min(height * 0.3), height * 0.5),
                )
            } else {
                (width, sidebar_range)
            };
            let size = self
                .docks
                .current
                .sidebar_width
                .map_or(260., |ratio| span * ratio);
            let response = divided(panel, size, sidebar_range, &mut self.docks.restore_sidebar)
                .frame(theme::view_frame())
                .show(ui, |ui| self.navigation_panel(ui))
                .response;
            record(
                &mut self.docks.current.sidebar_width,
                if horizontal {
                    response.rect.height()
                } else {
                    response.rect.width()
                },
                span,
            );
        }
        if !full_height {
            self.decompiler_dock(ui, code_range(ui.available_width()), ui.available_width());
        }
        if self.annotations_open && !self.notes.editing() {
            self.separate_dock(ui, DockPane::Annotations, GROUPS, "notes-only");
        }
        self.separate_dock(ui, DockPane::Tree, 0, "tree-only");
        if self.panel_selection(Some(DockPane::Analysis)).is_some() {
            self.separate_dock(ui, DockPane::Analysis, 1, "analysis-only");
        }
        for tab in self.docks.tab_order() {
            let pane = DockPane::Tab(tab);
            if self.docks.current.dock(pane).is_some() && self.panel_selection(Some(pane)).is_some()
            {
                self.separate_dock(ui, pane, 2 + tab as usize, tab.title());
            }
        }
        egui::CentralPanel::default()
            .frame(theme::view_frame())
            .show(ui, |ui| self.main_panel(ui));
        self.floating_panes(ui.ctx());
        self.pane_targets(ui.ctx(), bounds);
    }

    fn decompiler_dock(&mut self, ui: &mut egui::Ui, range: egui::Rangef, width: f32) {
        let layout = self.docks.current;
        let Some(panel) = layout.decompiler.panel(if layout.decompiler.horizontal() {
            "decompiler-below"
        } else {
            "decompiler-dock-v2"
        }) else {
            return;
        };
        let bottom = layout.decompiler.horizontal();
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

    fn tree_contents(&mut self, ui: &mut egui::Ui) {
        let cached = self.cached_functions || self.cached_strings || self.cached_crypto;
        let pane = self.draggable_pane(ui.ctx(), DockPane::Tree);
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
                self.tree_contents(ui);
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
    fn a_visible_split_listing_keeps_its_worker_turn_without_stealing_focus() {
        let mut app = keyboard_app();
        app.set_listing_scope(program_listing::ListingScope::Program);
        app.tab = Tab::Graph;
        assert!(!app.listing_may_dispatch());
        app.docks
            .current
            .place(DockPane::Tab(Tab::Listing), Some(Dock::Floating));
        assert!(app.listing_may_dispatch());
        app.discovery_running = true;
        app.grant_listing_turn();
        assert!(app.listing_turn_outstanding());
        assert_eq!(app.tab, Tab::Graph);
        app.docks.current.place(DockPane::Tab(Tab::Listing), None);
        assert_eq!(app.next_listing_entries(), None);
        assert!(!app.listing_turn_outstanding());
        app.discovery_running = false;
        app.tab = Tab::Strings;
        app.docks
            .current
            .place(DockPane::Analysis, Some(Dock::Bottom));
        app.split_tabs[0] = Tab::Listing;
        assert!(app.listing_may_dispatch());
        app.split_tabs[0] = Tab::Graph;
        assert!(!app.listing_may_dispatch());
        app.docks
            .current
            .place(DockPane::Tab(Tab::Graph), Some(Dock::Right));
        assert!(app.listing_may_dispatch());
        assert_eq!(app.tab, Tab::Strings);
    }

    #[test]
    fn saved_placement_survives_a_fresh_context_and_classic_can_be_reapplied() {
        let mut app = keyboard_app();
        let mut book = Layouts {
            active: Layout {
                sidebar: Dock::Right,
                decompiler: Dock::Bottom,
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
        assert!(rendered_text(&overlay).iter().any(|s| s == "Dock below"));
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
        assert_eq!(app.docks.current.sidebar, Dock::Left);

        let center = pos2(680., 430.);
        drag_title(&mut app, &ctx, "Decompiler", center);
        frame(&mut app, &ctx, vec![pointer(center, false)]);
        assert_eq!(app.docks.current.decompiler, Dock::Right);

        drag_title(&mut app, &ctx, "Symbol Tree", target);
        let (_sender, receiver) = mpsc::channel();
        app.file_job = Some(receiver);
        frame(&mut app, &ctx, vec![pointer(target, false)]);
        assert_eq!(app.docks.current.sidebar, Dock::Left);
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
    fn moving_annotations_keeps_the_selected_record_draft_and_undo_stack() {
        let ctx = egui::Context::default();
        ctx.set_embed_viewports(true);
        theme::install(&ctx);
        let mut app = keyboard_app();
        let pc = app.selected.unwrap();
        app.open_comment(pc);
        let pane = DockPane::Annotations;
        app.docks.current.place(pane, Some(Dock::Bottom));
        app.docks.reapply();
        frame(&mut app, &ctx, vec![]);
        app.comment_edit = "saved value".into();
        app.apply_comment(pc);
        frame(&mut app, &ctx, vec![]);
        let revision = app.revision;
        app.comment_edit = "unapplied draft".into();
        for location in [Dock::Floating, Dock::Right, Dock::Bottom] {
            app.docks.current.place(pane, Some(location));
            app.docks.reapply();
            frame(&mut app, &ctx, vec![]);
            frame(&mut app, &ctx, vec![]);
            assert_eq!(app.current_comment_address(), Some(pc));
            assert_eq!(app.comment_edit, "unapplied draft");
            assert_eq!(app.note_at(pc).unwrap().comment, "saved value");
            assert_eq!(app.revision, revision);
            assert!(app.can_undo_edit());
        }
        let center = pos2(700., 560.);
        let overlay = drag_title(&mut app, &ctx, "Annotations", center);
        position(&overlay, "Window");
        frame(&mut app, &ctx, vec![pointer(center, false)]);
        assert!(!app.docks.annotations_docked());
        assert!(app.annotations_open);
        assert_eq!(app.comment_edit, "unapplied draft");
        app.undo(&ctx);
        assert!(app.note_at(pc).is_none_or(|note| note.comment.is_empty()));
    }

    #[test]
    fn detached_and_split_groups_keep_their_program_and_restore_from_presets() {
        let ctx = egui::Context::default();
        ctx.set_embed_viewports(true);
        theme::install(&ctx);
        let mut app = keyboard_app();
        let address = app.selected;
        let mut settings = Layouts::default();
        settings.active.place(DockPane::Tree, Some(Dock::Top));
        settings
            .active
            .place(DockPane::Analysis, Some(Dock::Bottom));
        settings
            .active
            .place(DockPane::Decompiler, Some(Dock::Floating));
        settings.remember("Split").unwrap();
        app.save_layouts(settings, &ctx);
        frame(&mut app, &ctx, vec![]);
        let output = frame(&mut app, &ctx, vec![]);
        assert!(position(&output, "Symbol Tree").y < position(&output, "Listing").y);
        assert!(position(&output, "Listing").y < position(&output, "Strings").y);
        assert_eq!(app.selected, address);
        assert!(!app.dirty());
        app.restore_classic_layout(&ctx);
        assert!(!app.docks.separate_tree());
        app.apply_named_layout("Split", &ctx);
        assert!(app.docks.separate_tree());
        assert_eq!(app.docks.current.decompiler, Dock::Floating);
        app.docks.current.place(DockPane::Decompiler, None);
        assert_eq!(app.docks.current.decompiler, Dock::Right);
        app.docks.current.place(DockPane::Analysis, None);
        assert!(!app.docks.split_analysis());
    }

    #[test]
    fn dragging_individual_tabs_preserves_selection_and_restores_their_default_group() {
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let mut app = keyboard_app();
        let address = app.selected;
        let bottom = pos2(655., 820.);
        drag_title(&mut app, &ctx, "Function Graph", bottom);
        frame(&mut app, &ctx, vec![pointer(bottom, false)]);
        frame(&mut app, &ctx, vec![]);
        let output = frame(&mut app, &ctx, vec![]);
        assert!(position(&output, "Function Graph").y > position(&output, "Listing").y);
        assert_eq!(app.docks.host(Tab::Graph), Some(DockPane::Tab(Tab::Graph)));
        assert_eq!(app.docks.host(Tab::Listing), None);
        assert_eq!(app.tab, Tab::Graph);
        assert_eq!(app.selected, address);

        app.edit_layouts();
        let mut preset = app.docks.editor.take().unwrap().draft;
        preset.remember("Independent").unwrap();
        let encoded = serde_json::to_vec(&preset).unwrap();
        let restored: Layouts = serde_json::from_slice(&encoded).unwrap();
        restored.validate().unwrap();
        app.docks.restore(&restored);
        let center = pos2(700., 560.);
        let overlay = drag_title(&mut app, &ctx, "Function Graph", center);
        position(&overlay, "Group");
        frame(&mut app, &ctx, vec![pointer(center, false)]);
        assert_eq!(app.docks.host(Tab::Graph), None);
        assert_eq!(app.tab, Tab::Graph);
        assert_eq!(app.selected, address);
        assert!(!app.dirty());
        app.docks.restore(&restored);
        assert_eq!(
            app.docks.current.dock(DockPane::Tab(Tab::Graph)),
            Some(Dock::Bottom)
        );
    }

    #[test]
    fn dropping_a_tab_on_another_panel_header_keeps_one_live_selected_tab_per_group() {
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let mut app = keyboard_app();
        let address = app.selected;
        let pane = DockPane::Tab(Tab::Graph);
        app.docks.current.place(pane, Some(Dock::Bottom));
        app.docks.reapply();
        for _ in 0..3 {
            frame(&mut app, &ctx, vec![]);
        }
        let output = frame(&mut app, &ctx, vec![]);
        let target = position(&output, "Function Graph");
        let overlay = drag_title(&mut app, &ctx, "Strings", target);
        position(&overlay, "Join Function Graph");
        frame(&mut app, &ctx, vec![pointer(target, false)]);
        frame(&mut app, &ctx, vec![]);
        assert_eq!(app.docks.host(Tab::Strings), Some(pane));
        assert_eq!(app.panel_selection(Some(pane)).unwrap().0, Tab::Strings);
        assert!(app.listing_visible());
        app.tab = Tab::Listing;
        assert_eq!(app.panel_selection(Some(pane)).unwrap().0, Tab::Strings);
        assert_eq!(app.selected, address);
        assert!(!app.dirty());
    }

    #[test]
    fn removed_stack_host_uses_visible_member_in_layout_editor_and_drop_target() {
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let mut app = keyboard_app();
        let pane = DockPane::Tab(Tab::Crypto);
        let mut layout = Layout::default();
        layout.place(pane, Some(Dock::Bottom));
        layout.join(Tab::Strings, Tab::Crypto);
        app.docks.current = layout;
        app.docks.reapply();
        let catalog = serde_json::from_str(r#"{"entries":[],"removed":["@crypto"]}"#).unwrap();
        app.save_extensions(catalog, &ctx);
        let out = crate::app::tests::test_ui(&ctx, Default::default(), |ui| {
            layout.arrange_tabs(ui, &app);
        });
        position(&out, "In Strings stack");
        assert!(
            crate::app::tests::rendered_text(&out)
                .iter()
                .all(|s| !s.contains("FindCrypt"))
        );

        for _ in 0..3 {
            frame(&mut app, &ctx, vec![]);
        }
        let target = position(&frame(&mut app, &ctx, vec![]), "Strings");
        let overlay = drag_title(&mut app, &ctx, "Function Graph", target);
        position(&overlay, "Join Strings");
        frame(&mut app, &ctx, vec![pointer(target, false)]);
        assert_eq!(app.docks.host(Tab::Graph), Some(pane));
        assert_eq!(app.docks.host(Tab::Strings), Some(pane));
        assert_eq!(app.panel_selection(Some(pane)).unwrap().0, Tab::Graph);
    }

    #[test]
    fn closing_search_keeps_its_sibling_listing_available() {
        let mut app = keyboard_app();
        let pane = DockPane::Tab(Tab::Search);
        app.docks.current.place(pane, Some(Dock::Floating));
        app.docks.current.join(Tab::Listing, Tab::Search);
        app.tab = Tab::Search;
        assert!(app.searches.current.is_none());
        assert!(app.listing_visible());
        let (visible, group) = app.panel_selection(Some(pane)).unwrap();
        assert_eq!(visible, Tab::Listing);
        assert!(group.is_some());
        assert!(!app.tab_belongs_to(Tab::Search, Some(pane)));
        assert!(!app.tab_belongs_to(Tab::Listing, None));
    }

    #[test]
    fn individual_placements_override_the_group_and_keep_distinct_sizes() {
        let mut docks = Docks::default();
        docks.current.place(DockPane::Analysis, Some(Dock::Top));
        for tab in Tab::ALL {
            let pane = DockPane::Tab(tab);
            let expected = if matches!(tab, Tab::Listing | Tab::Graph) {
                None
            } else {
                Some(DockPane::Analysis)
            };
            assert_eq!(docks.host(tab), expected);
            docks.current.place(pane, Some(Dock::Right));
            *docks.current.pane_size(pane).unwrap() = Some(0.1 + (tab as usize as f32) / 100.);
            assert_eq!(docks.host(tab), Some(pane));
        }
        assert!(docks.current.valid());
        let pane = DockPane::Tab(Tab::Listing);
        docks.current.place(pane, Some(Dock::Hidden));
        assert!(!docks.current.valid());
        docks.current.place(pane, None);
        let pane = DockPane::Tab(Tab::Hex);
        assert_eq!(*docks.current.pane_size(pane).unwrap(), Some(0.1 + 0.05));
        *docks.current.pane_size(pane).unwrap() = Some(f32::INFINITY);
        assert!(!docks.current.valid());
        docks.current.place(pane, None);
        assert_eq!(docks.host(Tab::Hex), Some(DockPane::Analysis));
        assert!(docks.current.valid());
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
        layouts.active.decompiler = Dock::Hidden;
        layouts.remember("PRESET 0").unwrap();
        assert_eq!(layouts.saved[0].layout.decompiler, Dock::Hidden);
        layouts.validate().unwrap();
        let mut oversized = layouts.clone();
        oversized.saved.push(layouts.saved[0].clone());
        let bytes = serde_json::to_vec(&oversized).unwrap();
        assert!(serde_json::from_slice::<Layouts>(&bytes).is_err());
        layouts.saved[0].layout.tree_height = Some(2.);
        assert!(layouts.validate().is_err());
    }
}
