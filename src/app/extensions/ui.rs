use super::*;
use egui::{Align, Button, Color32, Layout, Ui, vec2};

#[derive(Default, PartialEq, Eq, Clone, Copy)]
pub(super) enum Page {
    #[default]
    Main,
    Activity,
    Install,
    Remove,
    Inspect(usize),
}
pub(super) enum Decision {
    None,
    Close,
    Back,
    Update(Catalog, String),
    Load,
    Palette,
    Run(String),
    Trust,
    Apply,
    Undo,
    Go(Link),
}

/// Small vector package marks stay readable at fractional UI scaling.
fn mark(ui: &mut Ui, id: &str, size: f32) {
    let color = match id {
        "@lens" => theme::ACCENT,
        "@flow" => theme::BLUE,
        "@notes" => theme::SYNTAX_KEYWORD,
        "@types" => theme::EDGE_TRUE,
        "@bridge" => theme::ERROR,
        _ => theme::DATA_POINTER,
    };
    let (rect, _) = ui.allocate_exact_size(vec2(size, size), egui::Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, 7, color.gamma_multiply(0.13));
    p.rect_stroke(
        rect,
        7,
        (1., color.gamma_multiply(0.4)),
        egui::StrokeKind::Inside,
    );
    let scale = size / 34.;
    let at = |x: i8, y: i8| rect.center() + vec2(x as f32, y as f32) * scale;
    let stroke = egui::Stroke::new(1.5 * scale, color);
    let line = |points: &[(i8, i8)]| {
        p.add(egui::Shape::line(
            points.iter().map(|&(x, y)| at(x, y)).collect(),
            stroke,
        ));
    };
    match id {
        "@decode" => {
            line(&[(-5, -6), (-10, 0), (-5, 6)]);
            line(&[(5, -6), (10, 0), (5, 6)]);
            line(&[(2, -9), (-2, 9)]);
        }
        "@crypto" => {
            p.circle_stroke(at(-2, -2), 7. * scale, stroke);
            line(&[(3, 3), (10, 10)]);
            line(&[(-5, -2), (1, -2)]);
        }
        "@lens" => {
            for x in [-1, 1] {
                for y in [-1, 1] {
                    line(&[(5 * x, 9 * y), (9 * x, 9 * y), (9 * x, 5 * y)]);
                }
                let left = if x < 0 { -4 } else { 2 };
                line(&[(left, -3), (left + 3, -3), (left + 3, 1), (left + 1, 3)]);
            }
        }
        "@flow" => {
            for (x, y) in [(0, -6), (-7, 6), (7, 6)] {
                p.rect_stroke(
                    egui::Rect::from_center_size(at(x, y), vec2(6., 5.) * scale),
                    1,
                    stroke,
                    egui::StrokeKind::Middle,
                );
            }
            line(&[(0, -3), (0, 0)]);
            line(&[(-7, 3), (-7, 0), (7, 0), (7, 3)]);
        }
        "@notes" => line(&[
            (-7, 10),
            (-7, -8),
            (-2, -9),
            (4, -7),
            (8, -8),
            (8, 2),
            (4, 3),
            (-2, 1),
            (-7, 2),
        ]),
        "@bridge" => {
            line(&[(-10, 6), (10, 6)]);
            line(&[(-8, -6), (-8, 6)]);
            line(&[(8, -6), (8, 6)]);
            line(&[(-8, -4), (-4, 0), (0, 2), (4, 0), (8, -4)]);
            for x in [-4, 4] {
                line(&[(x, 0), (x, 6)]);
            }
        }
        "@types" => {
            for x in [-1, 1] {
                line(&[
                    (3 * x, -9),
                    (6 * x, -9),
                    (7 * x, -7),
                    (7 * x, -3),
                    (10 * x, 0),
                    (7 * x, 3),
                    (7 * x, 7),
                    (6 * x, 9),
                    (3 * x, 9),
                ]);
            }
            line(&[(-2, 4), (2, -4)]);
        }
        "@hex" => {
            line(&[
                (0, -10),
                (9, -5),
                (9, 5),
                (0, 10),
                (-9, 5),
                (-9, -5),
                (0, -10),
            ]);
            line(&[(-3, -4), (-3, 4)]);
            line(&[(3, -4), (3, 4)]);
            line(&[(-3, 0), (3, 0)]);
        }
        _ => {
            p.circle_stroke(rect.center(), 8. * scale, stroke);
            for x in [-1, 1] {
                line(&[(5 * x, 0), (10 * x, 0)]);
                line(&[(0, 5 * x), (0, 10 * x)]);
            }
        }
    }
}
fn right(ui: &mut Ui, body: impl FnOnce(&mut Ui)) {
    ui.with_layout(Layout::right_to_left(Align::Center), body);
}
fn source(ui: &mut Ui, text: &str) {
    ui.add(
        egui::Label::new(RichText::new(text).monospace().color(theme::DATA_POINTER))
            .wrap()
            .selectable(true),
    );
}
fn searches(ui: &mut Ui, manifest: &Manifest) {
    for c in &manifest.commands {
        ui.strong(&c.title);
        ui.weak(format!("{}/{}", manifest.id, c.id));
        source(ui, &c.search.review());
        ui.separator();
    }
}
fn trust_notice(ui: &mut Ui) {
    ui.colored_label(theme::WARNING,"External code runs with your user permissions. It can access files and the network. API limits do not sandbox it.");
}

impl Manager {
    pub(super) fn show(
        &mut self,
        ui: &mut Ui,
        cat: &Catalog,
        label: &str,
        available: bool,
        stamp: Option<&Binding>,
        palette: (&str, bool),
    ) -> Decision {
        let (tooltip, shortcut) = palette;
        let area = ui.ctx().content_rect();
        let width = (area.width() - 44.).clamp(245., 890.);
        let height = (area.height() - 138.).clamp(145., 546.);
        ui.set_width(width);
        let narrow = width < 630.;
        let mut action = Decision::None;
        if let Some(stop) = &self.stop {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(if stop.load(Ordering::Relaxed) {
                    "Canceling…"
                } else {
                    "Working…"
                });
                if ui.button("Cancel").clicked() {
                    action = Decision::Back
                }
            });
            return action;
        }
        if let Some(error) = &self.error {
            ui.add(egui::Label::new(RichText::new(error).color(theme::WARNING)).truncate())
                .on_hover_text(error);
        }
        if let Some(t) = &self.trust {
            ui.heading("Trust this command once?");
            ScrollArea::vertical()
                .id_salt("trust")
                .max_height(height)
                .show(ui, |ui| {
                    ui.strong(format!("{} · {}", t.run.key, t.run.title));
                    trust_notice(ui);
                    ui.label(format!(
                        "Send {} {:?} records from {label}",
                        t.request.records.len(),
                        t.request.scope
                    ));
                    source(ui, &t.exe.path.to_string_lossy());
                    ui.label(format!("SHA-256  {}", t.exe.hash));
                    ui.weak(if t.run.output.labels {
                        "Can propose string labels for review"
                    } else {
                        "Read-only results"
                    });
                    if t.request.truncated {
                        ui.colored_label(theme::WARNING, "Only a limited preview will be sent.");
                    }
                    if let Some(script) = &t.python {
                        ui.strong("Python source");
                        source(ui, script);
                        ui.collapsing("SDK prelude", |ui| source(ui, runner::PYTHON_SDK));
                    }
                });
            ui.horizontal(|ui| {
                if ui.button("Cancel").clicked() {
                    action = Decision::Back
                }
                if ui
                    .add_enabled(
                        stamp == Some(&t.run.binding),
                        Button::new("Trust and run once"),
                    )
                    .clicked()
                {
                    action = Decision::Trust
                }
            });
            if stamp != Some(&t.run.binding) {
                ui.weak(STALE);
            }
            return action;
        }
        let list = cat.packages();
        if self.preview.is_some() || self.tool.is_some() {
            ui.heading("Review installation");
            let (id, name) = if let Some(m) = &self.preview {
                (&m.id, &m.name)
            } else {
                let t = self.tool.as_ref().unwrap();
                (&t.id, &t.name)
            };
            let label = if list.iter().any(|p| p.meta.id == id) {
                "Replace and enable"
            } else {
                "Install and enable"
            };
            ScrollArea::vertical()
                .id_salt("review")
                .max_height(height)
                .show(ui, |ui| {
                    ui.strong(format!("{name}  ·  {id}"));
                    if let Some(m) = &self.preview {
                        ui.weak("Data-only search definitions · API v1");
                        searches(ui, m)
                    }
                    if let Some(t) = &self.tool {
                        trust_notice(ui);
                        ui.weak("Select and confirm an executable for each run.");
                        source(ui, &serde_json::to_string_pretty(t).unwrap());
                    }
                });
            let mut accept = false;
            ui.horizontal(|ui| {
                accept = ui.button(label).clicked();
                if ui.button("Cancel").clicked() {
                    action = Decision::Back
                }
            });
            if accept {
                let result = if let Some(m) = &self.preview {
                    cat.with(m.clone())
                } else {
                    cat.with_tool(self.tool.clone().unwrap())
                };
                match result {
                    Ok(next) => {
                        let (id, name) = (id.clone(), name.clone());
                        self.select(&id);
                        self.filter = 0;
                        self.query.clear();
                        action = Decision::Update(next, format!("Installed {name}"))
                    }
                    Err(e) => self.error = Some(e),
                }
            }
            return action;
        }
        if !list.iter().any(|p| p.meta.id == self.selected) {
            self.selected = list.first().map_or("", |p| p.meta.id).into()
        }
        if self.page != Page::Main {
            ui.horizontal(|ui| {
                ui.heading(match self.page {
                    Page::Activity => "Activity",
                    Page::Install => "Install extension",
                    Page::Remove => "Remove extension",
                    _ => "Inspect result",
                });
                right(ui, |ui| {
                    if Icon::Close
                        .button(ui, "Back (Escape)", true, false)
                        .clicked()
                    {
                        action = Decision::Back
                    }
                })
            });
            ScrollArea::vertical()
                .id_salt("extension-page")
                .max_height(height)
                .show(ui, |ui| match self.page {
                    Page::Activity => {
                        if self.activity.is_empty() {
                            ui.weak("No activity this session.");
                        }
                        for text in &self.activity {
                            ui.label(text);
                            ui.separator();
                        }
                    }
                    Page::Install => {
                        if ui
                            .button("Install from file…")
                            .on_hover_text("Inspect a local .grext or .grtool package")
                            .clicked()
                        {
                            action = Decision::Load
                        }
                        for m in BUNDLED
                            .iter()
                            .filter(|m| cat.removed.iter().any(|s| s == m.id))
                        {
                            if ui.button(format!("Restore bundled {}", m.name)).clicked() {
                                let mut next = cat.clone();
                                toggle(&mut next.removed, m.id);
                                self.select(m.id);
                                action = Decision::Update(next, format!("Restored {}", m.name));
                            }
                        }
                    }
                    Page::Remove => {
                        if let Some(item) = list.iter().find(|p| p.meta.id == self.selected) {
                            ui.label(format!(
                                "Remove {} and its pins from desktop preferences?",
                                item.meta.name
                            ));
                            if ui.button("Cancel").clicked() {
                                action = Decision::Back
                            }
                            if ui
                                .button(RichText::new("Remove").color(theme::ERROR))
                                .clicked()
                            {
                                let mut next = cat.clone();
                                next.remove(&self.selected);
                                action =
                                    Decision::Update(next, format!("Removed {}", item.meta.name))
                            }
                        }
                    }
                    Page::Inspect(i) => {
                        if let Some(r) = self
                            .output
                            .as_ref()
                            .filter(|r| stamp == Some(&r.binding))
                            .and_then(|r| r.output.rows.get(i))
                        {
                            source(ui, &r.text);
                            ui.label(&r.detail);
                            if !matches!(r.link, Link::Unmapped(_))
                                && ui.button(format!("Open {}", location(r.link))).clicked()
                            {
                                action = Decision::Go(r.link)
                            }
                            if !r.sites.is_empty() {
                                ui.weak("Reference sites · up to 32");
                            }
                            for pc in &r.sites {
                                if ui.button(format!("Go to {pc:X}")).clicked() {
                                    action = Decision::Go(Link::Address(*pc))
                                }
                            }
                        } else {
                            ui.weak(STALE);
                        }
                    }
                    Page::Main => {}
                });
            return action;
        }
        ui.horizontal(|ui| {
            if narrow {
                if Icon::Sidebar
                    .button(ui, "Show extensions", true, self.browse)
                    .clicked()
                {
                    self.browse = !self.browse
                }
            } else {
                theme::brand_mark(ui);
                ui.weak("Ghidra Rust   /");
            }
            ui.strong("Extensions");
            right(ui, |ui| {
                if Icon::Close
                    .button(ui, "Close (Escape)", true, false)
                    .clicked()
                {
                    action = Decision::Close
                }
                if ui
                    .button("Install…")
                    .on_hover_text("Install from file or restore a bundled extension")
                    .clicked()
                {
                    self.page = Page::Install
                }
                if Icon::Code.button(ui, tooltip, true, false).clicked() || shortcut {
                    action = Decision::Palette
                }
            });
        });
        ui.separator();
        let browse = narrow && self.browse;
        ui.allocate_ui_with_layout(
            vec2(width, height),
            Layout::left_to_right(Align::Min),
            |ui| {
                if !narrow || browse {
                    let side = if narrow {
                        width
                    } else {
                        (width * 0.31).clamp(211., 278.)
                    };
                    ui.allocate_ui_with_layout(
                        vec2(side, height),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.set_width(side);
                            self.sidebar(ui, &list, height);
                        },
                    );
                    if !narrow {
                        ui.separator();
                    }
                }
                if !browse {
                    let w = ui.available_width().max(1.);
                    ui.allocate_ui_with_layout(
                        vec2(w, height),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.set_width(w);
                            ui.set_height(height);
                            ScrollArea::vertical()
                                .id_salt(("extension-detail", &self.selected, self.tab))
                                .max_height(height)
                                .show(ui, |ui| {
                                    if let Some(p) =
                                        list.iter().find(|p| p.meta.id == self.selected)
                                    {
                                        ui.push_id(p.meta.id, |ui| {
                                            self.detail(ui, cat, p, available, stamp, &mut action)
                                        });
                                    } else {
                                        ui.weak("Choose Install to get started.");
                                    }
                                });
                        },
                    );
                }
            },
        );
        ui.separator();
        ui.horizontal(|ui| {
            let on = list.iter().filter(|p| p.enabled).count();
            ui.weak(format!("{on} enabled · {} installed", list.len()));
            if !narrow && let Some(event) = self.activity.front() {
                ui.add(
                    egui::Label::new(
                        RichText::new(crop(event, 48))
                            .small()
                            .color(theme::DATA_POINTER),
                    )
                    .truncate(),
                );
            }
            right(ui, |ui| {
                ui.add(egui::Label::new(RichText::new(label).small().monospace()).truncate());
            });
        });
        action
    }

    fn sidebar(&mut self, ui: &mut Ui, list: &[Item<'_>], height: f32) {
        ui.horizontal(|ui| {
            ui.add(
                TextEdit::singleline(&mut self.query)
                    .desired_width(ui.available_width() - 42.)
                    .char_limit(96)
                    .hint_text("Search extensions"),
            );
            egui::Popup::menu(&Icon::Filter.button(
                ui,
                "Filter installed extensions",
                true,
                self.filter != 0,
            ))
            .show(|ui| {
                for (i, name) in ["All installed", "Enabled", "Disabled"].iter().enumerate() {
                    if ui.selectable_value(&mut self.filter, i, *name).clicked() {
                        ui.close()
                    }
                }
            });
        });
        let query = self.query.trim().to_ascii_lowercase();
        let items = list
            .iter()
            .filter(|p| p.matches(&query, self.filter))
            .collect::<Vec<_>>();
        ui.weak(format!(
            "{}    {}",
            ["INSTALLED", "ENABLED", "DISABLED"][self.filter],
            items.len()
        ));
        ScrollArea::vertical()
            .id_salt("installed")
            .auto_shrink([false, false])
            .max_height((height - 86.).max(64.))
            .show(ui, |ui| {
                if items.is_empty() {
                    ui.weak("No extensions found");
                }
                for p in items {
                    let m = p.meta;
                    ui.push_id(m.id, |ui| {
                        let response = ui.add(
                            Button::new("")
                                .frame_when_inactive(false)
                                .selected(self.selected == m.id)
                                .min_size(vec2(ui.available_width(), 52.)),
                        );
                        let rect = response.rect;
                        let mut child = ui.new_child(
                            egui::UiBuilder::new()
                                .max_rect(rect.shrink2(vec2(7., 4.)))
                                .layout(Layout::left_to_right(Align::Center)),
                        );
                        mark(&mut child, m.id, 32.);
                        let mut cell = rect.shrink2(vec2(0., 5.));
                        cell.min.x += 41.;
                        cell.max.x -= 19.;
                        cell.max.y = rect.center().y;
                        theme::cell_text(
                            ui,
                            cell,
                            RichText::new(m.name).strong(),
                            if p.enabled { theme::TEXT } else { theme::MUTED },
                        );
                        theme::cell_text(
                            ui,
                            cell.translate(vec2(0., 19.)),
                            RichText::new(format!("{} · {}", m.kind, m.runtime)).small(),
                            theme::MUTED,
                        );
                        ui.painter().circle_filled(
                            rect.right_center() - vec2(12., 0.),
                            3.,
                            if p.enabled {
                                theme::EDGE_TRUE
                            } else {
                                theme::MUTED
                            },
                        );
                        response.widget_info(|| {
                            egui::WidgetInfo::labeled(egui::Role::Button, true, m.name)
                        });
                        if response
                            .on_hover_text(format!(
                                "{} · {}",
                                m.name,
                                if p.enabled { "Enabled" } else { "Disabled" }
                            ))
                            .clicked()
                        {
                            self.select(m.id)
                        }
                    });
                }
            });
        ui.separator();
        if ui
            .button(format!("Activity    {}", self.activity.len()))
            .clicked()
        {
            self.page = Page::Activity
        }
    }

    fn detail(
        &mut self,
        ui: &mut Ui,
        cat: &Catalog,
        p: &Item<'_>,
        available: bool,
        stamp: Option<&Binding>,
        action: &mut Decision,
    ) {
        let m = p.meta;
        let external = p.tool.is_some() || m.id == "@notes";
        ui.horizontal(|ui| {
            mark(ui, m.id, 43.);
            let w = (ui.available_width() - 81.).max(72.);
            ui.allocate_ui_with_layout(vec2(w, 44.), Layout::top_down(Align::Min), |ui| {
                ui.add(egui::Label::new(RichText::new(m.name).size(18.).strong()).truncate())
                    .on_hover_text(m.name);
                ui.add(
                    egui::Label::new(
                        RichText::new(format!("{} · {} · API v1", m.runtime, m.kind))
                            .small()
                            .weak(),
                    )
                    .truncate(),
                );
            });
            right(ui, |ui| {
                egui::Popup::menu(&Icon::More.button(ui, "Extension options", true, false)).show(
                    |ui| {
                        if ui.button("View manifest").clicked() {
                            self.tab = 2;
                            ui.close()
                        }
                        if ui.button("Remove extension…").clicked() {
                            self.page = Page::Remove;
                            ui.close()
                        }
                    },
                );
                let toggle_label = if p.enabled { "Disable" } else { "Enable" };
                let (_, rect) = ui.allocate_space(vec2(34., 25.));
                let response = ui.interact(
                    rect,
                    egui::Id::unique(("extension-enabled", m.id)),
                    egui::Sense::click(),
                );
                let c = rect.center();
                ui.painter().rect_filled(
                    egui::Rect::from_center_size(c, vec2(30., 16.)),
                    9,
                    if p.enabled {
                        theme::ACCENT
                    } else {
                        theme::MUTED
                    },
                );
                ui.painter().circle_filled(
                    c + vec2(if p.enabled { 7. } else { -7. }, 0.),
                    6.,
                    Color32::WHITE,
                );
                response.widget_info(|| {
                    egui::WidgetInfo::labeled(egui::Role::Button, true, toggle_label)
                });
                if response
                    .on_hover_text(format!("{toggle_label} {}", m.name))
                    .clicked()
                {
                    let mut next = cat.clone();
                    if let Some(e) = next.entries.iter_mut().find(|e| e.manifest.id == m.id) {
                        e.enabled = !p.enabled
                    } else {
                        toggle(&mut next.disabled, m.id)
                    }
                    *action = Decision::Update(next, format!("{toggle_label}d {}", m.name))
                }
            });
        });
        ui.label(m.description);
        ui.horizontal_wrapped(|ui| {
            theme::tab(ui, &mut self.tab, 0, "Commands");
            theme::tab(ui, &mut self.tab, 1, "Permissions");
            theme::tab(
                ui,
                &mut self.tab,
                2,
                if m.runtime == "Python" {
                    "Source"
                } else {
                    "Manifest"
                },
            );
        });
        ui.separator();
        let denied = cat.denied.iter().any(|id| id == m.id);
        if self.tab == 1 {
            ui.strong(if m.id == "@decode" {
                "Manual edits only"
            } else {
                "Read only"
            });
            ui.label(m.access);
            if m.labels {
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    ui.label("Propose labels");
                    let mut deny = denied;
                    if theme::segmented(ui, &mut deny, &[(false, "Ask"), (true, "Deny")]) {
                        let mut next = cat.clone();
                        toggle(&mut next.denied, m.id);
                        *action = Decision::Update(
                            next,
                            format!(
                                "{} · labels {}",
                                m.name,
                                if deny { "denied" } else { "ask" }
                            ),
                        )
                    }
                });
                ui.weak("Only selected proposals can be applied after review.");
            }
            ui.separator();
            if external {
                trust_notice(ui)
            } else {
                ui.weak("No API access to the network or unrelated files.");
            }
            return;
        }
        if self.tab == 2 {
            if let Some(script) = p.python() {
                source(ui, &script);
                ui.collapsing("SDK prelude", |ui| source(ui, runner::PYTHON_SDK));
                ui.separator();
            }
            if let Some(manifest) = p.manifest {
                searches(ui, manifest)
            }
            source(ui, &p.source());
            return;
        }
        ScrollArea::vertical()
            .id_salt("commands")
            .max_height(155.)
            .show(ui, |ui| {
                for &(id, title, op) in &p.commands {
                    let key = format!("{}/{id}", m.id);
                    let can_run = (available || Catalog::opens_tab(&key))
                        && p.enabled
                        && !(denied && matches!(op, Op::Labels | Op::Tool));
                    let pinned = cat.pinned(&key);
                    ui.push_id(id, |ui| {
                        ui.horizontal(|ui| {
                            let button = Button::new(title).frame_when_inactive(false).truncate();
                            let width = (ui.available_width() - 76.).max(48.);
                            let clicked = ui
                                .add_enabled_ui(can_run, |ui| ui.add_sized([width, 32.], button))
                                .inner
                                .on_hover_text(title)
                                .on_disabled_hover_text(if denied {
                                    "Check Permissions"
                                } else {
                                    "Enable and open a program first"
                                })
                                .clicked();
                            if Icon::Pin
                                .button(
                                    ui,
                                    if Catalog::opens_tab(&key) {
                                        if pinned {
                                            "Unpin tab and palette command"
                                        } else {
                                            "Pin tab and palette command"
                                        }
                                    } else if pinned {
                                        "Unpin from command palette"
                                    } else {
                                        "Pin to command palette"
                                    },
                                    true,
                                    pinned,
                                )
                                .clicked()
                            {
                                let mut next = cat.clone();
                                toggle(&mut next.pins, &key);
                                *action = Decision::Update(
                                    next,
                                    format!(
                                        "{} {title}",
                                        if pinned { "Unpinned" } else { "Pinned" }
                                    ),
                                )
                            }
                            if Icon::Resume
                                .button(ui, &format!("Run {title}"), can_run, false)
                                .clicked()
                                || clicked
                            {
                                *action = Decision::Run(key)
                            }
                        })
                    });
                }
            });
        ui.separator();
        if !p.enabled {
            ui.weak("Enable this extension to run commands.");
            return;
        }
        if m.open_action().is_some() {
            ui.weak("Pin the Open command to keep its tab visible across programs.");
            return;
        }
        let Some(run) = self
            .output
            .as_mut()
            .filter(|r| r.key.split_once('/').is_some_and(|(pkg, _)| pkg == m.id))
        else {
            ui.weak(if available {
                "Run a command to see results."
            } else {
                "Open a program to run commands."
            });
            return;
        };
        if Some(&run.binding) != stamp {
            ui.weak(STALE);
            return;
        }
        let out = &mut run.output;
        let mut clear = false;
        ui.horizontal(|ui| {
            ui.strong(if out.labels {
                "Review labels"
            } else {
                "Results · Read only"
            });
            ui.weak(out.rows.len().to_string());
            right(ui, |ui| {
                clear = Icon::Close
                    .button(ui, "Clear results", true, false)
                    .clicked()
            });
        });
        if clear {
            self.output = None;
            return;
        }
        ui.weak(&run.title);
        if !out.labels && !out.rows.is_empty() {
            let first = if m.id == "@types" && run.key.ends_with("/structures") {
                "Type ID"
            } else {
                "Address"
            };
            let label = match m.id {
                "@lens" => "String",
                "@flow" => "Function",
                "@types" => "Definition",
                "@notes" => "Note",
                "@bridge" => "XML preview",
                _ => "Result",
            };
            ui.horizontal(|ui| {
                ui.weak(first);
                ui.add_space(28.);
                ui.weak(label);
                if ui.available_width() > 150. {
                    right(ui, |ui| {
                        ui.weak("Details");
                    });
                }
            });
        }
        if out.rows.is_empty() {
            ui.weak("No remaining rows.");
        }
        ScrollArea::vertical()
            .id_salt(("results", &run.key))
            .max_height(148.)
            .show_rows(ui, 24., out.rows.len(), |ui, range| {
                for i in range {
                    let row = &mut out.rows[i];
                    ui.horizontal(|ui| {
                        if out.labels {
                            ui.checkbox(&mut row.checked, "");
                        }
                        let response = ui.add(
                            Button::new("")
                                .frame_when_inactive(false)
                                .min_size(vec2(ui.available_width(), 24.)),
                        );
                        let rect = response.rect;
                        let mut cell = rect;
                        let address = location(row.link);
                        cell.max.x = rect.left()
                            + (address.len() as f32 * 8. + 14.).min(rect.width() * 0.46);
                        theme::cell_text(ui, cell, &address, theme::BLUE);
                        cell.min.x = cell.max.x;
                        cell.max.x = rect.right()
                            - if rect.width() > 335. && !out.labels {
                                88.
                            } else {
                                0.
                            };
                        theme::cell_text(ui, cell, &row.text, theme::EDGE_TRUE);
                        cell.min.x = cell.max.x;
                        cell.max.x = rect.right();
                        if cell.width() > 0. {
                            theme::cell_text(ui, cell, &row.detail, theme::MUTED)
                        }
                        response.widget_info(|| {
                            egui::WidgetInfo::labeled(egui::Role::Button, true, &row.text)
                        });
                        if response
                            .on_hover_text(format!("{address}  {} · {}", row.text, row.detail))
                            .clicked()
                        {
                            if out.labels {
                                row.checked = !row.checked
                            } else {
                                self.page = Page::Inspect(i)
                            }
                        }
                    });
                }
            });
        ui.weak(&out.note);
        if out.labels {
            ui.horizontal_wrapped(|ui| {
                if self.undo.is_some()
                    && self.undo.as_ref() == stamp
                    && ui.button("Undo labels").clicked()
                {
                    *action = Decision::Undo
                }
                let n = out.rows.iter().filter(|r| r.checked).count();
                if ui
                    .add_enabled(
                        n > 0 && !denied,
                        Button::new(format!("Apply {n} selected")).fill(theme::SELECTION),
                    )
                    .clicked()
                {
                    *action = Decision::Apply
                }
            });
        }
    }
}
fn location(link: Link) -> String {
    match link {
        Link::Address(pc) | Link::Unmapped(pc) => format!("{pc:X}"),
        Link::Record(id) => format!("Type {}", id.0),
    }
}
