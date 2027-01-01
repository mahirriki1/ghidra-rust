use crate::{
    debugger::live::{BreakKind, BreakRule, Edit, Inspect, PAGE, REGS, StopView},
    theme::{self, icons::Icon},
};
use eframe::egui::{self, RichText, Ui};

#[derive(Default, Clone, Copy, PartialEq, Eq, Debug, Hash)]
enum Tab {
    Listing,
    #[default]
    Registers,
    Output,
    Memory,
    Threads,
    Frames,
    Breakpoints,
    Map,
    Watches,
    Edits,
    #[cfg(windows)]
    Modules,
}

mod workspace;

#[derive(Default)]
pub(super) struct Views {
    layout: workspace::Layout,
    source: bool,
    threads: bool,
    add_watch: bool,
    memory_origin: Option<u64>,
    tab: Tab,
    latest: Values,
    previous: Option<Values>,
    revision: Option<u64>,
    changes: bool,
    selected: Option<u64>,
    origin: Option<u64>,
    address: String,
    location: String,
    watch: String,
    destination: String,
    value: String,
    pub(super) run_to: Option<u64>,
    pub(super) open_static: Option<u64>,
    kind: BreakKind,
    condition: String,
    ignore: u32,
    once: bool,
    log: bool,
    error: Option<String>,
}

// Leave room for whitespace around a full-width hex address. Keep one extra
// character so a clipped paste is rejected before trimming can hide it.
const MAX_ADDRESS_INPUT: usize = 32;

pub(super) fn address_field(text: &mut String) -> egui::TextEdit<'_> {
    egui::TextEdit::singleline(text)
        .char_limit(MAX_ADDRESS_INPUT + 1)
        .hint_text("Hex address")
}

pub(super) fn address(s: &str) -> Option<u64> {
    if s.len() > MAX_ADDRESS_INPUT {
        return None;
    }
    let s = s.trim();
    u64::from_str_radix(
        s.strip_prefix("0x")
            .or_else(|| s.strip_prefix("0X"))
            .unwrap_or(s),
        16,
    )
    .ok()
}

fn rows(ui: &mut Ui, id: Tab, count: usize, row: impl FnMut(&mut Ui, usize)) {
    scroll_rows(ui, id, count, false, row);
}
fn scroll_rows(
    ui: &mut Ui,
    id: Tab,
    count: usize,
    reset: bool,
    mut row: impl FnMut(&mut Ui, usize),
) {
    let mut area = egui::ScrollArea::both();
    if reset {
        area = area.vertical_scroll_offset(0.).horizontal_scroll_offset(0.);
    }
    area.id_salt(id)
        .max_height(ui.available_height().max(1.))
        .auto_shrink([false, false])
        .show_rows(ui, theme::ROW_HEIGHT, count, |ui, range| {
            for index in range {
                ui.horizontal(|ui| {
                    ui.set_height(theme::ROW_HEIGHT);
                    row(ui, index);
                });
            }
        });
}

fn watchpoint(rule: &BreakRule) -> bool {
    matches!(
        rule.kind,
        BreakKind::Write | BreakKind::Read | BreakKind::Access
    )
}

fn rule_label(rule: &BreakRule) -> String {
    let mut labels = vec![if watchpoint(rule) {
        format!("{:?} watch · 1 byte", rule.kind)
    } else {
        format!("{:?}", rule.kind)
    }];
    if let Some((reg, value)) = &rule.condition {
        labels.push(format!("{reg} == {value:#x}"));
    }
    if rule.ignore > 0 {
        labels.push(format!("skip {}", rule.ignore));
    }
    if rule.once {
        labels.push("once".into());
    }
    if rule.log {
        labels.push("log only".into());
    }
    labels.join(" · ")
}

fn static_link(ui: &mut Ui) -> bool {
    ui.small_button("Static")
        .on_hover_text(
            "Check against the open image and go to the exact instruction. Turns off Follow RIP.",
        )
        .clicked()
}

fn toggle(view: &StopView, pc: u64) -> Inspect {
    view.breakpoints
        .iter()
        .find(|bp| bp.address == Some(pc) && !bp.rule.as_ref().is_some_and(watchpoint))
        .map_or(Inspect::BreakAt(pc), |bp| Inspect::Remove(bp.id))
}

// Retain only the last displayed register and watch values for each of
// two consecutive stops, never another process snapshot.
#[derive(Default)]
struct Values {
    stop: u64,
    thread: u32,
    frame: u32,
    registers: Vec<(String, String)>,
    watches: Vec<(String, Option<u64>)>,
}

impl Values {
    fn precedes(&self, view: &StopView) -> bool {
        self.stop.checked_add(1) == Some(view.stop_number)
    }

    fn comparable(&self, view: &StopView) -> bool {
        self.precedes(view)
            && self.thread != 0
            && self.thread == view.thread
            && self.frame == view.frame
    }
}

fn difference(value: &str, prior: Option<&str>, changed: bool) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob::default();
    let format = |color| egui::TextFormat::simple(egui::FontId::monospace(13.), color);
    let prefix = prior
        .filter(|old| old.len() == value.len() && value.is_ascii())
        .map_or(0, |old| {
            value
                .bytes()
                .zip(old.bytes())
                .take_while(|(a, b)| a == b)
                .count()
        });
    job.append(&value[..prefix], 0., format(theme::TEXT));
    job.append(
        &value[prefix..],
        0.,
        format(if changed { theme::WARNING } else { theme::TEXT }),
    );
    job
}

impl Views {
    pub(super) fn output(&self) -> bool {
        self.tab == Tab::Output
    }

    pub(super) fn observe(&mut self, revision: u64, view: &StopView) {
        if self.revision == Some(revision) {
            return;
        }
        self.revision = Some(revision);
        if self.latest.stop != view.stop_number {
            // Stepping initially publishes frame 0. The matching caller
            // or thread can be selected later during this same stop.
            self.previous = self
                .latest
                .precedes(view)
                .then(|| std::mem::take(&mut self.latest));
        }
        self.latest = Values {
            stop: view.stop_number,
            thread: view.thread,
            frame: view.frame,
            registers: view
                .registers
                .iter()
                .map(|r| (r.name.clone(), r.value.clone()))
                .collect(),
            watches: view.tools.watches.clone(),
        };
    }

    pub(super) fn sidebar(
        &mut self,
        ui: &mut Ui,
        view: &StopView,
        collapsed: &mut bool,
    ) -> Option<Inspect> {
        let mut action = None;
        let h = (ui.available_height() - 78.).max(90.);
        for (tab, title, count, part) in [
            (Tab::Threads, "Threads", view.threads.len(), 0.22),
            (Tab::Frames, "Call stack", view.frames.len(), 0.40),
            (
                Tab::Breakpoints,
                "Breakpoints",
                view.breakpoints.len(),
                0.38,
            ),
        ] {
            ui.horizontal(|ui| {
                ui.strong(title);
                ui.weak(count.to_string());
                if tab == Tab::Breakpoints
                    && Icon::Add
                        .button(ui, "Manage breakpoints", true, false)
                        .clicked()
                {
                    *collapsed = false;
                    self.tab = Tab::Breakpoints;
                }
            });
            egui::ScrollArea::both()
                .id_salt(("session", tab))
                .max_height((h * part).max(theme::ROW_HEIGHT))
                .show_rows(ui, theme::ROW_HEIGHT, count, |ui, range| {
                    for i in range {
                        ui.horizontal(|ui| {
                            ui.set_height(theme::ROW_HEIGHT);
                            match tab {
                                Tab::Threads => {
                                    let t = &view.threads[i];
                                    if ui
                                        .selectable_label(
                                            t.id == view.thread,
                                            format!("#{}   {}  {}", t.id, t.name, t.function),
                                        )
                                        .clicked()
                                    {
                                        action = Some(Inspect::Thread(t.id));
                                    }
                                }
                                Tab::Frames => {
                                    let f = &view.frames[i];
                                    let name = if f.function.is_empty() {
                                        &f.module
                                    } else {
                                        &f.function
                                    };
                                    let pc = f
                                        .address
                                        .map_or_else(|| "?".into(), |a| format!("{a:08x}"));
                                    if ui
                                        .selectable_label(
                                            f.level == view.frame,
                                            RichText::new(format!("#{}  {name}  {pc}", f.level))
                                                .monospace(),
                                        )
                                        .on_hover_text(&f.module)
                                        .clicked()
                                    {
                                        action = Some(Inspect::Frame(f.level));
                                    }
                                }
                                Tab::Breakpoints => {
                                    let b = &view.breakpoints[i];
                                    let mut on = b.enabled;
                                    if ui
                                        .checkbox(&mut on, "")
                                        .on_hover_text(format!("Enable breakpoint #{}", b.id))
                                        .changed()
                                    {
                                        action = Some(Inspect::Enable(b.id, on));
                                    }
                                    if let Some(a) = b.address {
                                        if ui
                                            .link(format!("{a:08x}"))
                                            .on_hover_text(&b.location)
                                            .clicked()
                                        {
                                            action =
                                                Some(if b.rule.as_ref().is_some_and(watchpoint) {
                                                    Inspect::Memory(Some(a))
                                                } else {
                                                    Inspect::Listing(a)
                                                });
                                        }
                                    } else {
                                        ui.label(&b.location);
                                    }
                                    ui.weak(format!("{} hits", b.hits));
                                }
                                _ => unreachable!(),
                            }
                        });
                    }
                });
            ui.separator();
        }
        if let Some(cmd) = &action {
            self.reveal(cmd);
        }
        action
    }

    fn reveal(&mut self, cmd: &Inspect) {
        self.error = None;
        match cmd {
            Inspect::Memory(_) => self.tab = Tab::Memory,
            Inspect::Frame(_) | Inspect::Listing(_) | Inspect::Thread(_) => {
                self.tab = Tab::Listing;
                self.source = false;
                self.selected = None;
            }
            _ => {}
        }
    }

    fn watches(&mut self, ui: &mut Ui, view: &StopView) -> Option<Inspect> {
        let mut action = None;
        ui.horizontal(|ui| {
            let field = ui.add(
                egui::TextEdit::singleline(&mut self.watch)
                    .desired_width((ui.available_width() - 40.).max(70.))
                    .char_limit(96)
                    .hint_text("RAX, RSP + 0x20, [RBP - 8]"),
            );
            field.clone().on_hover_text("Brackets read 8 bytes");
            if Icon::Add.button(ui, "Add watch", true, false).clicked()
                || (field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
            {
                action = Some(Inspect::Watch(self.watch.trim().into()))
            }
        });
        let previous = self.previous.as_ref().filter(|p| p.comparable(view));
        rows(ui, Tab::Watches, view.tools.watches.len(), |ui, i| {
            let (name, value) = &view.tools.watches[i];
            if Icon::Remove
                .button(ui, "Remove watch", true, false)
                .clicked()
            {
                action = Some(Inspect::Unwatch(i))
            }
            ui.monospace(name);
            if let Some(a) = value {
                if ui.link(format!("0x{a:x}")).clicked() {
                    action = Some(Inspect::Memory(Some(*a)))
                }
                if let Some(before) =
                    previous.and_then(|p| p.watches.iter().find(|(n, _)| n == name)?.1)
                    && *a != before
                {
                    let sign = if *a > before { "+" } else { "−" };
                    ui.colored_label(theme::WARNING, format!("{sign}0x{:x}", a.abs_diff(before)))
                        .on_hover_text(format!("Previous stop  {before:#x}"));
                }
            } else {
                ui.weak("Unavailable");
            }
        });
        action
    }

    pub fn f9(&self, view: &StopView) -> Option<Inspect> {
        if self.tab != Tab::Listing || self.source {
            return None;
        }
        self.selected
            .filter(|a| view.listing.iter().any(|r| r.address == *a))
            .or_else(|| view.listing.first().map(|r| r.address))
            .map(|a| toggle(view, a))
    }
    pub fn show(&mut self, ui: &mut Ui, view: &StopView, rip: u64) -> Option<Inspect> {
        let previous = self.tab;
        if theme::dock_tabs(
            ui,
            &mut self.tab,
            &[
                (Tab::Registers, "Registers"),
                (Tab::Memory, "Memory"),
                (Tab::Output, "Output"),
                (Tab::Listing, "Live listing"),
                (Tab::Watches, "Watches"),
                (Tab::Breakpoints, "Breakpoints"),
                (Tab::Threads, "Threads"),
                (Tab::Frames, "Call stack"),
                (Tab::Map, "Map"),
                (Tab::Edits, "Edits"),
                #[cfg(windows)]
                (Tab::Modules, "Modules"),
            ],
            None,
            |_| {},
        ) {
            self.error = None;
        }
        if !view.warnings.is_empty() || self.error.is_some() {
            egui::ScrollArea::vertical()
                .id_salt("debug-warnings")
                .max_height(42.)
                .show(ui, |ui| {
                    if let Some(e) = &self.error {
                        ui.colored_label(theme::ERROR, e);
                    }
                    for warning in &view.warnings {
                        ui.colored_label(theme::WARNING, warning);
                    }
                });
        }
        if previous == Tab::Edits && self.tab != previous && view.tools.preview.is_some() {
            return Some(Inspect::Cancel);
        }
        self.content(ui, view, rip)
    }
    fn content(&mut self, ui: &mut Ui, view: &StopView, rip: u64) -> Option<Inspect> {
        let mut action = None;
        match self.tab {
            Tab::Listing => {
                let origin = view.listing.first().map(|r| r.address);
                let reset = self.origin != origin || self.selected.is_none();
                if reset {
                    self.origin = origin;
                    self.selected = origin;
                }
                let cursor = self
                    .selected
                    .filter(|pc| view.listing.iter().any(|i| i.address == *pc));
                ui.horizontal_wrapped(|ui| {
                    if ui.small_button("Go to RIP").clicked() {
                        action = Some(Inspect::Listing(rip));
                    }
                    if ui
                        .add_enabled(
                            cursor.is_some_and(|a| a != rip),
                            egui::Button::new("Run to cursor").small(),
                        )
                        .clicked()
                    {
                        self.run_to = cursor;
                    }
                    if cursor.is_some() && static_link(ui) {
                        self.open_static = cursor;
                    }
                    if let Some(pc) = cursor
                        && ui.small_button("Breakpoint options").clicked()
                    {
                        self.location = format!("{pc:#x}");
                        self.tab = Tab::Breakpoints;
                    }
                    ui.weak("Click the gutter or press F9 to toggle a breakpoint");
                });
                scroll_rows(ui, Tab::Listing, view.listing.len(), reset, |ui, i| {
                    let r = &view.listing[i];
                    let point = view.breakpoints.iter().find(|b| {
                        b.address == Some(r.address) && !b.rule.as_ref().is_some_and(watchpoint)
                    });
                    let (marker, color) = match point {
                        Some(b) if b.enabled => ("●", theme::ERROR),
                        Some(_) => ("○", theme::WARNING),
                        None => ("·", theme::MUTED),
                    };
                    if ui
                        .add_sized(
                            [22., theme::ROW_HEIGHT],
                            egui::Button::new(RichText::new(marker).color(color)),
                        )
                        .on_hover_text("Toggle breakpoint (F9)")
                        .clicked()
                    {
                        action = Some(toggle(view, r.address));
                    }
                    let current = r.address == rip;
                    ui.colored_label(theme::ACCENT, if current { "→" } else { "  " });
                    if ui
                        .selectable_label(
                            self.selected == Some(r.address),
                            RichText::new(format!("{:016X}   {}", r.address, r.text))
                                .monospace()
                                .color(if current { theme::ACCENT } else { theme::TEXT }),
                        )
                        .clicked()
                    {
                        self.selected = Some(r.address);
                    }
                });
            }
            #[cfg(windows)]
            Tab::Modules => rows(ui, self.tab, view.modules.len(), |ui, i| {
                let (base, name) = &view.modules[i];
                if ui.link(format!("{base:016X}")).clicked() {
                    action = Some(Inspect::Memory(Some(*base)));
                }
                if let Some(&entry) = view.module_entries.get(base) {
                    if ui.small_button("Entry").clicked() {
                        action = Some(Inspect::Listing(entry));
                    }
                    if static_link(ui) {
                        self.open_static = Some(entry);
                    }
                }
                ui.label(name);
            }),
            Tab::Map => {
                if view.tools.regions_truncated {
                    ui.colored_label(theme::WARNING, "Partial memory map · region limit reached");
                }
                ui.weak("Base · size (hex) · permissions · module");
                let regions = &view.tools.regions;
                rows(ui, self.tab, regions.len(), |ui, i| {
                    let r = &regions[i];
                    if ui.link(format!("{:016X}", r.base)).clicked() {
                        action = Some(Inspect::Memory(Some(r.base)))
                    }
                    ui.monospace(format!(
                        "{:10X} {}",
                        r.end.saturating_sub(r.base),
                        r.permissions
                    ));
                    if r.permissions.contains('x') && ui.small_button("Code").clicked() {
                        action = Some(Inspect::Listing(r.base))
                    }
                    if r.permissions.contains('x') && static_link(ui) {
                        self.open_static = Some(r.base);
                    }
                    ui.label(&r.name);
                });
            }
            Tab::Watches => action = self.watches(ui, view),
            Tab::Output => {}
            Tab::Edits => {
                ui.colored_label(
                    theme::WARNING,
                    "Live process only · changes can crash the target · no undo",
                );
                if let Some(c) = &view.tools.preview {
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("Apply to process").clicked() {
                            action = Some(Inspect::Apply)
                        }
                        if ui.button("Cancel").clicked() {
                            action = Some(Inspect::Cancel)
                        }
                        ui.weak(format!("Stop #{} · Thread {} · Frame 0", c.stop, c.thread));
                    });
                    ui.monospace(format!("Before  {}", display(&c.before)));
                    ui.monospace(format!("After   {}", display(&c.after)));
                } else {
                    ui.horizontal_wrapped(|ui| {
                        ui.add(
                            address_field(&mut self.destination)
                                .hint_text("rax, eflags or 0x…")
                                .desired_width(145.),
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut self.value)
                                .hint_text("Hex value or up to 32 bytes")
                                .char_limit(96),
                        );
                        if ui
                            .add_enabled(view.frame == 0, egui::Button::new("Preview"))
                            .clicked()
                        {
                            action =
                                parse_edit(&self.destination, &self.value).map(Inspect::Preview);
                            if action.is_none() {
                                self.error =
                                    Some("Invalid edit. Enter hex digits or byte pairs.".into());
                            }
                        }
                    });
                    if view.frame != 0 {
                        ui.weak("Select frame 0 to edit.");
                    }
                }
                rows(ui, self.tab, view.tools.history.len(), |ui, i| {
                    let c = &view.tools.history[view.tools.history.len() - 1 - i];
                    ui.monospace(format!(
                        "#{} T{}  {} → {}",
                        c.stop,
                        c.thread,
                        display(&c.before),
                        display(&c.after)
                    ));
                });
            }
            Tab::Breakpoints => {
                self.options(ui);
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.location)
                            .hint_text("0x… or function name")
                            .char_limit(128),
                    );
                    if ui.button("Add breakpoint").clicked() {
                        let value = self.location.trim();
                        match self.breakpoint(value) {
                            Ok(cmd) => action = Some(cmd),
                            Err(e) => self.error = Some(e.into()),
                        }
                    }
                });
                if view.breakpoints.is_empty() {
                    ui.weak("No breakpoints in this session.");
                }
                rows(ui, self.tab, view.breakpoints.len(), |ui, i| {
                    let b = &view.breakpoints[i];
                    let mut enabled = b.enabled;
                    if ui.checkbox(&mut enabled, format!("#{}", b.id)).changed() {
                        action = Some(Inspect::Enable(b.id, enabled));
                    }
                    if ui.small_button("Remove").clicked() {
                        action = Some(Inspect::Remove(b.id));
                    }
                    ui.monospace(format!("{:4} hits", b.hits));
                    if let Some(rule) = &b.rule {
                        ui.colored_label(theme::ACCENT, rule_label(rule));
                    }
                    if let Some(a) = b.address {
                        if ui.link(format!("0x{a:016X}")).clicked() {
                            action = Some(if b.rule.as_ref().is_some_and(watchpoint) {
                                Inspect::Memory(Some(a))
                            } else {
                                Inspect::Listing(a)
                            });
                        }
                    } else {
                        ui.weak(if b.pending {
                            "Pending"
                        } else {
                            "Multiple locations"
                        });
                    }
                    ui.label(&b.location);
                });
            }
            Tab::Registers => {
                if ui.available_width() >= 745. {
                    egui::Panel::right("watch-inspector")
                        .resizable(true)
                        .default_size(275.)
                        .size_range(230. ..=ui.available_width() - 480.)
                        .frame(theme::view_frame())
                        .show(ui, |ui| {
                            ui.strong("Watches");
                            action = self.watches(ui, view);
                        });
                }
                ui.horizontal_wrapped(|ui| {
                    if Icon::Filter
                        .button(ui, "Changed registers only", true, self.changes)
                        .clicked()
                    {
                        self.changes = !self.changes;
                    }
                    if let Some(flags) = view
                        .registers
                        .iter()
                        .find(|r| r.name == "eflags")
                        .and_then(|r| address(&r.value))
                    {
                        for (bit, short, name) in [
                            (0, "CF", "Carry"),
                            (2, "PF", "Parity"),
                            (4, "AF", "Auxiliary carry"),
                            (6, "ZF", "Zero"),
                            (7, "SF", "Sign"),
                            (8, "TF", "Trap"),
                            (9, "IF", "Interrupt enable"),
                            (10, "DF", "Direction"),
                            (11, "OF", "Overflow"),
                        ] {
                            let on = flags & (1 << bit) != 0;
                            ui.colored_label(
                                if on { theme::ACCENT } else { theme::MUTED },
                                format!("{short} {}", u8::from(on)),
                            )
                            .on_hover_text(name);
                        }
                    }
                });
                let previous = self.previous.as_ref().filter(|p| p.comparable(view));
                let mut entries = Vec::with_capacity(view.registers.len());
                for r in &view.registers {
                    let old = previous
                        .and_then(|p| p.registers.iter().find(|(name, _)| *name == r.name))
                        .map(|(_, v)| v.as_str());
                    let changed = old.is_some_and(|value| value != r.value);
                    if !self.changes || changed {
                        entries.push((r, old, changed));
                    }
                }
                let width = theme::glyph_width(ui);
                let name_width = width * 9.;
                let value_width = width * 20.;
                theme::column_header(
                    ui,
                    &[
                        ("Name", 0.),
                        ("Value", name_width),
                        ("Previous", name_width + value_width),
                    ],
                    0.,
                );
                if entries.is_empty() && self.changes {
                    ui.weak("No changed registers");
                }
                rows(ui, self.tab, entries.len(), |ui, i| {
                    let (r, old, changed) = entries[i];
                    ui.spacing_mut().item_spacing.x = 0.;
                    let cell = |ui: &mut Ui, w, text: egui::WidgetText| {
                        ui.allocate_ui_with_layout(
                            egui::vec2(w, theme::ROW_HEIGHT),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.set_min_width(w);
                                ui.add(egui::Label::new(text).truncate())
                            },
                        )
                        .inner
                    };
                    cell(
                        ui,
                        name_width,
                        RichText::new(r.name.to_ascii_uppercase())
                            .monospace()
                            .color(if changed { theme::WARNING } else { theme::TEXT })
                            .into(),
                    );
                    cell(ui, value_width, difference(&r.value, old, changed).into())
                        .on_hover_text(&r.value);
                    let before = old.filter(|_| changed).unwrap_or("—");
                    cell(
                        ui,
                        value_width,
                        RichText::new(before).monospace().color(theme::MUTED).into(),
                    )
                    .on_hover_text(before);
                    if let Some(a) = address(&r.value) {
                        if Icon::Analysis
                            .button(
                                ui,
                                "Edit register",
                                view.frame == 0 && REGS.contains(&r.name.as_str()),
                                false,
                            )
                            .clicked()
                        {
                            self.destination = r.name.clone();
                            self.value = r.value.clone();
                            self.tab = Tab::Edits;
                        }
                        if Icon::Memory
                            .button(ui, "Show in memory", true, false)
                            .clicked()
                        {
                            action = Some(Inspect::Memory(Some(a)));
                        }
                        if Icon::Code
                            .button(ui, "Show in live listing", true, false)
                            .clicked()
                        {
                            action = Some(Inspect::Listing(a));
                        }
                    }
                });
            }
            Tab::Memory => {
                ui.horizontal_wrapped(|ui| {
                    ui.add(address_field(&mut self.address).desired_width(160.));
                    if ui.button("Go").clicked() {
                        if let Some(a) = address(&self.address) {
                            action = Some(Inspect::Memory(Some(a)));
                        } else {
                            self.error = Some("Invalid hex address".into());
                        }
                    }
                    if ui
                        .selectable_label(
                            view.memory.as_ref().is_some_and(|p| p.follow_stack),
                            "Follow stack",
                        )
                        .clicked()
                    {
                        action = Some(Inspect::Memory(None));
                    }
                    if let Some(page) = &view.memory {
                        for (label, a) in [
                            ("Previous", page.address.checked_sub(PAGE as u64)),
                            ("Next", page.address.checked_add(PAGE as u64)),
                        ] {
                            if ui
                                .add_enabled(a.is_some(), egui::Button::new(label))
                                .clicked()
                            {
                                action = Some(Inspect::Memory(a));
                            }
                        }
                    }
                });
                if let Some(page) = &view.memory {
                    rows(ui, self.tab, PAGE / 16, |ui, i| {
                        let Some(addr) = page.address.checked_add((16 * i) as u64) else {
                            return;
                        };
                        ui.label(
                            RichText::new(format!("{addr:016X}"))
                                .monospace()
                                .color(theme::BLUE),
                        );
                        ui.spacing_mut().item_spacing.x = 4.;
                        let mut ascii = String::new();
                        for j in i * 16..i * 16 + 16 {
                            let (text, color) = if let Some(b) = page.bytes[j] {
                                ascii.push(if (32..127).contains(&b) {
                                    b as char
                                } else {
                                    '.'
                                });
                                (
                                    format!("{b:02X}"),
                                    if page.changed[j] {
                                        theme::ACCENT
                                    } else {
                                        theme::TEXT
                                    },
                                )
                            } else {
                                ascii.push('?');
                                ("??".to_owned(), theme::BYTES_FAILED)
                            };
                            ui.label(RichText::new(text).monospace().color(color));
                        }
                        ui.monospace(ascii);
                        if view.frame == 0
                            && view
                                .tools
                                .regions
                                .iter()
                                .any(|r| r.base <= addr && addr < r.end && r.permissions == "rw-p")
                            && let Some(byte) = page.bytes[i * 16]
                            && ui
                                .small_button("Edit")
                                .on_hover_text("Edit bytes starting at this row address")
                                .clicked()
                        {
                            self.destination = format!("{addr:#x}");
                            self.value = format!("{byte:02X}");
                            self.tab = Tab::Edits;
                        }
                    });
                } else {
                    ui.weak("No stack address available for this frame.");
                }
            }
            Tab::Threads => {
                ui.weak("Select a thread to inspect its current frame.");
                rows(ui, self.tab, view.threads.len(), |ui, i| {
                    let t = &view.threads[i];
                    if ui
                        .selectable_label(
                            t.id == view.thread,
                            format!("#{}    {}    {}", t.id, t.name, t.function),
                        )
                        .clicked()
                    {
                        action = Some(Inspect::Thread(t.id));
                    }
                });
            }
            Tab::Frames => {
                ui.weak("Select a frame to inspect its code and saved registers. Stepping always uses frame 0.");
                rows(ui, self.tab, view.frames.len(), |ui, i| {
                    let f = &view.frames[i];
                    let pc = f
                        .address
                        .map_or_else(|| "?".into(), |a| format!("{a:016X}"));
                    if ui
                        .selectable_label(
                            f.level == view.frame,
                            RichText::new(format!(
                                "#{:2}  {pc}  {}  {}",
                                f.level, f.function, f.module
                            ))
                            .monospace(),
                        )
                        .clicked()
                    {
                        action = Some(Inspect::Frame(f.level));
                    }
                });
            }
        }
        if let Some(cmd) = &action {
            self.reveal(cmd);
        }
        action
    }
}
fn display(edit: &Edit) -> String {
    match edit {
        Edit::Register(name, n) => format!("{name} = {n:#x}"),
        Edit::Memory(a, b) => format!("[{a:#x}] {b:02x?}"),
    }
}
fn parse_edit(dest: &str, value: &str) -> Option<Edit> {
    if dest.len() > MAX_ADDRESS_INPUT {
        return None;
    }
    let name = dest.trim().to_ascii_lowercase();
    if name.starts_with("0x") {
        let b = value.split_ascii_whitespace().collect::<String>();
        if !b.bytes().all(|b| b.is_ascii_hexdigit())
            || b.is_empty()
            || b.len() > 64
            || b.len() % 2 != 0
        {
            return None;
        }
        Some(Edit::Memory(
            address(&name)?,
            (0..b.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&b[i..i + 2], 16).ok())
                .collect::<Option<_>>()?,
        ))
    } else {
        REGS.contains(&name.as_str())
            .then_some(Edit::Register(name, address(value)?))
    }
}
impl Views {
    fn options(&mut self, ui: &mut Ui) {
        use crate::debugger::live::BreakKind::*;
        ui.horizontal_wrapped(|ui| {
            #[cfg(windows)]
            ui.weak("Software")
                .on_hover_text("Hardware breakpoints and watchpoints require the Linux backend.");
            #[cfg(target_os = "linux")]
            egui::ComboBox::from_id_salt("point-mode")
                .selected_text(format!("{:?}", self.kind))
                .show_ui(ui, |ui| {
                    for k in [Software, Hardware, Write, Read, Access] {
                        ui.selectable_value(&mut self.kind, k, format!("{k:?}"));
                    }
                });
            if matches!(self.kind, Software | Hardware) {
                ui.add(
                    egui::TextEdit::singleline(&mut self.condition)
                        .desired_width(108.)
                        .hint_text("rax==0x10")
                        .char_limit(32),
                );
                ui.add(egui::DragValue::new(&mut self.ignore).prefix("Skip "));
                ui.checkbox(&mut self.once, "Once");
                ui.checkbox(&mut self.log, "Log only");
            } else {
                ui.weak("Watch one byte at a runtime address");
            }
        });
    }
    fn breakpoint(&self, value: &str) -> Result<Inspect, &'static str> {
        use crate::debugger::live::BreakKind::*;
        let plain = self.kind == Software
            && self.condition.trim().is_empty()
            && !self.once
            && !self.log
            && self.ignore == 0;
        if !value.starts_with("0x") && !value.starts_with("0X") {
            if !plain {
                return Err("Breakpoint options require a runtime address starting with 0x.");
            }
            return Ok(Inspect::BreakSymbol(value.into()));
        }
        let a = address(value).ok_or("Invalid runtime address")?;
        if plain {
            return Ok(Inspect::BreakAt(a));
        }
        let exec = matches!(self.kind, Software | Hardware);
        let condition = if exec && !self.condition.trim().is_empty() {
            let hint = "Use a register comparison such as rax==0x10 (hex)";
            let (reg, val) = self.condition.split_once("==").ok_or(hint)?;
            let reg = reg.trim().to_ascii_lowercase();
            if !REGS.contains(&reg.as_str()) {
                return Err(hint);
            }
            Some((reg, address(val).ok_or(hint)?))
        } else {
            None
        };
        Ok(Inspect::Advanced {
            address: a,
            kind: self.kind,
            condition,
            ignore: if exec { self.ignore } else { 0 },
            once: exec && self.once,
            log: exec && self.log,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn comparison_view(stop: u64, thread: u32, frame: u32, value: u64) -> StopView {
        let mut view = StopView {
            stop_number: stop,
            thread,
            frame,
            registers: vec![crate::debugger::live::Register {
                name: "rax".into(),
                value: format!("{value:#x}"),
                // A backend may compare publications within the same stop.
                changed: true,
            }],
            ..Default::default()
        };
        view.tools.watches.push(("rax".into(), Some(value)));
        view
    }

    #[test]
    fn adaptive_workspace_preserves_live_targets_and_frame_scoped_comparisons() {
        let mut views = Views::default();
        let mut view = comparison_view(2, 7, 0, 0x42);
        views.observe(1, &comparison_view(1, 7, 0, 0x41));
        views.observe(2, &view);
        for address in [0x401020, 0x401021] {
            view.listing.push(crate::debugger::live::Instruction {
                address,
                bytes: vec![0x90],
                text: "nop".into(),
                function_delta: None,
            });
        }
        let ctx = egui::Context::default();
        theme::install(&ctx);
        for width in [728., 1190.] {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(width, 560.),
                )),
                ..Default::default()
            };
            let mut output = ctx.run_ui(input.clone(), |ui| {
                let (action, code) = views.workspace(ui, &view, 0x401020, Some(""));
                assert!(action.is_none());
                assert_eq!(code.is_some(), width > 1000.);
            });
            output.textures_delta.clear();
            let text: Vec<_> = output
                .shapes
                .iter()
                .filter_map(|s| match &s.shape {
                    egui::Shape::Text(t) => Some(t.galley.text()),
                    _ => None,
                })
                .collect();
            for expected in [
                "Disassembly",
                "Decompiler",
                "Registers",
                "Watches",
                "Memory",
                "Call stack",
                "00401021",
                "0x41 →",
            ] {
                assert!(
                    text.contains(&expected),
                    "{expected} missing at {width}: {text:?}"
                );
            }
            let mut click = input;
            let pos = output
                .shapes
                .iter()
                .find_map(|s| match &s.shape {
                    egui::Shape::Text(t) if t.galley.text() == "00401021" => {
                        Some(t.pos + egui::vec2(5., 5.))
                    }
                    _ => None,
                })
                .unwrap();
            click.events.push(egui::Event::PointerMoved(pos));
            for pressed in [true, false] {
                click.events.push(egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                });
            }
            let mut clicked = ctx.run_ui(click, |ui| {
                let (action, _) = views.workspace(ui, &view, 0x401020, Some(""));
                assert!(action.is_none());
            });
            clicked.textures_delta.clear();
            assert_eq!(views.f9(&view), Some(Inspect::BreakAt(0x401021)));
        }
        views.source = true;
        assert!(views.f9(&view).is_none());
        views.source = false;
        views.tab = Tab::Breakpoints;
        assert!(views.f9(&view).is_none());
    }

    fn changed_inspector(views: &mut Views, revision: u64, view: &StopView) -> Vec<String> {
        views.observe(revision, view);
        views.changes = true;
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1100., 320.),
            )),
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| {
            views.show(ui, view, 0);
        });
        output.textures_delta.clear();
        output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn stop_comparison_recovers_the_prior_frame_after_the_initial_publication() {
        let mut views = Views::default();
        views.observe(1, &comparison_view(8, 7, 1, 0x10));
        // The last refresh at stop 8 is the baseline, even though stepping
        // initially presents the innermost frame at stop 9.
        views.observe(2, &comparison_view(8, 7, 1, 0x11));
        let inner = changed_inspector(&mut views, 3, &comparison_view(9, 7, 0, 0x20));
        assert!(
            inner.iter().any(|s| s == "No changed registers"),
            "{inner:?}"
        );
        assert!(!inner.iter().any(|s| s == "+0xf"));
        let mut caller = comparison_view(9, 7, 1, 0x15);
        caller.registers[0].changed = false;
        let shown = changed_inspector(&mut views, 4, &caller);
        for label in ["RAX", "0x11", "+0x4"] {
            assert!(
                shown.iter().any(|s| s == label),
                "{label} missing from {shown:?}"
            );
        }
    }

    #[test]
    fn stop_comparison_ignores_publication_changes_without_a_matching_baseline() {
        let mut views = Views::default();
        for (revision, view) in [
            (1, comparison_view(1, 7, 0, 0x10)),
            (2, comparison_view(1, 7, 0, 0x11)),
            (3, comparison_view(2, 8, 0, 0x12)),
            (4, comparison_view(4, 8, 0, 0x13)),
            (5, comparison_view(5, 8, 0, 0x13)),
        ] {
            let shown = changed_inspector(&mut views, revision, &view);
            assert!(
                shown.iter().any(|s| s == "No changed registers"),
                "{revision}: {shown:?}"
            );
            assert!(!shown.iter().any(|s| s == "RAX" || s == "+0x1"));
        }
    }

    #[test]
    fn f9_is_bound_only_to_the_live_listing_after_a_sidebar_jump() {
        use crate::debugger::live::Instruction;
        let mut views = Views::default();
        let mut view = StopView::default();
        view.listing.push(Instruction {
            address: 0x4000,
            function_delta: None,
            bytes: vec![0x90],
            text: "nop".into(),
        });
        assert_eq!(views.f9(&view), None);
        views.reveal(&Inspect::Listing(0x4000));
        assert_eq!(views.f9(&view), Some(Inspect::BreakAt(0x4000)));
        views.reveal(&Inspect::Memory(Some(0x4000)));
        assert_eq!(views.f9(&view), None);
    }

    #[test]
    fn options_require_addresses_and_preserve_the_entire_rule() {
        let mut views = Views::default();
        assert_eq!(
            views.breakpoint("main"),
            Ok(Inspect::BreakSymbol("main".into()))
        );
        views.once = true;
        assert!(views.breakpoint("main").is_err());
        views.condition = "RAX == 0x12".into();
        views.ignore = 2;
        views.log = true;
        assert_eq!(
            views.breakpoint("0x4000"),
            Ok(Inspect::Advanced {
                address: 0x4000,
                kind: BreakKind::Software,
                condition: Some(("rax".into(), 0x12)),
                ignore: 2,
                log: true,
                once: true,
            })
        );
        views.condition = "rax = 0x12".into();
        assert!(views.breakpoint("0x4000").is_err());
        views.kind = BreakKind::Read;
        assert!(views.breakpoint("main").is_err());
    }

    #[test]
    fn edit_input_accepts_whole_bytes_and_editable_registers() {
        assert_eq!(
            parse_edit("0xFF", "00 aB"),
            Some(Edit::Memory(255, vec![0, 171]))
        );
        assert_eq!(
            parse_edit("RAX", "0x10"),
            Some(Edit::Register("rax".into(), 16))
        );
        for input in ["f", "+1", "é", "00 fg", &"ff".repeat(33)] {
            assert!(parse_edit("0x123", input).is_none());
        }
        assert!(parse_edit("RIP", "0").is_none());
        assert!(parse_edit(&format!("0x40100{}", " ".repeat(30)), "ff").is_none());
    }
}
