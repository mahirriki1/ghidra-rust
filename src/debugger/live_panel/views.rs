use crate::{
    debugger::live::{Edit, Inspect, PAGE, StopView},
    theme,
};
use eframe::egui::{self, RichText, Ui};

#[derive(Default, Clone, Copy, PartialEq, Eq, Debug, Hash)]
enum Tab {
    #[default]
    Listing,
    Registers,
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

#[derive(Default)]
pub(super) struct Views {
    tab: Tab,
    selected: Option<u64>,
    origin: Option<u64>,
    address: String,
    location: String,
    watch: String,
    destination: String,
    value: String,
    pub(super) run_to: Option<u64>,
    #[cfg(target_os = "linux")]
    kind: crate::debugger::live::BreakKind,
    #[cfg(target_os = "linux")]
    condition: String,
    #[cfg(target_os = "linux")]
    ignore: u32,
    #[cfg(target_os = "linux")]
    once: bool,
    #[cfg(target_os = "linux")]
    log: bool,
    error: Option<String>,
}

fn address(s: &str) -> Option<u64> {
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

fn toggle(view: &StopView, pc: u64) -> Inspect {
    view.breakpoints
        .iter()
        .find(|bp| bp.address == Some(pc))
        .map_or(Inspect::BreakAt(pc), |bp| Inspect::Remove(bp.id))
}

impl Views {
    pub fn f9(&self, view: &StopView) -> Option<Inspect> {
        if self.tab != Tab::Listing {
            return None;
        }
        self.selected
            .filter(|a| view.listing.iter().any(|r| r.address == *a))
            .or_else(|| view.listing.first().map(|r| r.address))
            .map(|a| toggle(view, a))
    }
    pub fn show(&mut self, ui: &mut Ui, view: &StopView, rip: u64) -> Option<Inspect> {
        ui.horizontal_wrapped(|ui| {
            for (tab, title) in [
                (Tab::Listing, "Live listing"),
                (Tab::Registers, "Registers"),
                (Tab::Memory, "Memory"),
                (Tab::Threads, "Threads"),
                (Tab::Frames, "Call stack"),
                (Tab::Breakpoints, "Breakpoints"),
                (Tab::Map, "Map"),
                (Tab::Watches, "Watches"),
                (Tab::Edits, "Edits"),
                #[cfg(windows)]
                (Tab::Modules, "Modules"),
            ] {
                if ui.selectable_value(&mut self.tab, tab, title).clicked() {
                    self.error = None;
                }
            }
        });
        for warning in &view.warnings {
            ui.colored_label(theme::WARNING, warning);
        }
        let mut action = None;
        match self.tab {
            Tab::Listing => {
                ui.horizontal_wrapped(|ui| {
                    if ui.small_button("Go to RIP").clicked() {
                        action = Some(Inspect::Listing(rip));
                    }
                    if ui.small_button("Run to cursor").clicked() {
                        self.run_to = self
                            .selected
                            .filter(|pc| view.listing.iter().any(|i| i.address == *pc));
                    }
                    ui.weak("Click the gutter or press F9 to toggle a breakpoint");
                });
                let origin = view.listing.first().map(|r| r.address);
                let reset = self.origin != origin || self.selected.is_none();
                if reset {
                    self.origin = origin;
                    self.selected = origin;
                }
                scroll_rows(ui, self.tab, view.listing.len(), reset, |ui, i| {
                    let r = &view.listing[i];
                    let point = view
                        .breakpoints
                        .iter()
                        .find(|b| b.address == Some(r.address));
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
                ui.monospace(format!("{base:016X}  {name}"));
            }),
            Tab::Map => {
                ui.weak("Base · size (hex) · permissions · module");
                let regions = &view.tools.regions;
                rows(ui, self.tab, regions.len(), |ui, i| {
                    let r = &regions[i];
                    if ui.link(format!("{:016X}", r.base)).clicked() {
                        action = Some(Inspect::Memory(Some(r.base)))
                    }
                    ui.monospace(format!("{:10X} {}", r.end - r.base, r.permissions));
                    if r.permissions.contains('x') && ui.small_button("Code").clicked() {
                        action = Some(Inspect::Listing(r.base))
                    }
                    ui.label(&r.name);
                });
            }
            Tab::Watches => {
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.watch)
                            .char_limit(96)
                            .hint_text("RAX, RSP + 0x20, [RBP - 8]"),
                    );
                    if ui.button("Add watch").clicked() {
                        action = Some(Inspect::Watch(self.watch.trim().into()))
                    }
                    ui.weak("Brackets read 8 bytes");
                });
                rows(ui, self.tab, view.tools.watches.len(), |ui, i| {
                    let (name, value) = &view.tools.watches[i];
                    if ui.small_button("Remove").clicked() {
                        action = Some(Inspect::Unwatch(i))
                    }
                    ui.monospace(name);
                    if let Some(a) = value {
                        if ui.link(format!("0x{a:016X}")).clicked() {
                            action = Some(Inspect::Memory(Some(*a)))
                        }
                    } else {
                        ui.weak("Unavailable");
                    }
                });
            }
            Tab::Edits => {
                ui.weak("Live process only · register or 0x address · hexadecimal value or up to 32 bytes");
                if let Some(c) = &view.tools.preview {
                    ui.monospace(format!("{} → {}", display(&c.before), display(&c.after)));
                    ui.horizontal(|ui| {
                        if ui.button("Apply to process").clicked() {
                            action = Some(Inspect::Apply)
                        }
                        if ui.button("Cancel").clicked() {
                            action = Some(Inspect::Cancel)
                        }
                    });
                } else {
                    ui.horizontal_wrapped(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.destination)
                                .hint_text("rax, eflags or 0x…")
                                .desired_width(145.)
                                .char_limit(18),
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut self.value)
                                .hint_text("Hex value")
                                .char_limit(96),
                        );
                        if ui.button("Preview").clicked() {
                            action =
                                parse_edit(&self.destination, &self.value).map(Inspect::Preview);
                            if action.is_none() {
                                self.error =
                                    Some("Invalid edit. Enter hex digits or byte pairs.".into());
                            }
                        }
                    });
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
                #[cfg(target_os = "linux")]
                self.options(ui);
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.location)
                            .hint_text("0x… or function name")
                            .char_limit(128),
                    );
                    if ui.button("Add breakpoint").clicked() {
                        let value = self.location.trim();
                        action = Some(if value.starts_with("0x") || value.starts_with("0X") {
                            if let Some(a) = address(value) {
                                #[cfg(target_os = "linux")]
                                {
                                    let Some(cmd) = self.advanced(a) else {
                                        self.error = Some(
                                            "Use a register comparison such as rax==0x10".into(),
                                        );
                                        return;
                                    };
                                    cmd
                                }
                                #[cfg(windows)]
                                Inspect::BreakAt(a)
                            } else {
                                self.error = Some("Invalid runtime address".into());
                                return;
                            }
                        } else {
                            Inspect::BreakSymbol(value.into())
                        });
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
                    if let Some(a) = b.address {
                        if ui.link(format!("0x{a:016X}")).clicked() {
                            action = Some(Inspect::Listing(a));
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
                ui.horizontal_wrapped(|ui| {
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
                rows(ui, self.tab, view.registers.len(), |ui, i| {
                    let r = &view.registers[i];
                    ui.monospace(format!("{:8}", r.name.to_ascii_uppercase()));
                    if ui.small_button("Edit").clicked() {
                        self.destination = r.name.clone();
                        self.value = r.value.clone();
                        self.tab = Tab::Edits;
                    }
                    if let Some(a) = address(&r.value) {
                        if ui.small_button("Memory").clicked() {
                            action = Some(Inspect::Memory(Some(a)));
                        }
                        if ui.small_button("Code").clicked() {
                            action = Some(Inspect::Listing(a));
                        }
                    }
                    ui.label(RichText::new(&r.value).monospace().color(if r.changed {
                        theme::ACCENT
                    } else {
                        theme::TEXT
                    }));
                });
            }
            Tab::Memory => {
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.address)
                            .desired_width(160.)
                            .hint_text("Hex address")
                            .char_limit(18),
                    );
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
            self.error = None;
            match cmd {
                Inspect::Memory(_) => self.tab = Tab::Memory,
                Inspect::Frame(_) | Inspect::Listing(_) | Inspect::Thread(_) => {
                    self.tab = Tab::Listing;
                    self.selected = None;
                }
                _ => {}
            }
        }
        if let Some(e) = &self.error {
            ui.colored_label(theme::ERROR, e);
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
    let name = dest.trim().to_ascii_lowercase();
    if name.starts_with("0x") {
        let b = value.split_ascii_whitespace().collect::<String>();
        if !b.is_ascii() || b.is_empty() || b.len() > 64 || b.len() % 2 != 0 {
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
        Some(Edit::Register(name, address(value)?))
    }
}
#[cfg(target_os = "linux")]
impl Views {
    fn options(&mut self, ui: &mut Ui) {
        use crate::debugger::live::BreakKind::*;
        ui.horizontal_wrapped(|ui| {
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
    fn advanced(&self, a: u64) -> Option<Inspect> {
        use crate::debugger::live::BreakKind::*;
        let exec = matches!(self.kind, Software | Hardware);
        let condition = if exec && !self.condition.is_empty() {
            let (reg, val) = self.condition.split_once("==")?;
            Some((reg.trim().to_ascii_lowercase(), address(val)?))
        } else {
            None
        };
        if self.kind == Software
            && condition.is_none()
            && !self.once
            && !self.log
            && self.ignore == 0
        {
            return Some(Inspect::BreakAt(a));
        }
        Some(Inspect::Advanced {
            address: a,
            kind: self.kind,
            condition,
            ignore: if exec { self.ignore } else { 0 },
            once: exec && self.once,
            log: exec && self.log,
        })
    }
}
