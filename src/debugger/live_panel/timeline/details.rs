use super::{RecordedStop, Tab, Trace, Ui, theme};
use crate::debugger::trace::{MemoryRange, TraceFrame, TraceMemory};
use eframe::egui::{self, RichText};
use std::collections::BTreeMap;

pub(super) struct Details<'a> {
    pub current: &'a RecordedStop,
    pub trace: &'a Trace,
    pub baseline: Option<(&'a Trace, &'a RecordedStop)>,
    pub location: Option<(u64, u64)>,
    pub jump: &'a mut Option<(u64, u64)>,
}

impl Details<'_> {
    pub fn show(&mut self, ui: &mut Ui, tab: Tab) {
        let stop = self.current;
        let old = self.baseline.map(|(_, s)| s);
        match tab {
            Tab::Stop => self.summary(ui),
            Tab::Registers => {
                fn regs(s: &RecordedStop) -> impl Iterator<Item = (&str, &String)> {
                    s.registers.iter().map(|(k, v)| (k.as_str(), v))
                }
                table(ui, tab, "Register", regs(stop), old.map(regs), |v| {
                    v.clone()
                });
            }
            Tab::Stack => {
                fn frames(s: &RecordedStop) -> impl Iterator<Item = (u32, &TraceFrame)> {
                    s.frames.iter().map(|f| (f.level, f))
                }
                table(ui, tab, "Frame", frames(stop), old.map(frames), frame);
            }
            Tab::Modules => {
                if stop.modules_truncated || old.is_some_and(|s| s.modules_truncated) {
                    ui.colored_label(theme::WARNING, "Partial module list");
                }
                fn modules(s: &RecordedStop) -> impl Iterator<Item = (String, &String)> {
                    s.modules
                        .iter()
                        .map(|m| (format!("{:#018x}", m.base), &m.name))
                }
                table(
                    ui,
                    tab,
                    "Mapping / base",
                    modules(stop),
                    old.map(modules),
                    |v| v.clone(),
                );
            }
            Tab::Memory => self.memory(ui),
            Tab::Coverage => unreachable!(),
        }
    }

    fn summary(&mut self, ui: &mut Ui) {
        egui::ScrollArea::vertical()
            .id_salt("snapshot-summary")
            .show(ui, |ui| {
                let s = self.current;
                let h = &self.trace.header;
                ui.horizontal_wrapped(|ui| {
                    let pc = RichText::new(format!("#{}  {:#x}", s.seq, s.rip)).monospace();
                    ui.colored_label(theme::ACCENT, pc);
                    ui.monospace(&s.instruction);
                    if let Some(location) = self.location
                        && ui
                            .small_button(format!("Static {:#x}", location.1))
                            .on_hover_text(
                                "Open this byte-verified instruction in the static listing",
                            )
                            .clicked()
                    {
                        *self.jump = Some(location);
                    }
                });
                ui.label(&s.reason);
                ui.horizontal_wrapped(|ui| {
                    ui.label(format!(
                        "PID {} · Thread {} · Stop {}",
                        h.pid, s.tid, s.stop
                    ));
                    ui.label(format!("+{} µs", s.elapsed_us));
                    ui.weak(if s.stepped_from_previous {
                        "Single step"
                    } else {
                        "Independent sample"
                    });
                });
                if let Some((base, old)) = self.baseline {
                    ui.horizontal_wrapped(|ui| {
                        ui.weak("Baseline");
                        ui.monospace(format!("#{}  {:#x}  {}", old.seq, old.rip, old.instruction));
                        ui.weak(format!("PID {} · Thread {}", base.header.pid, old.tid));
                    });
                    if !std::ptr::eq(self.trace, base) {
                        ui.weak("Addresses vary by run. Use Coverage for static addresses.");
                    }
                }
                ui.monospace(if s.bytes.is_empty() {
                    "Instruction bytes unavailable".into()
                } else {
                    format!("Bytes  {}", hex(&s.bytes))
                });
                let format = match h.format {
                    crate::debugger::trace::TraceFormat::Elf => "ELF",
                    crate::debugger::trace::TraceFormat::Pe => "PE",
                };
                let mode = if h.attached { "attached" } else { "launched" };
                ui.weak(format!(
                    "{format} x86-64 · {mode} · Unix start {} ms · {} bytes",
                    h.started_ms, h.image_size
                ));
                ui.weak(format!("SHA-256 {}", h.sha256));
                ui.weak("Observed stops only. Browsing this history never rewinds a process.");
            });
    }

    fn memory(&self, ui: &mut Ui) {
        let current = samples(self.trace, self.current);
        let old = self
            .baseline
            .map(|(t, s)| samples(t, s))
            .unwrap_or_default();
        if current.is_empty() && old.is_empty() {
            ui.weak("No memory ranges were selected for these stops.");
            return;
        }
        let mut lines = Vec::new();
        for &(range, now) in &current {
            let prior = old.iter().find(|(r, _)| *r == range).map(|(_, m)| *m);
            memory_lines(&mut lines, range, Some(now), prior);
        }
        for &(range, prior) in &old {
            if !current.iter().any(|(r, _)| *r == range) {
                memory_lines(&mut lines, range, None, Some(prior));
            }
        }
        theme::rows(
            ui,
            "snapshot-memory",
            lines.len(),
            theme::ROW_HEIGHT,
            490.,
            None,
            |ui, i, rect| {
                let line = &lines[i];
                let color = if line.previous {
                    theme::MUTED
                } else {
                    theme::TEXT
                };
                let label = if line.previous { "Base" } else { "Now" };
                let address = line.sample.address.checked_add(line.start as u64);
                let address = address.map_or_else(|| "overflow".into(), |a| format!("{a:#x}"));
                let prefix = if line.stack {
                    format!("SP+{:02x}", line.start)
                } else {
                    String::new()
                };
                cell(
                    ui,
                    rect,
                    0.,
                    218.,
                    format!("{label:<4} {prefix:<5} {address}"),
                    color,
                );
                if let Some(bytes) = line.bytes() {
                    let prior = line.prior.and_then(|p| p.bytes.as_deref());
                    for (j, b) in bytes.iter().enumerate() {
                        let changed = prior
                            .and_then(|p| p.get(line.start + j))
                            .is_some_and(|v| v != b);
                        let x = 218. + 24. * j as f32;
                        cell(
                            ui,
                            rect,
                            x,
                            26.,
                            format!("{b:02x}"),
                            if changed { theme::ACCENT } else { color },
                        );
                    }
                    let ascii: String = bytes
                        .iter()
                        .map(|&b| {
                            if b.is_ascii_graphic() || b == b' ' {
                                b as char
                            } else {
                                '.'
                            }
                        })
                        .collect();
                    cell(ui, rect, 412., 78., ascii, color);
                } else {
                    cell(
                        ui,
                        rect,
                        218.,
                        272.,
                        "Read unavailable".into(),
                        theme::WARNING,
                    );
                }
                None::<()>
            },
        );
    }
}

fn samples<'a>(
    trace: &'a Trace,
    stop: &'a RecordedStop,
) -> Vec<(&'a MemoryRange, &'a TraceMemory)> {
    trace
        .header
        .config
        .ranges
        .iter()
        .zip(&stop.memory)
        .collect()
}

struct MemoryLine<'a> {
    sample: &'a TraceMemory,
    prior: Option<&'a TraceMemory>,
    start: usize,
    previous: bool,
    stack: bool,
}
impl MemoryLine<'_> {
    fn bytes(&self) -> Option<&[u8]> {
        let bytes = self.sample.bytes.as_deref()?;
        bytes.get(self.start..(self.start + 8).min(bytes.len()))
    }
}

// Only compare identical fixed ranges or equal-length stack-relative ranges.
// Different stack pointers between stops still refer to offset zero of each capture.
fn memory_lines<'a>(
    lines: &mut Vec<MemoryLine<'a>>,
    range: &MemoryRange,
    now: Option<&'a TraceMemory>,
    old: Option<&'a TraceMemory>,
) {
    for start in (0..range.length).step_by(8) {
        for (previous, sample) in [(false, now), (true, old)] {
            if let Some(sample) = sample
                && (start == 0 || sample.bytes.is_some())
            {
                lines.push(MemoryLine {
                    sample,
                    prior: (!previous).then_some(old).flatten(),
                    start,
                    previous,
                    stack: range.address.is_none(),
                });
            }
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn frame(f: &TraceFrame) -> String {
    let address = f.address.map_or_else(|| "?".into(), |a| format!("{a:#x}"));
    format!("{address}  {}  {}", f.function, f.module)
}

pub(super) fn cell(
    ui: &Ui,
    mut rect: egui::Rect,
    offset: f32,
    width: f32,
    text: String,
    color: egui::Color32,
) {
    rect.min.x += offset;
    rect.max.x = rect.min.x + width;
    theme::cell_text(
        ui,
        rect,
        RichText::new(text).monospace().color(color),
        color,
    );
}

fn table<'a, K: Ord + std::fmt::Display, T: PartialEq + 'a>(
    ui: &mut Ui,
    tab: Tab,
    label: &str,
    current: impl Iterator<Item = (K, &'a T)>,
    previous: Option<impl Iterator<Item = (K, &'a T)>>,
    render: impl Fn(&T) -> String,
) {
    let compare = previous.is_some();
    let mut values = BTreeMap::new();
    for (key, value) in current {
        values.insert(key, (Some(value), None));
    }
    for (key, value) in previous.into_iter().flatten() {
        values.entry(key).or_insert((None, None)).1 = Some(value);
    }
    if values.is_empty() {
        ui.weak("No values available for this stop.");
        return;
    }
    let mut rows: Vec<_> = values.into_iter().collect();
    if tab == Tab::Registers && compare {
        rows.sort_by_key(|(_, (now, old))| now == old);
    }
    let key_width = if tab == Tab::Modules { 154. } else { 84. };
    let col_width = if tab == Tab::Registers { 178. } else { 270. };
    let width = key_width + col_width * if compare { 2. } else { 1. };
    let (header, _) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), theme::ROW_HEIGHT),
        egui::Sense::hover(),
    );
    let (_, output) = theme::rows(
        ui,
        tab,
        rows.len(),
        theme::ROW_HEIGHT,
        width,
        None,
        |ui, i, rect| {
            let (key, (now, old)) = &rows[i];
            let changed = compare && now != old;
            let color = if changed { theme::ACCENT } else { theme::TEXT };
            let current = now.map_or_else(|| "—".into(), &render);
            let previous = old.map_or_else(|| "—".into(), &render);
            cell(ui, rect, 0., key_width, key.to_string(), theme::BLUE);
            cell(ui, rect, key_width, col_width, current.clone(), color);
            if compare {
                cell(
                    ui,
                    rect,
                    key_width + col_width,
                    col_width,
                    previous.clone(),
                    theme::MUTED,
                );
            }
            ui.interact(rect, ui.scope_id().with((tab, i)), egui::Sense::hover())
                .on_hover_ui(|ui| {
                    ui.monospace(current);
                    if compare {
                        ui.weak(previous);
                    }
                });
            None::<()>
        },
    );
    let columns = [
        (label, 0.),
        ("Current", key_width),
        ("Baseline", key_width + col_width),
    ];
    theme::paint_column_header(
        ui,
        header,
        &columns[..if compare { 3 } else { 2 }],
        output.state.clamped_offset().x,
    );
}
