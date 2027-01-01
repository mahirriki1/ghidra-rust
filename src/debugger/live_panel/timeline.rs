//! Read-only debugger history. The timeline owns immutable recordings and can
//! ask the desktop to navigate verified static code. It has no session handle.
mod details;
#[cfg(test)]
mod tests;
mod verified;
use super::{Snapshot, Status};
use crate::{
    debugger::{
        live::Recording,
        trace::{RecordedStop, Trace},
    },
    project::EmbeddedBinary,
    session::BinaryProtection,
    theme,
};
use eframe::egui::{self, RichText, Ui};
use std::{path::PathBuf, sync::Arc};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Binding {
    pub generation: u64,
    pub selection: u64,
    pub revision: u64,
    pub session: u64,
}

pub(crate) struct Program<'a> {
    pub source: Option<&'a BinaryProtection>,
    pub lease: Option<&'a EmbeddedBinary>,
    pub definitions: &'a crate::listing_edits::Definitions,
    pub types: &'a crate::type_store::history::ProjectTypes,
}

pub(crate) enum FileAction {
    Open,
    Compare,
    Export {
        trace: Arc<Trace>,
        compressed: bool,
        guards: Vec<BinaryProtection>,
    },
}

pub(crate) enum FileResult {
    Opened {
        trace: Arc<Trace>,
        path: PathBuf,
        compare: bool,
    },
    Exported {
        path: PathBuf,
        snapshot: std::sync::Weak<Trace>,
    },
}

struct Track {
    trace: Arc<Trace>,
    session: Option<u64>,
    binary: Option<BinaryProtection>,
    // Imported file or last export of precisely this immutable recording.
    path: Option<PathBuf>,
}

impl Track {
    fn label(&self) -> String {
        if let Some(name) = self.path.as_ref().and_then(|p| p.file_name()) {
            theme::display_label(&name.to_string_lossy())
        } else {
            format!("PID {}", self.trace.header.pid)
        }
    }

    fn origin(&self) -> &'static str {
        if self.session.is_some() {
            "Recorded"
        } else {
            "File · untrusted"
        }
    }
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
enum Baseline {
    #[default]
    Previous,
    Pinned(usize),
    Other(usize),
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Tab {
    #[default]
    Stop,
    Registers,
    Memory,
    Stack,
    Modules,
    Coverage,
}

#[derive(Default)]
pub(crate) struct Timeline {
    pub(crate) open: bool,
    pub(crate) file: Option<FileAction>,
    pub(crate) jump: Option<(u64, u64)>,
    current: Option<Track>,
    other: Option<Track>,
    selected: usize,
    reveal: bool,
    baseline: Baseline,
    tab: Tab,
    plain: bool,
    verified: verified::Verification,
    notice: Option<(egui::Color32, String)>,
}

impl Timeline {
    /// Scrub the current recording only. A previous session or imported
    /// trace must never masquerade as stops in the live process.
    pub(super) fn rail(&mut self, ui: &mut Ui, trace: &Arc<Trace>, ready: bool) -> bool {
        if !self
            .current
            .as_ref()
            .is_some_and(|t| Arc::ptr_eq(&t.trace, trace))
            || trace.stops.is_empty()
        {
            return false;
        }
        let count = trace.stops.len();
        let mut go = None;
        ui.add_enabled_ui(ready, |ui| {
            if theme::icons::Icon::Timeline
                .button(ui, "Recorded stops · read only", true, false)
                .clicked()
            {
                go = Some(self.selected);
            }
            ui.monospace(format!("{} / {count}", self.selected + 1));
            if theme::history_button_with_hint(
                ui,
                false,
                self.selected > 0,
                "Previous recorded stop",
            )
            .clicked()
            {
                go = self.selected.checked_sub(1);
            }
            let w = (ui.available_width() - 38.).max(10.);
            let (rect, response) = ui.allocate_exact_size(egui::vec2(w, 22.), egui::Sense::click());
            let x =
                |i: usize| rect.left() + 5. + (w - 10.) * (i as f32) / (count - 1).max(1) as f32;
            let y = rect.center().y;
            let painter = ui.painter();
            painter.hline(x(0)..=x(count - 1), y, egui::Stroke::new(1., theme::BORDER));
            // At most one tick per 10 points, even for a long capture.
            let stride = count.div_ceil(((w / 10.) as usize).max(1));
            for i in (0..count).step_by(stride) {
                let stop = &trace.stops[i];
                let c = if stop.reason.contains("breakpoint") {
                    theme::ERROR
                } else {
                    theme::MUTED
                };
                painter.circle_filled(egui::pos2(x(i), y), 3., c);
            }
            let selected = egui::pos2(x(self.selected), y);
            painter.circle_filled(selected, 3., theme::ACCENT);
            painter.circle_stroke(selected, 5., egui::Stroke::new(1., theme::ACCENT));
            if let Some(pos) = response.hover_pos() {
                let fraction = ((pos.x - rect.left() - 5.) / (w - 10.).max(1.)).clamp(0., 1.);
                let i = (fraction * (count - 1) as f32).round() as usize;
                if response.clicked() {
                    go = Some(i);
                }
                response.on_hover_text(stop_caption(&trace.stops[i], 72));
            }
            if theme::history_button_with_hint(
                ui,
                true,
                self.selected + 1 < count,
                "Next recorded stop",
            )
            .clicked()
            {
                go = Some(self.selected + 1);
            }
        });
        if let Some(i) = go.filter(|_| ready) {
            self.selected = i;
            self.enter();
            return true;
        }
        false
    }

    pub(crate) fn verifying(&self) -> bool {
        self.verified.busy()
    }

    pub(super) fn needs_export(&self, latest: Option<&Arc<Trace>>) -> bool {
        // A final stop can arrive after the previous toolbar frame. Treat a
        // newer live snapshot as unexported until the timeline observes it.
        let mut pending = latest.is_some();
        for track in self.current.iter().chain(&self.other) {
            if track.session.is_none() {
                continue;
            }
            if track.path.is_none() {
                return true;
            }
            if latest.is_some_and(|trace| Arc::ptr_eq(trace, &track.trace)) {
                pending = false;
            }
        }
        pending
    }

    pub(crate) fn recorded_inputs(&self) -> impl Iterator<Item = &BinaryProtection> {
        self.current
            .iter()
            .chain(&self.other)
            .filter_map(|track| track.binary.as_ref())
    }

    pub(crate) fn verified_for(&self, generation: u64, listing: &str) -> bool {
        self.verified.matches(generation, listing)
    }

    pub(crate) fn recorded_blocks(
        &self,
        generation: u64,
        listing: &str,
    ) -> Option<crate::graph::BlockCounts> {
        self.verified.recorded_blocks(generation, listing)
    }

    pub(super) fn observe(&mut self, epoch: u64, recording: &Recording) {
        if let Some(trace) = &recording.trace {
            if let Some(current) = &mut self.current
                && current.session == Some(epoch)
            {
                if !Arc::ptr_eq(&current.trace, trace) {
                    current.trace = trace.clone();
                    current.path = None;
                    self.selected = trace.stops.len() - 1;
                    self.reveal = true;
                    self.verified.invalidate();
                }
                return;
            }
            self.replace(Track {
                trace: trace.clone(),
                session: Some(epoch),
                binary: recording.binary().cloned(),
                path: None,
            });
        }
    }

    fn replace(&mut self, track: Track) {
        self.other = self.current.replace(track);
        self.reset();
    }

    fn forget(&mut self) {
        // Offline only. The inspector may still own a recording while a
        // session is open, even after the process has exited.
        self.current = None;
        self.other = None;
        self.open = false;
        self.file = None;
        self.reset();
    }

    fn reset(&mut self) {
        self.selected = self.current.as_ref().map_or(0, |t| t.trace.stops.len() - 1);
        self.baseline = Baseline::Previous;
        self.reveal = true;
        self.tab = Tab::Stop;
        self.jump = None;
        self.notice = None;
        self.verified.invalidate();
    }

    pub(super) fn enter(&mut self) {
        self.open = self.current.is_some();
        self.reveal = true;
    }

    pub(crate) fn finish_file(&mut self, result: Result<Option<FileResult>, String>) {
        match result {
            Ok(Some(FileResult::Opened {
                trace,
                path,
                compare,
            })) => {
                let incoming = Track {
                    trace,
                    path: Some(path),
                    session: None,
                    binary: None,
                };
                if compare {
                    if !self
                        .current
                        .as_ref()
                        .is_some_and(|t| t.trace.header.same_image(&incoming.trace.header))
                    {
                        self.notice = Some((
                            theme::ERROR,
                            "Compare requires the same binary (SHA-256, size and format).".into(),
                        ));
                        return;
                    }
                    self.baseline = Baseline::Other(incoming.trace.stops.len() - 1);
                    self.other = Some(incoming);
                    self.verified.invalidate();
                    self.notice = None;
                } else {
                    self.replace(incoming);
                    self.enter();
                }
            }
            Ok(Some(FileResult::Exported { path, snapshot })) => {
                let name = theme::display_label(&path.to_string_lossy());
                // A successful export can still be a prefix of a newer live
                // recording. Never clear a close warning for that newer stop.
                if let Some(exported) = snapshot.upgrade()
                    && let Some(track) = self
                        .current
                        .iter_mut()
                        .chain(&mut self.other)
                        .find(|t| t.session.is_some() && Arc::ptr_eq(&t.trace, &exported))
                {
                    track.path = Some(path);
                }
                self.notice = Some((theme::EDGE_TRUE, format!("Exported {name}")));
            }
            Ok(None) => {}
            Err(message) => self.notice = Some((theme::ERROR, message)),
        }
    }

    fn message(&mut self, ui: &mut Ui) {
        if let Some((color, text)) = &self.notice {
            let mut dismiss = false;
            ui.horizontal(|ui| {
                dismiss = ui.small_button("Dismiss").clicked();
                ui.add(egui::Label::new(RichText::new(text).color(*color)).truncate())
                    .on_hover_text(text);
            });
            if dismiss {
                self.notice = None;
            }
        }
    }

    pub(super) fn offline_controls(&mut self, ui: &mut Ui) {
        if ui
            .button("Open trace…")
            .on_hover_text("Read a .grtrace file without starting a process")
            .clicked()
        {
            self.file = Some(FileAction::Open);
        }
        if self.current.is_some() && ui.button("Last timeline").clicked() {
            self.enter();
        }
    }

    pub(super) fn offline_notice(&mut self, ui: &mut Ui) {
        self.message(ui);
    }

    pub(super) fn toolbar(&mut self, ui: &mut Ui, session: Option<&Snapshot>) -> bool {
        use theme::icons::Icon;
        ui.horizontal_wrapped(|ui| {
            ui.colored_label(theme::BLUE, RichText::new("Read-only timeline").strong())
                .on_hover_text("Browsing a snapshot never changes the live process.");
            if let Some(s) = session {
                let label = match s.status {
                    Status::Ended => "Back to session",
                    _ => "Return to live",
                };
                if Icon::Debug.button(ui,label,true,false).clicked() {
                    self.open = false;
                }
            } else {
                if Icon::Close.button(ui,"Close timeline",true,false).clicked() {
                    self.open = false;
                }
                if Icon::Open.button(ui,"Open trace…",true,false).clicked() {
                    self.file = Some(FileAction::Open);
                }
                if self.other.is_some() && Icon::Swap.button(ui,"Swap sessions",true,false).clicked() {
                    std::mem::swap(&mut self.current, &mut self.other);
                    self.reset();
                }
                ui.menu_button("Forget traces…", |ui| {
                    ui.set_max_width(300.);
                    ui.label("Discard both in-memory histories? Unsaved stops will be lost. Files on disk are unchanged.");
                    if ui.button("Discard histories").clicked() {
                        self.forget();
                        ui.close();
                    }
                });
            }
            ui.separator();
            if Icon::Compare.button(ui,"Compare file… · Choose a second trace of the same executable",true,false)
                .clicked()
            {
                self.file = Some(FileAction::Compare);
            }
            if let Some(track) = &self.current {
                if Icon::Save.button(ui,"Export… · Save all stops to a new, unencrypted .grtrace file",true,false)
                    .clicked()
                {
                    self.file = Some(FileAction::Export {
                        trace: track.trace.clone(),
                        compressed: !self.plain,
                        guards: self
                            .current
                            .iter()
                            .chain(&self.other)
                            .filter_map(|t| t.binary.clone())
                            .collect(),
                    });
                }
                let mut compress = !self.plain;
                if ui
                    .checkbox(&mut compress, "Compress")
                    .on_hover_text("Use zlib for each delta. This does not encrypt sensitive data.")
                    .changed()
                {
                    self.plain = !compress;
                }
                let h = &track.trace.header;
                let kind = track.origin();
                ui.weak(format!(
                    "{kind} · PID {} · Stops {}",
                    h.pid,
                    track.trace.stops.len()
                ))
                .on_hover_text(format!(
                    "{}\nSHA-256 {}\nRecorded data cannot authenticate execution.",
                    track.label(),
                    h.sha256
                ));
                if let Some(other) = self.compatible() {
                    ui.weak(format!("Baseline · {} · PID {}", other.origin(), other.trace.header.pid))
                        .on_hover_text(other.label());
                }
            }
        });
        self.message(ui);
        if !self.open {
            self.verified.cancel();
            self.notice = None;
        }
        !self.open
    }

    fn compatible(&self) -> Option<&Track> {
        let primary = self.current.as_ref()?;
        self.other
            .as_ref()
            .filter(|t| t.trace.header.same_image(&primary.trace.header))
    }

    pub(crate) fn tick(&mut self, ctx: &egui::Context, binding: Binding, program: Program<'_>) {
        self.verified
            .poll(ctx, binding, program.definitions.digest());
        if self.open
            && self.verified.requested
            && let Some(track) = &self.current
        {
            let other = self.compatible().map(|t| t.trace.clone());
            self.verified
                .start(ctx, binding, track.trace.clone(), other, program);
        }
    }

    pub(super) fn show(&mut self, ui: &mut Ui) {
        let Some(track) = &self.current else { return };
        let trace = track.trace.clone();
        let other = self.compatible().map(|t| (t.trace.clone(), t.label()));
        // Size the time column independently of the decompiler and the live inspector.
        let max = (ui.available_width() * 0.5).max(112.);
        egui::Panel::left("trace-stops")
            .resizable(true)
            .default_size(232.0_f32.min(max))
            .size_range(112.0..=max)
            .frame(theme::view_frame())
            .show(ui, |ui| {
                stop_list(ui, &trace, &mut self.selected, &mut self.reveal);
            });
        theme::dock_tabs(
            ui,
            &mut self.tab,
            &[
                (Tab::Stop, "Stop"),
                (Tab::Registers, "Registers"),
                (Tab::Memory, "Memory"),
                (Tab::Stack, "Stack"),
                (Tab::Modules, "Modules"),
                (Tab::Coverage, "Coverage"),
            ],
            None,
            |_| {},
        );
        if self.tab == Tab::Coverage {
            let previous = self.selected;
            self.verified.show(
                ui,
                &trace,
                other.as_ref().map(|(t, name)| (t.as_ref(), name.as_str())),
                &mut self.selected,
                &mut self.jump,
            );
            self.reveal |= previous != self.selected;
            return;
        }
        let base = baseline_picker(
            ui,
            &trace,
            self.selected,
            other.as_ref(),
            &mut self.baseline,
        );
        let selected = &trace.stops[self.selected];
        let mut view = details::Details {
            current: selected,
            trace: &trace,
            baseline: base,
            location: self.verified.location(self.selected),
            jump: &mut self.jump,
        };
        view.show(ui, self.tab);
    }
}

fn stop_caption(stop: &RecordedStop, columns: usize) -> String {
    let seq = format!("#{}", stop.seq);
    let pc = format!("{:#x}", stop.rip);
    let time = format!("{:.3}s", stop.elapsed_us as f64 / 1e6);
    let prefix = if seq.len() + time.len() + 10 <= columns {
        format!("{seq} {time} ")
    } else {
        format!("{seq} ")
    };
    let room = columns.saturating_sub(prefix.len());
    if pc.len() <= room {
        format!("{prefix}{pc}")
    } else {
        // The low digits distinguish adjacent instructions even in a narrow pane.
        let suffix = room.saturating_sub(1).min(pc.len());
        format!("{prefix}…{}", &pc[pc.len() - suffix..])
    }
}

fn stop_list(ui: &mut Ui, trace: &Trace, selected: &mut usize, reveal: &mut bool) {
    let count = trace.stops.len();
    ui.horizontal(|ui| {
        let mut seq = *selected + 1;
        if ui
            .add_enabled(seq > 1, egui::Button::new("<"))
            .on_hover_text("Previous stop")
            .clicked()
        {
            seq -= 1;
        }
        ui.add(egui::DragValue::new(&mut seq).range(1..=count).prefix("#"));
        if ui
            .add_enabled(seq < count, egui::Button::new(">"))
            .on_hover_text("Next stop")
            .clicked()
        {
            seq += 1;
        }
        if seq != *selected + 1 {
            *selected = seq - 1;
            *reveal = true;
        }
    });
    let glyph = theme::glyph_width(ui).max(1.);
    let (clicked, _) = theme::rows(
        ui,
        "trace-timeline",
        count,
        theme::ROW_HEIGHT,
        0.,
        std::mem::take(reveal).then_some(*selected),
        |ui, i, rect| {
            let s = &trace.stops[i];
            let response =
                theme::row_response(ui, ui.scope_id().with(i), rect, i == *selected, false);
            let columns = ((rect.width() - 12.) / glyph) as usize;
            let caption = stop_caption(s, columns);
            theme::cell_text(
                ui,
                rect,
                RichText::new(caption).monospace().color(if i == *selected {
                    theme::ACCENT
                } else {
                    theme::TEXT
                }),
                if i == *selected {
                    theme::ACCENT
                } else {
                    theme::TEXT
                },
            );
            response
                .on_hover_text(format!(
                    "+{} µs · Thread {}\n{:#x}  {}\n{}",
                    s.elapsed_us, s.tid, s.rip, s.instruction, s.reason
                ))
                .clicked()
                .then_some(i)
        },
    );
    if let Some(i) = clicked {
        *selected = i;
    }
}

fn baseline_picker<'a>(
    ui: &mut Ui,
    trace: &'a Trace,
    selected: usize,
    other: Option<&'a (Arc<Trace>, String)>,
    mode: &mut Baseline,
) -> Option<(&'a Trace, &'a RecordedStop)> {
    ui.horizontal_wrapped(|ui| {
        ui.weak("Compare");
        ui.selectable_value(mode, Baseline::Previous, "Previous");
        if ui
            .selectable_label(matches!(mode, Baseline::Pinned(_)), "Pin stop")
            .on_hover_text("Hold the current stop as the baseline while browsing")
            .clicked()
        {
            *mode = Baseline::Pinned(selected);
        }
        if let Some((second, name)) = other
            && ui
                .selectable_label(matches!(mode, Baseline::Other(_)), "Other session")
                .on_hover_text(name)
                .clicked()
        {
            *mode = Baseline::Other(second.stops.len() - 1);
        }
        let external = matches!(*mode, Baseline::Other(_));
        match mode {
            Baseline::Previous => {
                if selected > 0 {
                    ui.weak(format!("#{}", selected));
                }
            }
            Baseline::Pinned(i) | Baseline::Other(i) => {
                let mut seq = *i + 1;
                let count = if external {
                    other.map_or(1, |(t, _)| t.stops.len())
                } else {
                    trace.stops.len()
                };
                ui.add(egui::DragValue::new(&mut seq).range(1..=count).prefix("#"));
                *i = seq - 1;
            }
        }
    });
    let (trace, index) = match *mode {
        Baseline::Previous => (trace, selected.checked_sub(1)?),
        Baseline::Pinned(i) => (trace, i),
        Baseline::Other(i) => (other?.0.as_ref(), i),
    };
    Some((trace, trace.stops.get(index)?.as_ref()))
}
