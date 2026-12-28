//! Explicit capture configuration. Keep the dialog tied to the paused view
//! that supplied the suggested address, even if the target exits meanwhile.
use super::{Command, LivePanel, Snapshot, Status, views};
use crate::{
    debugger::trace::{MAX_RANGE_BYTES, MAX_RANGES, MAX_STOPS, MemoryRange, TraceConfig},
    theme,
};
use eframe::egui;

struct Range {
    address: Option<String>,
    length: usize,
}

pub(super) struct Setup {
    revision: u64,
    limit: usize,
    ranges: Vec<Range>,
}

impl Setup {
    fn config(&self) -> Result<TraceConfig, String> {
        let config = TraceConfig {
            max_stops: self.limit,
            ranges: self
                .ranges
                .iter()
                .map(|r| {
                    let address = r
                        .address
                        .as_deref()
                        .map(|s| views::address(s).ok_or("Enter a hexadecimal start address"))
                        .transpose()?;
                    Ok::<_, String>(MemoryRange {
                        address,
                        length: r.length,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?,
        };
        config.validate()?;
        Ok(config)
    }

    fn ranges(&mut self, ui: &mut egui::Ui, address: Option<u64>) {
        ui.horizontal_wrapped(|ui| {
            ui.label(format!(
                "Memory · {} of {MAX_RANGES} ranges",
                self.ranges.len()
            ));
            ui.add_enabled_ui(self.ranges.len() < MAX_RANGES, |ui| {
                if ui.button("+ Stack").clicked() {
                    self.ranges.push(Range {
                        address: None,
                        length: 32,
                    });
                }
                if ui.button("+ Address").clicked() {
                    self.ranges.push(Range {
                        address: Some(address.map(|a| format!("{a:#x}")).unwrap_or_default()),
                        length: 32,
                    });
                }
            });
        });
        if self.ranges.is_empty() {
            ui.weak("No memory will be recorded.");
        }
        let mut remove = None;
        for (i, r) in self.ranges.iter_mut().enumerate() {
            ui.horizontal(|ui| {
                if let Some(address) = &mut r.address {
                    ui.add(views::address_field(address).desired_width(172.));
                } else {
                    ui.label("Stack pointer at each stop");
                }
                ui.add(
                    egui::DragValue::new(&mut r.length)
                        .range(1..=MAX_RANGE_BYTES)
                        .suffix(" bytes"),
                );
                if ui.small_button("Remove").clicked() {
                    remove = Some(i);
                }
            });
        }
        if let Some(i) = remove {
            self.ranges.remove(i);
        }
    }
}

impl LivePanel {
    pub(super) fn record_controls(
        &mut self,
        ui: &mut egui::Ui,
        s: &Snapshot,
        recording: &crate::debugger::live::Recording,
    ) {
        if let Some(trace) = &recording.trace {
            let count = trace.stops.len();
            if recording.active {
                ui.colored_label(theme::ERROR, format!("REC {count}"));
                if ui
                    .add_enabled(
                        s.allows(&Command::StopRecording),
                        egui::Button::new("End recording"),
                    )
                    .on_disabled_hover_text("Pause before ending the recording")
                    .clicked()
                {
                    self.request(s, Command::StopRecording);
                }
            }
            if ui
                .add_enabled(
                    !s.pending && matches!(s.status, Status::Paused(_) | Status::Ended),
                    egui::Button::new(format!("Timeline ({count})")),
                )
                .on_hover_text("Browse recorded stops without changing the process")
                .on_disabled_hover_text("Pause to browse recorded stops")
                .clicked()
            {
                self.cancel_preview(s);
                self.history.enter();
                self.static_request = None;
            }
        } else if s.status != Status::Ended {
            let available = s.allows(&Command::StartRecording(TraceConfig::default()))
                && s.view.as_ref().is_some_and(|v| v.tools.preview.is_none());
            if ui
                .add_enabled(available, egui::Button::new("Record…"))
                .on_disabled_hover_text("Pause on frame 0 and finish any edit preview")
                .on_hover_text("Record paused stops, starting with this one")
                .clicked()
            {
                self.setup_recording = Some(Setup {
                    revision: s.revision,
                    limit: TraceConfig::default().max_stops,
                    ranges: vec![],
                });
            }
        }
        if let Some(message) = &recording.message {
            ui.colored_label(
                if recording.trace.is_some() {
                    theme::MUTED
                } else {
                    theme::WARNING
                },
                message,
            );
        }
    }

    pub(super) fn recording_dialog(&mut self, ctx: &egui::Context, enabled: bool) {
        let Some(mut setup) = self.setup_recording.take() else {
            return;
        };
        let Some(s) = self.snapshot().filter(|s| {
            s.revision == setup.revision && !s.pending && matches!(s.status, Status::Paused(_))
        }) else {
            return;
        };
        let address = s
            .view
            .as_ref()
            .and_then(|v| v.memory.as_ref())
            .map(|m| m.address);
        let mut close = false;
        let modal = egui::Modal::new(egui::Id::unique("record-stops")).show(ctx, |ui| {
            ui.set_width(446.0_f32.min(ctx.content_rect().width() - 32.).max(180.));
            ui.heading("Record debugger stops");
            ui.label("Start with this pause. Record registers, stack frames, loaded modules and the current instruction at each visible stop.");
            ui.horizontal_wrapped(|ui| {
                ui.label("Stop limit");
                ui.add(egui::DragValue::new(&mut setup.limit).range(1..=MAX_STOPS));
                ui.weak("Up to 32 MiB of snapshots");
            });
            ui.separator();
            setup.ranges(ui, address);
            ui.separator();
            ui.colored_label(theme::WARNING, "Traces can contain private data. Export is unencrypted.");
            ui.weak("One recording per session. Export before closing the app. Only two histories are kept in memory.");
            let config = setup.config();
            if let Err(reason) = &config {
                ui.colored_label(theme::ERROR, reason);
            }
            ui.horizontal(|ui| {
                if ui.add_enabled(enabled && config.is_ok(), egui::Button::new("Start recording")).clicked()
                    && let Ok(config) = config
                {
                    self.request(&s, Command::StartRecording(config));
                    close = true;
                }
                close |= ui.button("Cancel").clicked();
            });
        });
        if !close && !modal.should_close() {
            self.setup_recording = Some(setup);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::{Event, Modifiers, PointerButton};

    fn paste(input: &str) -> Setup {
        let mut setup = Setup {
            revision: 0,
            limit: 10,
            ranges: vec![Range {
                address: Some(String::new()),
                length: 32,
            }],
        };
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let mut frame = |events| {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    events,
                    ..Default::default()
                },
                |ui| setup.ranges(ui, None),
            );
            out.textures_delta.clear();
            out
        };
        let pos = frame(vec![])
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(t) if t.galley.text() == "Hex address" => {
                    Some(t.pos + t.galley.size() * 0.5)
                }
                _ => None,
            })
            .expect("empty address field");
        let click = |pressed| Event::PointerButton {
            pos,
            button: PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        frame(vec![Event::PointerMoved(pos), click(true), click(false)]);
        frame(vec![Event::Paste(input.into())]);
        setup
    }

    #[test]
    fn recording_address_paste_never_accepts_a_truncated_prefix() {
        for text in [" 0x0000000000401000", "0X0000000000401000 ", "401000"] {
            let config = paste(text).config().unwrap();
            assert_eq!(config.ranges[0].address, Some(0x401000), "{text}");
        }
        for text in [
            format!("0x{:064x}", 0x401000),
            format!("0x40100{}0", " ".repeat(256)),
        ] {
            let setup = paste(&text);
            let actual = setup.ranges[0].address.as_deref().unwrap();
            assert!(!actual.is_empty() && actual.len() < text.len());
            assert!(setup.config().is_err());
        }
    }
}
