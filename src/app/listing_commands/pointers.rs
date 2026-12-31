//! Analyst pointers are data references with a slot address, never a made-up
//! caller or an instruction inferred from the nearest function.
use super::{DesktopApp, egui, function_at};
use crate::listing_edits::data::{Format, Value, mapped};
use crate::program_listing::Row;

impl DesktopApp {
    pub(in crate::app) fn defined_cells(
        &self,
        pc: u64,
        expanded: bool,
    ) -> Option<(String, String)> {
        let (item, value) = self.manual_data.at(pc)?;
        let size = item.span.length();
        let label = item.format.label();
        let offset = pc - item.span.start;
        Some(match value {
            Value::String(text) => {
                let prefix = if offset == 0 {
                    String::new()
                } else {
                    format!("+{offset:#x}  ")
                };
                (
                    "string".into(),
                    format!("{prefix}\"{}\"  {label}  {size} B", text.text),
                )
            }
            Value::Pointers { values } => {
                let Format::Pointer { width, .. } = item.format else {
                    return None;
                };
                let (source, target) = self.manual_data.pointer(pc)?;
                let pos = (source - item.span.start) / u64::from(width);
                let slot = if values.len() > 1 {
                    format!("[{pos}] ")
                } else {
                    String::new()
                };
                let desc = if target == 0 {
                    "null".to_owned()
                } else if self.pointer_destination(pc).is_some() {
                    self.info
                        .as_ref()
                        .and_then(|info| function_at(&info.functions, target))
                        .map_or_else(
                            || format!("{target:#x}"),
                            |f| format!("{target:#x}  {}", super::crop(&f.name, 96)),
                        )
                } else {
                    format!("{target:#x} (unmapped)")
                };
                if values.len() > 1 && !expanded {
                    (
                        "ptr[]".into(),
                        format!("{} × {label}  {slot}→ {desc}", values.len()),
                    )
                } else {
                    ("ptr".into(), format!("{slot}→ {desc}  {label}"))
                }
            }
        })
    }

    pub(in crate::app) fn pointer_destination(&self, pc: u64) -> Option<u64> {
        let (_, target) = self.manual_data.pointer(pc)?;
        mapped(&self.info.as_ref()?.sections, target).then_some(target)
    }

    pub(in crate::app) fn pointer_active(&self, row: Row) -> bool {
        let Row::Typed { start, base, .. } = row else {
            return false;
        };
        (!self.expandable_type(base) || self.program.members.contains(&base))
            && self.pointer_destination(start).is_some()
    }

    pub(in crate::app) fn follow_manual_pointer(&mut self, source: u64, context: &egui::Context) {
        let Some(target) = self.pointer_destination(source) else {
            return;
        };
        self.program.follow = None;
        let owner = self
            .info
            .as_ref()
            .and_then(|info| function_at(&info.functions, target))
            .map(|f| f.address)
            .or_else(|| self.observed_owner(target));
        if let Some(owner) = owner {
            self.navigate_location(target, Some(owner), true, context);
        } else {
            self.show_defined_address(target, true, context);
        }
    }

    /// A separate virtualized group also works before the first discovery pass.
    pub(in crate::app) fn pointer_references(&mut self, ui: &mut egui::Ui, address: u64) -> bool {
        let incoming = self.manual_data.incoming(address);
        let outgoing = self
            .manual_data
            .pointer(address)
            .filter(|&(slot, _)| slot == address && self.pointer_destination(slot).is_some());
        if incoming.is_empty() && outgoing.is_none() {
            return false;
        }
        let mut source = None;
        let mut follow = false;
        egui::CollapsingHeader::new(format!("Defined pointers  ·  {} incoming", incoming.len()))
            .id_salt(("defined-pointers", address))
            .default_open(true)
            .show(ui, |ui| {
                if let Some((_, target)) = outgoing {
                    follow = ui
                        .link(format!("Follow {address:#x} → {target:#x}"))
                        .clicked();
                }
                let height = ui.text_style_height(&egui::TextStyle::Button);
                egui::ScrollArea::vertical()
                    .id_salt(("pointer-sources", address))
                    .max_height(132.)
                    .show_rows(ui, height, incoming.len(), |ui, rows| {
                        for &(_, slot) in &incoming[rows] {
                            if ui
                                .link(format!("{slot:#x} → {address:#x}"))
                                .on_hover_text("Go to pointer slot")
                                .clicked()
                            {
                                source = Some(slot);
                            }
                        }
                    });
            });
        if let Some(slot) = source {
            self.show_defined_address(slot, true, ui.ctx());
        } else if follow {
            self.follow_manual_pointer(address, ui.ctx());
        }
        source.is_some() || follow
    }
}
