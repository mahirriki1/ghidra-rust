//! Tooltips use exact, resident results only. No navigation, speculative
//! analysis, payload clones, or reads from the binary on the UI thread.
use super::*;

const MAX_PREVIEW_LINES: usize = 4;
const MAX_COLUMNS: usize = 88;
const MAX_TOKENS: usize = 4096;

// Trim only after taking a bounded prefix. A single engine line can be very long.
fn snippet(text: &str) -> String {
    crop(text, MAX_COLUMNS).trim().to_owned()
}

impl DesktopApp {
    fn preview_note(&self, ui: &mut egui::Ui, address: u64) {
        let Some(note) = self
            .session
            .as_ref()
            .and_then(|s| s.annotations.get(&address))
        else {
            return;
        };
        if let Some(bookmark) = &note.marks.bookmark {
            ui.label(format!(
                "★ {}   {}",
                bookmark.category,
                snippet(&bookmark.text)
            ));
        }
        if !note.marks.tags.is_empty() {
            ui.weak(crop(&note.marks.tags.join(" · "), MAX_COLUMNS));
        }
        if let Some(text) = [
            CommentKind::Plate,
            CommentKind::Pre,
            CommentKind::EndOfLine,
            CommentKind::Post,
        ]
        .into_iter()
        .map(|kind| kind.field(note))
        .find(|text| !text.is_empty())
        {
            ui.colored_label(
                self.preferences.appearance().color(theme::SYNTAX_COMMENT),
                snippet(text),
            );
        }
    }

    pub(super) fn function_preview(&self, ui: &mut egui::Ui, entry: u64) {
        self.signature_hover(ui, entry);
        if !self.preferences.appearance().previews || self.signature_change.is_some() {
            return;
        }
        ui.set_max_width(460.);
        self.preview_note(ui, entry);
        let Some(hit) = self.results.preview(entry) else {
            return;
        };
        if let Some((code, origin)) = hit.decompiled {
            if origin == ResultOrigin::Saved {
                ui.colored_label(theme::WARNING, "Saved decompilation · unverified");
            }
            if !code.lines().is_empty() {
                for &(start, end) in code.lines().iter().take(MAX_PREVIEW_LINES) {
                    ui.monospace(snippet(&code.text()[start..end]));
                }
                return;
            }
        }
        if let Some((graph, origin)) = hit.graph {
            if origin == ResultOrigin::Saved {
                ui.colored_label(theme::WARNING, "Saved listing · unverified");
            }
            ui.weak(format!(
                "{} blocks · {} instructions",
                graph.view().blocks.len(),
                graph.listing().len()
            ));
            let listing = graph.listing();
            let row = listing.position(entry).unwrap_or(0);
            for at in row..row + MAX_PREVIEW_LINES {
                let Some(insn) = listing.get(at) else { break };
                ui.monospace(format!(
                    "{:x}  {} {}",
                    insn.address,
                    snippet(&insn.mnemonic),
                    snippet(&insn.operands)
                ));
            }
        }
    }

    pub(super) fn reference_preview(
        &self,
        ui: &mut egui::Ui,
        function: u64,
        pc: u64,
        target: u64,
        call: bool,
    ) {
        if !self.preferences.appearance().previews {
            return;
        }
        ui.set_max_width(460.);
        let caller = self.function_names(function).map_or_else(
            || format!("{function:#x}"),
            |(name, _)| crop(name, MAX_COLUMNS),
        );
        ui.strong(format!("{caller}  ·  {pc:#x} → {target:#x}"));
        if self.signature_change.is_none()
            && let Some((graph, origin)) = self.results.preview(function).and_then(|hit| hit.graph)
            && let Some(insn) = graph
                .listing()
                .position(pc)
                .and_then(|row| graph.listing().get(row))
        {
            if origin == ResultOrigin::Saved {
                ui.colored_label(theme::WARNING, "Saved listing · unverified");
            }
            ui.monospace(format!(
                "{}   {} {}",
                hex(&insn.bytes),
                snippet(&insn.mnemonic),
                snippet(&insn.operands)
            ));
        }
        self.preview_note(ui, pc);
        if call {
            if let Some((name, _)) = self.function_names(target) {
                ui.strong(crop(name, MAX_COLUMNS));
            }
            self.function_preview(ui, target);
        } else {
            if let Some(label) = self.history_name(crate::linkage_ui::Place::Data {
                address: target,
                length: 1,
            }) {
                ui.monospace(label);
            }
            self.preview_note(ui, target);
        }
        ui.separator();
    }

    pub(super) fn variable_preview(&self, ui: &mut egui::Ui, byte: usize) {
        if !self.preferences.appearance().previews {
            return;
        }
        let Some(code) = self.code.as_deref() else {
            return;
        };
        ui.set_max_width(460.);
        let semantics = code.semantics();
        let mut rows = Vec::with_capacity(MAX_PREVIEW_LINES);
        let mut emit = |offset| {
            let row = code.lines().partition_point(|&(_, end)| end <= offset);
            if rows.contains(&row) {
                return false;
            }
            let Some(&(start, end)) = code.lines().get(row) else {
                return false;
            };
            let line = &code.text()[start..end];
            let from = (offset - start).saturating_sub(32);
            let from = line.floor_char_boundary(from);
            let lead = if from == 0 { "" } else { "…" };
            ui.monospace(format!("{}  {lead}{}", row + 1, snippet(&line[from..])));
            rows.push(row);
            rows.len() == MAX_PREVIEW_LINES
        };
        emit(byte);
        if let Some(TokenKind::Local { local: Some(local) }) =
            semantics.token_at(byte).map(|t| &t.kind)
        {
            semantics
                .tokens
                .iter()
                .take(MAX_TOKENS)
                .filter(|token| {
                    token.kind
                        == TokenKind::Local {
                            local: Some(*local),
                        }
                })
                .any(|token| emit(token.start));
        } else if let Some(global) = semantics.global_at(byte) {
            semantics
                .globals
                .iter()
                .take(MAX_TOKENS)
                .filter(|token| token.address == global.address)
                .any(|token| emit(token.start));
        }
        if self.saved_analysis {
            ui.colored_label(theme::WARNING, "Saved decompilation · unverified");
        }
        ui.separator();
    }
}
