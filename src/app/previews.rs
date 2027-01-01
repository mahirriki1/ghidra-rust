//! Tooltips use exact, resident results only. No navigation, speculative
//! analysis, payload clones, or reads from the binary on the UI thread.
use super::*;

const MAX_PREVIEW_LINES: usize = 4;
const MAX_COLUMNS: usize = 88;
const MAX_TOKENS: usize = 4096;

// Trim only after taking a bounded prefix. A single engine line can be very long.
fn snippet(text: &str) -> String {
    theme::display_label(crop(text, MAX_COLUMNS).trim())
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
            CommentKind::Function,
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
        let caller = self
            .function_names(function)
            .map_or_else(|| format!("{function:#x}"), |(name, _)| snippet(name));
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
                ui.strong(snippet(name));
            }
            self.function_preview(ui, target);
        } else {
            if let Some(label) = self.history_name(crate::linkage_ui::Place::Data {
                address: target,
                length: 1,
            }) {
                ui.monospace(snippet(&label));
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
            if !(start..end).contains(&offset) {
                return false;
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::tests::{keyboard_app, rendered_text, show_code, test_ui};
    use crate::semantic::GlobalToken;

    fn draw(mut render: impl FnMut(&mut egui::Ui)) -> String {
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let output = test_ui(&ctx, egui::RawInput::default(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| render(ui));
        });
        rendered_text(&output).join("\n")
    }

    #[test]
    fn variable_preview_obeys_semantic_identity_and_preserves_saved_provenance() {
        let mut app = keyboard_app();
        let text = "value = begin;\nvalue = unrelated;\nreturn value;\n";
        let globals = text
            .match_indices("value")
            .enumerate()
            .map(|(index, (start, _))| GlobalToken {
                start,
                end: start + "value".len(),
                address: if index == 1 { 0x1020 } else { 0x1008 },
            })
            .collect();
        show_code(
            &mut app,
            text,
            vec![],
            SemanticInfo {
                globals,
                ..Default::default()
            },
        );
        app.saved_analysis = true;
        let rendered = draw(|ui| app.variable_preview(ui, 2));
        assert!(rendered.contains("value = begin;"));
        assert!(rendered.contains("return value;"));
        assert!(!rendered.contains("unrelated"));
        assert!(rendered.contains("Saved decompilation"));
        assert_eq!(app.selected, Some(0x1000));
        assert!(app.pending.is_none() && app.queue.is_empty());
    }

    #[test]
    fn reference_and_function_previews_require_current_results_and_exact_sites() {
        let mut app = keyboard_app();
        app.results.open(&app.info.as_ref().unwrap().sha256, &[]);
        let binding = app.results.binding(0x1000, String::new()).unwrap();
        app.results.admit_graph(
            Some(&binding),
            PreparedGraph::new(FunctionView {
                address: 0x1000,
                blocks: vec![BasicBlock {
                    address: 0x1000,
                    instructions: vec![Instruction {
                        address: 0x1000,
                        bytes: vec![0x89, 0xc8],
                        mnemonic: "mov".into(),
                        operands: "eax, ecx".into(),
                    }],
                }],
                edges: vec![],
                calls: vec![],
                warnings: vec![],
            }),
            ResultOrigin::Saved,
            None,
        );
        let verify = |pc| draw(|ui| app.reference_preview(ui, 0x1000, pc, 0x1008, false));
        assert!(verify(0x1000).contains("mov eax, ecx"));
        assert!(verify(0x1000).contains("Saved listing"));
        assert!(!verify(0x1001).contains("mov eax"));
        let code = PreparedDecompilation::prepare(
            0x1000,
            "return example;\n".into(),
            Vec::new(),
            SemanticInfo::default(),
        );
        app.results
            .admit_decompilation(Some(&binding), code, ResultOrigin::Computed, None);
        assert!(draw(|ui| app.function_preview(ui, 0x1000)).contains("return example;"));
        app.results.refresh(0x1000);
        assert!(!draw(|ui| app.function_preview(ui, 0x1000)).contains("example"));
        assert!(app.pending.is_none() && app.queue.is_empty());
    }
}
