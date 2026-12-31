//! A use belongs to one verified symbol in the current render. The machine
//! selection is separate: declarations can be useful even with no source PC.
use super::*;
use std::ops::Range;

/// The inputs are ordered by byte, so even a long row with many uses
/// requires at most one scan to locate its clipped suffix.
fn visible_marks(code: &PreparedDecompilation) -> impl FnMut(usize) -> bool + '_ {
    let mut end = 0;
    let mut shown = 0;
    move |byte| {
        if byte >= end {
            let row = code.lines().partition_point(|&(_, last)| last <= byte);
            let Some(&(start, last)) = code.lines().get(row) else {
                return false;
            };
            end = last;
            shown = start + decompiler_line_len(&code.text()[start..last]);
        }
        byte < shown
    }
}

#[derive(Default)]
pub(super) struct Uses {
    pub(super) ranges: Vec<Range<usize>>,
    current: Option<usize>,
    mapping_notice: Option<String>,
}

impl Uses {
    pub(super) fn current(&self) -> Option<Range<usize>> {
        self.ranges.get(self.current?).cloned()
    }
}

impl DesktopApp {
    // A declaration can have no PC while the next use has several. Only
    // retire the old selection's own message, never a newer worker status.
    pub(super) fn clear_variable_uses(&mut self) {
        let previous = std::mem::take(&mut self.variable_uses);
        if previous
            .mapping_notice
            .is_some_and(|message| message == self.status)
        {
            self.status = "Ready".into();
        }
    }

    pub(super) fn report_mapping_notice(&mut self, message: String) {
        self.status.clone_from(&message);
        self.variable_uses.mapping_notice = Some(message);
    }

    pub(super) fn visible_local_byte(&self, local: usize) -> Option<usize> {
        let code = self.code.as_deref()?;
        let mut visible = visible_marks(code);
        code.semantics().tokens.iter().find_map(|token| {
            (token.kind == TokenKind::Local { local: Some(local) } && visible(token.start))
                .then_some(token.start)
        })
    }

    pub(super) fn update_variable_uses(&mut self, clicked: Option<usize>) {
        self.clear_variable_uses();
        let Some(code) = self.code.as_ref() else {
            return;
        };
        let uses = &mut self.variable_uses;
        let mut visible = visible_marks(code);
        if let Some(index) = self.selected_local {
            uses.ranges
                .extend(code.semantics().tokens.iter().filter_map(|t| {
                    (t.kind == TokenKind::Local { local: Some(index) } && visible(t.start))
                        .then_some(t.start..t.end)
                }));
        } else if let Some(global) = self.selected_global {
            uses.ranges
                .extend(code.semantics().globals.iter().filter_map(|t| {
                    (t.address == global.address && visible(t.start)).then_some(t.start..t.end)
                }));
        }
        uses.current = clicked.and_then(|byte| {
            let index = uses.ranges.partition_point(|r| r.end <= byte);
            uses.ranges.get(index)?.contains(&byte).then_some(index)
        });
    }

    pub(super) fn step_variable_use(&mut self, forward: bool) {
        let uses = &self.variable_uses;
        let count = uses.ranges.len();
        if count == 0 {
            return;
        }
        let index = if forward {
            uses.current.map_or(0, |n| (n + 1) % count)
        } else {
            (uses.current.unwrap_or(0) + count - 1) % count
        };
        let byte = uses.ranges[index].start;
        self.select_decompiled_byte(byte);
        self.pending_code_scroll =
            Some(code_lines(&self.code).partition_point(|&(_, end)| end <= byte));
    }

    /// Keep the controls inside the existing function title row. Inserting
    /// a row when a variable is selected moves calls between double clicks.
    pub(super) fn variable_use_controls(&self, ui: &mut egui::Ui) -> Option<bool> {
        let count = self.variable_uses.ranges.len();
        if count < 2 {
            return None;
        }
        let mut step = None;
        if ui
            .small_button("‹")
            .on_hover_text("Previous variable occurrence")
            .clicked()
        {
            step = Some(false);
        }
        if ui
            .small_button("›")
            .on_hover_text("Next variable occurrence")
            .clicked()
        {
            step = Some(true);
        }
        let position = self.variable_uses.current.map_or_else(
            || format!("{count} uses"),
            |index| format!("{} / {count} uses", index + 1),
        );
        if ui.available_width() > 150.0 {
            ui.weak(position)
                .on_hover_text("Verified occurrences, including declarations and folded lines. Clipped suffixes are skipped.");
        }
        step
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::tests::{semantic_app, show_code};
    use crate::semantic::{GlobalToken, LocalStorage, LocalVariable, SemanticToken};

    #[test]
    fn uses_follow_identity_across_duplicate_names_and_unmapped_declarations() {
        let text = "int x;\nx = x + x;\n// x\nx();";
        let mut app = semantic_app();
        let locals = [4, 8].map(|offset| LocalVariable {
            identity: LocalIdentity {
                function: 0x1000,
                engine: crate::semantic::LOCAL_FINGERPRINT.into(),
                storage: LocalStorage::Register,
                offset,
                size: 4,
                verification: "a".repeat(64),
            },
            name: "x".into(),
            signature_parameter: None,
        });
        let info = SemanticInfo {
            locals: locals.into(),
            tokens: [(4, Some(0)), (7, Some(0)), (11, Some(1)), (15, None)]
                .map(|(start, local)| SemanticToken {
                    start,
                    end: start + 1,
                    kind: TokenKind::Local { local },
                })
                .into(),
            ..Default::default()
        };
        info.validate(text, 0x1000, &app.info.as_ref().unwrap().sections)
            .unwrap();
        show_code(
            &mut app,
            text,
            vec![CodeMapping {
                start: 7,
                end: 17,
                addresses: vec![0x1004, 0x1008],
            }],
            info,
        );
        app.select_decompiled_byte(4);
        assert_eq!(app.variable_uses.ranges, [4..5, 7..8]);
        assert!(app.semantic.addresses.is_empty());
        assert!(app.status.contains("no machine instruction mapping"));
        app.step_variable_use(false);
        assert_eq!(app.selected, Some(0x1004));
        assert_eq!(app.status, "Ready");
        assert_eq!(app.semantic.addresses.len(), 2);
        assert_eq!(app.pending_listing_scroll, Some(1));
        assert_eq!(app.pending_code_scroll, Some(1));
        app.step_variable_use(true);
        assert!(app.semantic.addresses.is_empty());
        assert!(app.status.contains("no machine instruction mapping"));
        assert_eq!(app.pending_code_scroll, Some(0));
        app.select_decompiled_byte(15);
        assert!(app.variable_uses.ranges.is_empty());
        app.select_decompiled_byte(7);
        app.select_instruction(0x1004);
        assert!(app.variable_uses.ranges.is_empty());
        app.select_decompiled_byte(4);
        app.clear_decompilation();
        assert!(app.variable_uses.ranges.is_empty() && app.selected_local.is_none());
        assert_eq!(app.status, "Ready");
    }

    #[test]
    fn mapping_notices_expire_without_erasing_a_newer_worker_status() {
        let mut app = semantic_app();
        let mappings = vec![
            CodeMapping {
                start: 0,
                end: 3,
                addresses: vec![0x1010],
            },
            CodeMapping {
                start: 4,
                end: 6,
                addresses: vec![0x1004],
            },
        ];
        show_code(&mut app, "out ok;", mappings, SemanticInfo::default());
        app.select_decompiled_byte(0);
        assert!(app.status.contains("outside the current bounded CFG"));
        app.select_decompiled_byte(4);
        assert_eq!(app.status, "Ready");
        app.select_decompiled_byte(6);
        app.status = "Worker stopped".into();
        app.select_decompiled_byte(4);
        assert_eq!(app.status, "Worker stopped");
        app.select_decompiled_byte(6);
        app.select_instruction(0x1004);
        assert_eq!(app.status, "Ready");
    }

    #[test]
    fn deselecting_a_variable_does_not_move_the_call_between_double_clicks() {
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let mut app = semantic_app();
        let text = "x = x + next();";
        let info = SemanticInfo {
            locals: vec![LocalVariable {
                identity: LocalIdentity {
                    function: 0x1000,
                    engine: crate::semantic::LOCAL_FINGERPRINT.into(),
                    storage: LocalStorage::Register,
                    offset: 4,
                    size: 4,
                    verification: "a".repeat(64),
                },
                name: "x".into(),
                signature_parameter: None,
            }],
            tokens: vec![
                SemanticToken {
                    start: 0,
                    end: 1,
                    kind: TokenKind::Local { local: Some(0) },
                },
                SemanticToken {
                    start: 4,
                    end: 5,
                    kind: TokenKind::Local { local: Some(0) },
                },
                SemanticToken {
                    start: 8,
                    end: 12,
                    kind: TokenKind::Call { target: 0x1040 },
                },
            ],
            ..Default::default()
        };
        show_code(&mut app, text, vec![], info);
        app.select_decompiled_byte(0);
        let mut output = ctx.run_ui(Default::default(), |ui| app.side_panel(ui));
        output.textures_delta.clear();
        let point = output
            .shapes
            .iter()
            .find_map(|s| {
                let egui::epaint::Shape::Text(t) = &s.shape else {
                    return None;
                };
                (t.galley.text() == text).then(|| {
                    t.pos
                        + t.galley
                            .pos_from_cursor(egui::text::CCursor::new(10))
                            .center()
                            .to_vec2()
                })
            })
            .unwrap();
        for time in [1.0, 1.15] {
            let mut output = ctx.run_ui(
                egui::RawInput {
                    time: Some(time),
                    events: crate::app::tests::pointer_events(point),
                    ..Default::default()
                },
                |ui| app.side_panel(ui),
            );
            output.textures_delta.clear();
        }
        assert_eq!(app.selected, Some(0x1040));
        assert!(app.variable_uses.ranges.is_empty());
        assert_eq!(app.history.len(), 2);
    }

    #[test]
    fn occurrence_navigation_skips_hidden_suffixes_and_counts_characters_not_bytes() {
        let mut app = semantic_app();
        let prefix = "é".repeat(1999);
        let text = format!("{prefix}a a a\na");
        let first = prefix.len();
        let last = text.len() - 1;
        let info = SemanticInfo {
            globals: [first, first + 2, first + 4, last]
                .map(|start| GlobalToken {
                    start,
                    end: start + 1,
                    address: 0x2000,
                })
                .into(),
            ..Default::default()
        };
        show_code(&mut app, &text, vec![], info);
        app.select_decompiled_byte(first);
        assert_eq!(app.variable_uses.ranges, [first..first + 1, last..last + 1]);
        app.step_variable_use(true);
        assert_eq!(app.pending_code_scroll, Some(1));
        app.step_variable_use(false);
        assert_eq!(app.variable_uses.current(), Some(first..first + 1));
    }

    #[test]
    fn global_uses_are_address_bound_and_expire_on_replacement() {
        let mut app = semantic_app();
        let info = SemanticInfo {
            globals: [(0, 0x2000), (4, 0x2008), (8, 0x2000)]
                .map(|(start, address)| GlobalToken {
                    start,
                    end: start + 1,
                    address,
                })
                .into(),
            ..Default::default()
        };
        show_code(&mut app, "a + a + b", vec![], info);
        app.select_decompiled_byte(0);
        assert_eq!(app.variable_uses.ranges, [0..1, 8..9]);
        let code = app.code.clone().unwrap();
        app.adopt_decompilation(code, ResultOrigin::Saved);
        assert!(app.variable_uses.ranges.is_empty() && app.selected_global.is_none());
    }
}
