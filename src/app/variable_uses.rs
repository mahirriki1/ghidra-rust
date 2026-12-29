//! A use belongs to one verified symbol in the current render. The machine
//! selection is separate: declarations can be useful even with no source PC.
use super::*;
use std::ops::Range;

#[derive(Default)]
pub(super) struct Uses {
    pub(super) ranges: Vec<Range<usize>>,
    current: Option<usize>,
}

impl DesktopApp {
    pub(super) fn update_variable_uses(&mut self, clicked: Option<usize>) {
        let mut uses = Uses::default();
        let Some(code) = self.code.as_ref() else {
            self.variable_uses = uses;
            return;
        };
        let end = code.lines().last().map_or(0, |line| line.1);
        if let Some(index) = self.selected_local {
            uses.ranges
                .extend(code.semantics().tokens.iter().filter_map(|t| {
                    (t.end <= end && t.kind == TokenKind::Local { local: Some(index) })
                        .then_some(t.start..t.end)
                }));
        } else if let Some(global) = self.selected_global {
            uses.ranges
                .extend(code.semantics().globals.iter().filter_map(|t| {
                    (t.end <= end && t.address == global.address).then_some(t.start..t.end)
                }));
        }
        uses.current = clicked.and_then(|byte| {
            let index = uses.ranges.partition_point(|r| r.end <= byte);
            uses.ranges.get(index)?.contains(&byte).then_some(index)
        });
        self.variable_uses = uses;
    }

    fn step_variable_use(&mut self, forward: bool) {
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

    pub(super) fn show_variable_uses(&mut self, ui: &mut egui::Ui) {
        let count = self.variable_uses.ranges.len();
        if count < 2 {
            return;
        }
        ui.horizontal(|ui| {
            if ui
                .small_button("‹")
                .on_hover_text("Previous variable occurrence")
                .clicked()
            {
                self.step_variable_use(false);
            }
            if ui
                .small_button("›")
                .on_hover_text("Next variable occurrence")
                .clicked()
            {
                self.step_variable_use(true);
            }
            let position = self.variable_uses.current.map_or_else(
                || format!("{count} uses"),
                |index| format!("{} / {count} uses", index + 1),
            );
            ui.weak(position)
                .on_hover_text("Verified occurrences in this pseudocode, including declarations");
        });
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
        app.step_variable_use(false);
        assert_eq!(app.selected, Some(0x1004));
        assert_eq!(app.semantic.addresses.len(), 2);
        assert_eq!(app.pending_listing_scroll, Some(1));
        assert_eq!(app.pending_code_scroll, Some(1));
        app.step_variable_use(true);
        assert!(app.semantic.addresses.is_empty());
        assert_eq!(app.pending_code_scroll, Some(0));
        app.select_decompiled_byte(15);
        assert!(app.variable_uses.ranges.is_empty());
        app.select_decompiled_byte(7);
        app.select_instruction(0x1004);
        assert!(app.variable_uses.ranges.is_empty());
        app.select_decompiled_byte(4);
        app.clear_decompilation();
        assert!(app.variable_uses.ranges.is_empty() && app.selected_local.is_none());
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
