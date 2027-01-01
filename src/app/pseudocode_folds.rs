//! Fold complete pseudocode rows after inserting comments. Cached byte
//! ranges, program counters and source line numbers are always unmodified.
use super::*;
use crate::highlight::Fold;
use std::collections::BTreeSet;

type DisplayKey = (u64, [u8; 32]);
const MAX_CLOSED: usize = 1024;
pub(super) const GUTTER: f32 = 18.0;

impl DesktopApp {
    pub(crate) fn can_expand_decompiler(&self) -> bool {
        self.file_job.is_none()
            && self.opening.is_none()
            && self
                .code
                .as_ref()
                .is_some_and(|code| self.pseudocode_folds.any(code))
    }

    pub(crate) fn expand_decompiler(&mut self) {
        if self.can_expand_decompiler()
            && let Some(code) = &self.code
        {
            self.pseudocode_folds.expand_all(code);
            self.code_text_revision = self.code_text_revision.wrapping_add(1);
        }
    }
}

#[derive(Default)]
pub(super) struct Folds {
    closed: BTreeSet<(DisplayKey, usize)>,
    /// Visible row -> uncollapsed row. Empty is the identity mapping.
    visible: Vec<usize>,
    prepared: Option<DisplayKey>,
}

impl Folds {
    pub(super) fn invalidate(&mut self) {
        self.prepared = None;
        self.visible.clear();
    }

    pub(super) fn any(&self, code: &PreparedDecompilation) -> bool {
        let key = code.display_key();
        self.closed
            .range((key, 0)..=(key, usize::MAX))
            .next()
            .is_some()
    }

    pub(super) fn expand_all(&mut self, code: &PreparedDecompilation) {
        let key = code.display_key();
        self.closed.retain(|&(render, _)| render != key);
        self.invalidate();
    }

    pub(super) fn toggle(&mut self, code: &PreparedDecompilation, line: usize) -> bool {
        let key = (code.display_key(), line);
        if !self.closed.remove(&key) {
            if self.closed.len() >= MAX_CLOSED {
                return false;
            }
            self.closed.insert(key);
        }
        self.invalidate();
        true
    }

    /// Reveal an explicit instruction, comment or use by opening all its
    /// containing blocks once. Descendant fold choices elsewhere survive.
    pub(super) fn prepare(
        &mut self,
        code: &PreparedDecompilation,
        rows: &CommentRows,
        reveal: Option<usize>,
    ) -> Option<usize> {
        let key = code.display_key();
        if self.prepared == Some(key) {
            let row = reveal?;
            if self.visible.is_empty() {
                return Some(row);
            }
            if let Ok(index) = self.visible.binary_search(&row) {
                return Some(index);
            }
        }
        self.prepared = Some(key);
        self.visible.clear();
        if !self.any(code) {
            return reveal;
        }
        let mut next = 0;
        for &Fold { first, last } in code.folds() {
            if !self.closed.contains(&(key, first)) {
                continue;
            }
            let hidden = rows.source_rows[first + 1]..rows.source_rows[last];
            if reveal.is_some_and(|row| hidden.contains(&row)) {
                self.closed.remove(&(key, first));
            } else if hidden.start >= next {
                self.visible.extend(next..hidden.start);
                next = hidden.end;
            }
        }
        if next == 0 {
            return reveal;
        }
        self.visible.extend(next..rows.rows.len());
        reveal.and_then(|row| self.visible.binary_search(&row).ok())
    }

    pub(super) fn count(&self, rows: &CommentRows) -> usize {
        if self.visible.is_empty() {
            rows.rows.len()
        } else {
            self.visible.len()
        }
    }

    pub(super) fn visible_row(&self, index: usize) -> Option<usize> {
        if self.visible.is_empty() {
            Some(index)
        } else {
            self.visible.binary_search(&index).ok()
        }
    }

    pub(super) fn row(&self, index: usize) -> usize {
        self.visible.get(index).copied().unwrap_or(index)
    }

    pub(super) fn control(
        &self,
        ui: &mut egui::Ui,
        rect: egui::Rect,
        code: &PreparedDecompilation,
        line: usize,
        toggle: &mut Option<usize>,
    ) -> Option<usize> {
        let index = code
            .folds()
            .binary_search_by_key(&line, |fold| fold.first)
            .ok()?;
        let fold = code.folds()[index];
        let closed = self.closed.contains(&(code.display_key(), line));
        let gutter = rect.with_max_x(rect.left() + GUTTER);
        let response = ui
            .interact(
                gutter,
                ui.scope_id().with(("fold", line)),
                egui::Sense::click(),
            )
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_text(if closed {
                "Expand block"
            } else {
                "Collapse block"
            });
        let color = if response.hovered() {
            theme::TEXT
        } else {
            theme::MUTED
        };
        let mid = gutter.center();
        let offsets = if closed {
            [(-2.5, -4.0), (2.5, 0.0), (-2.5, 4.0)]
        } else {
            [(-4.0, -2.5), (0.0, 2.5), (4.0, -2.5)]
        };
        ui.painter().add(egui::Shape::line(
            offsets.map(|(x, y)| mid + egui::vec2(x, y)).to_vec(),
            egui::Stroke::new(1.5, color),
        ));
        if response.clicked() {
            *toggle = Some(line);
        }
        closed.then_some(fold.last - fold.first - 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(text: &str) -> PreparedDecompilation {
        PreparedDecompilation::prepare(0x1000, text.into(), vec![], SemanticInfo::default())
    }

    #[test]
    fn syntax_controls_folds_and_malformed_or_deep_source_fails_closed() {
        let code =
            source("f() {\n // }\n \"{\\\"\";\n /* }\n { */\n if (ok) {\n   g('}');\n }\n}\n");
        assert_eq!(
            code.folds(),
            &[Fold { first: 0, last: 8 }, Fold { first: 5, last: 7 }]
        );
        for input in [
            "f(){\n {\n value;\n }",
            "f(){\n value;\n}}",
            "if (x) { y(); }",
        ] {
            assert!(source(input).folds().is_empty());
        }
        let hostile = format!("f() {}\n x();\n{}", "{".repeat(129), "}".repeat(129));
        assert!(source(&hostile).folds().is_empty());
    }

    #[test]
    fn decompiler_actions_expand_only_the_current_render_and_recheck_availability() {
        use crate::app::tests::{semantic_app, show_code};
        let mut app = semantic_app();
        let first = "a() {\n  first();\n}";
        let second = "b() {\n  second();\n}";
        show_code(&mut app, first, vec![], SemanticInfo::default());
        assert!(!app.can_expand_decompiler());
        assert!(app.pseudocode_folds.toggle(app.code.as_ref().unwrap(), 0));
        assert!(app.can_expand_decompiler());
        show_code(&mut app, second, vec![], SemanticInfo::default());
        let revision = app.code_text_revision;
        app.expand_decompiler();
        assert_eq!(app.code_text_revision, revision);
        show_code(&mut app, first, vec![], SemanticInfo::default());
        assert!(app.can_expand_decompiler());
        app.expand_decompiler();
        assert!(!app.can_expand_decompiler());
        assert!(!app.decompiler_evidence_open());
        app.toggle_decompiler_evidence();
        assert!(app.decompiler_evidence_open());
        app.toggle_decompiler_evidence();
        app.info = None;
        assert!(!app.can_toggle_decompiler_evidence());
        app.toggle_decompiler_evidence();
        assert!(!app.decompiler_evidence_open());
    }

    #[test]
    fn rendered_gutter_toggles_and_instruction_navigation_expands_the_mapped_row() {
        use crate::app::tests::{pointer_events, rendered_text, semantic_app, show_code};
        let mut app = semantic_app();
        let text = "f() {\n  work();\n}\n";
        let mapping = CodeMapping {
            start: 8,
            end: 14,
            addresses: vec![0x1004],
        };
        show_code(
            &mut app,
            text,
            vec![mapping.clone()],
            SemanticInfo::default(),
        );
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let draw = |app: &mut DesktopApp, events| {
            let mut output = ctx.run_ui(
                egui::RawInput {
                    events,
                    ..Default::default()
                },
                |ui| app.side_panel(ui),
            );
            output.textures_delta.clear();
            output
        };
        draw(&mut app, vec![]);
        let frame = draw(&mut app, vec![]);
        let opener = frame
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(t) if t.galley.text() == "f() {" => {
                    Some(t.pos + egui::vec2(-GUTTER / 2.0 - 6.0, t.galley.size().y / 2.0))
                }
                _ => None,
            })
            .expect("function shown");
        draw(&mut app, pointer_events(opener));
        let collapsed = rendered_text(&draw(&mut app, vec![]));
        assert!(
            collapsed.iter().any(|t| t.contains("1 hidden")),
            "{collapsed:?}"
        );
        assert!(!collapsed.iter().any(|t| t.contains("work()")));
        assert_eq!(app.decompiled(), text);
        app.select_instruction(0x1004);
        let revealed = rendered_text(&draw(&mut app, vec![]));
        assert!(revealed.iter().any(|t| t.contains("work()")));
        assert_eq!(app.semantic.mappings.as_ref(), &[mapping]);
        assert!(app.pending_code_scroll.is_none());
    }

    #[test]
    fn nested_folds_include_comments_reveal_exact_targets_and_keep_other_blocks() {
        let code = source("f() {\n if (x) {\n   g();\n } else {\n   h();\n }\n}\n");
        let rows = CommentRows::new(
            Some(0x1000),
            code.lines(),
            &[CodeMapping {
                start: code.text().find("g()").unwrap(),
                end: code.text().find("g()").unwrap() + 1,
                addresses: vec![0x1004],
            }],
            std::iter::empty(),
            &BTreeMap::from([(
                0x1004,
                Annotation {
                    pre_comment: "mapped".into(),
                    ..Default::default()
                },
            )]),
        );
        let mut folds = Folds::default();
        for line in [0, 1, 3] {
            assert!(folds.toggle(&code, line));
        }
        folds.prepare(&code, &rows, None);
        assert_eq!(folds.count(&rows), 2);
        let comment = rows.comment_rows[&0x1004];
        let target = folds.prepare(&code, &rows, Some(comment)).unwrap();
        assert_eq!(folds.row(target), comment);
        assert_eq!(folds.count(&rows), 7);
        assert_eq!(folds.closed.len(), 1);
        let other = source("other() {\n y;\n}\n");
        assert!(!folds.any(&other));
        folds.expand_all(&code);
        assert_eq!(folds.count(&rows), rows.rows.len());
    }
}
