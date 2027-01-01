//! Session-only integer formats. The stored render and every semantic,
//! mapping and selection offset stay in the engine's original UTF-8 text.
use super::*;
use crate::semantic::IntegerToken;
use egui::text::LayoutJob;
use std::ops::Range;

const MAX_FORMATS: usize = 1024;
const MAX_PER_RENDER: usize = 64;
type Key = ((u64, [u8; 32]), IntegerToken);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Format {
    Hex,
    Unsigned,
    Signed,
    Binary,
    Octal,
    Character,
}

impl Format {
    pub(super) const CHOICES: [(Self, &'static str); 6] = [
        (Self::Hex, "Hexadecimal"),
        (Self::Unsigned, "Unsigned decimal"),
        (Self::Signed, "Signed decimal"),
        (Self::Binary, "Binary"),
        (Self::Octal, "Octal"),
        (Self::Character, "Character"),
    ];

    pub(super) fn render(self, token: IntegerToken) -> Option<String> {
        let n = token.value;
        Some(match self {
            Self::Hex => format!("0x{n:x}"),
            Self::Unsigned => n.to_string(),
            Self::Signed if token.signed() < 0 => format!("({})", token.signed()),
            Self::Signed => token.signed().to_string(),
            Self::Binary => format!("0b{n:b}"),
            Self::Octal if n == 0 => "0".into(),
            Self::Octal => format!("0{n:o}"),
            Self::Character => {
                let byte = u8::try_from(n).ok()?;
                let escaped = match byte {
                    0 => "\\0".into(),
                    b'\n' => "\\n".into(),
                    b'\r' => "\\r".into(),
                    b'\t' => "\\t".into(),
                    b'\'' => "\\'".into(),
                    b'\\' => "\\\\".into(),
                    b' '..=b'~' => char::from(byte).to_string(),
                    _ => format!("\\x{byte:02x}"),
                };
                format!("'{escaped}'")
            }
        })
    }
}

#[derive(Clone, Copy)]
pub(super) struct Change {
    key: Key,
    before: Option<Format>,
}

#[derive(Default)]
pub(super) struct Formats(BTreeMap<Key, Format>);

/// A displayed replacement maps as one unit to its source token. Unchanged
/// words after the replacement still hit their exact original source byte.
#[derive(Default)]
pub(super) struct Projection {
    spans: Vec<(Range<usize>, Range<usize>)>,
}

impl Projection {
    pub(super) fn source(&self, offset: usize) -> usize {
        let next = self.spans.partition_point(|(shown, _)| shown.end <= offset);
        if let Some((shown, source)) = self.spans.get(next)
            && shown.contains(&offset)
        {
            return source.start;
        }
        if next == 0 {
            offset
        } else {
            let (shown, source) = &self.spans[next - 1];
            source.end + (offset - shown.end)
        }
    }
}

pub(super) fn integer(code: &PreparedDecompilation, byte: usize) -> Option<IntegerToken> {
    let token = mapped_integer(code, byte)?;
    let line = code.lines().partition_point(|&(_, end)| end <= byte);
    let &(start, end) = code.lines().get(line)?;
    // Partial tokens at the painter's ellipsis cannot be replaced in
    // the layout. Never offer an edit that only appears in Copy.
    (token.end <= start + decompiler_line_len(&code.text()[start..end])).then_some(token)
}

fn mapped_integer(code: &PreparedDecompilation, byte: usize) -> Option<IntegerToken> {
    let token = code.semantics().integer_at(byte)?;
    let index = code.mappings().partition_point(|m| m.end <= token.start);
    if let Some(m) = code.mappings().get(index)
        && m.start < token.end
        && (m.start > token.start || m.end < token.end)
    {
        // A replacement must not bridge a mapping boundary.
        return None;
    }
    Some(token)
}

impl Formats {
    fn range<'a>(
        &'a self,
        code: &'a PreparedDecompilation,
        span: Range<usize>,
    ) -> impl Iterator<Item = (IntegerToken, Format)> + 'a {
        let key = code.display_key();
        let low = IntegerToken {
            start: span.start,
            end: 0,
            value: 0,
            bytes: 0,
        };
        self.0
            .range((key, low)..)
            .take_while(move |((render, token), _)| *render == key && token.start < span.end)
            .filter_map(move |((_, token), format)| {
                // The key already fixes the complete source text and thus
                // its clipping. Recheck marks and mappings after a rebind.
                (token.end <= span.end && mapped_integer(code, token.start) == Some(*token))
                    .then_some((*token, *format))
            })
    }

    pub(super) fn replacement(
        &self,
        code: &PreparedDecompilation,
        token: IntegerToken,
    ) -> Option<String> {
        self.0.get(&(code.display_key(), token))?.render(token)
    }

    /// A signature upgrade can preserve the raw text but lose a literal's
    /// verified mark or introduce a mapping boundary inside that literal.
    pub(super) fn same_edits(
        &self,
        old: &PreparedDecompilation,
        new: &PreparedDecompilation,
    ) -> bool {
        self.0.is_empty()
            || self
                .range(old, 0..old.text().len())
                .eq(self.range(new, 0..new.text().len()))
    }

    fn update(&mut self, key: Key, format: Option<Format>) -> Change {
        let before = if let Some(new) = format {
            self.0.insert(key, new)
        } else {
            self.0.remove(&key)
        };
        Change { key, before }
    }

    pub(super) fn restore(&mut self, change: Change) -> Change {
        self.update(change.key, change.before)
    }

    pub(super) fn copy(&self, code: &PreparedDecompilation, range: Range<usize>) -> String {
        let mut text = String::with_capacity(range.len());
        let mut start = range.start;
        for (token, format) in self.range(code, range.clone()) {
            if let Some(replacement) = format.render(token) {
                text.push_str(&code.text()[start..token.start]);
                text.push_str(&replacement);
                start = token.end;
            }
        }
        text.push_str(&code.text()[start..range.end]);
        text
    }

    pub(super) fn extra_width(&self, code: &PreparedDecompilation) -> usize {
        let mut previous = None;
        let mut width = 0;
        let mut widest = 0;
        for (token, format) in self.range(code, 0..code.text().len()) {
            let line = code.lines().partition_point(|&(_, end)| end <= token.start);
            if previous != Some(line) {
                previous = Some(line);
                width = 0;
            }
            if let Some(text) = format.render(token) {
                width += text.len().saturating_sub(token.end - token.start);
                widest = widest.max(width);
            }
        }
        widest
    }

    pub(super) fn layout(
        &self,
        code: &PreparedDecompilation,
        start: usize,
        job: &mut LayoutJob,
    ) -> Projection {
        let mut projection = Projection::default();
        if self.0.is_empty() {
            return projection;
        }
        let mut edits = self.range(code, start..start + job.text.len()).peekable();
        if edits.peek().is_none() {
            return projection;
        }
        let mut shown = LayoutJob {
            keep_trailing_whitespace: true,
            ..Default::default()
        };
        let copy = |out: &mut LayoutJob, span: Range<usize>| {
            let first = job
                .sections
                .partition_point(|s| s.byte_range.end.0 <= span.start);
            for section in job.sections[first..]
                .iter()
                .take_while(|s| s.byte_range.start.0 < span.end)
            {
                let a = section.byte_range.start.0.max(span.start);
                let b = section.byte_range.end.0.min(span.end);
                if a < b {
                    out.append(&job.text[a..b], 0.0, section.format.clone());
                }
            }
        };
        let mut cursor = 0;
        for (token, format) in edits {
            let source = token.start - start..token.end - start;
            let index = job
                .sections
                .partition_point(|s| s.byte_range.end.0 <= source.start);
            let Some(section) = job.sections.get(index) else {
                continue;
            };
            let Some(text) = format.render(token) else {
                continue;
            };
            copy(&mut shown, cursor..source.start);
            let offset = shown.text.len();
            let mut style = section.format.clone();
            style.color = theme::SYNTAX_CONSTANT;
            shown.append(&text, 0.0, style);
            cursor = source.end;
            projection.spans.push((offset..shown.text.len(), source));
        }
        copy(&mut shown, cursor..job.text.len());
        *job = shown;
        projection
    }
}

impl DesktopApp {
    pub(super) fn set_integer_format(&mut self, byte: usize, format: Option<Format>) {
        let Some(code) = self.code.as_deref() else {
            return;
        };
        let Some(token) = integer(code, byte) else {
            return;
        };
        if self.file_job.is_some() || self.signature_change.is_some() {
            return;
        }
        let previous = self.integer_formats.replacement(code, token);
        let original = &code.text()[token.start..token.end];
        let format = match format {
            Some(choice) => {
                let Some(value) = choice.render(token) else {
                    return;
                };
                if value == previous.as_deref().unwrap_or(original) {
                    return;
                }
                // Choosing the original spelling releases the session slot.
                (value != original).then_some(choice)
            }
            None if previous.is_some() => None,
            None => return,
        };
        let key = (code.display_key(), token);
        if previous.is_none()
            && (self.integer_formats.0.len() >= MAX_FORMATS
                || self
                    .integer_formats
                    .0
                    .keys()
                    .filter(|(render, _)| *render == key.0)
                    .count()
                    >= MAX_PER_RENDER)
        {
            self.status =
                "Format limit reached. Restore a constant's original display first.".into();
            return;
        }
        let change = self.integer_formats.update(key, format);
        self.record_edit(Edit {
            address: code.address(),
            integer: Some(change),
            ..Default::default()
        });
        self.integer_format_changed();
    }

    pub(super) fn integer_format_changed(&mut self) {
        self.comment_rows_key = None;
        self.code_text_revision = self.code_text_revision.wrapping_add(1);
        self.status = "Constant display updated for this session".into();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::tests::{semantic_app, show_code};
    use crate::semantic::SemanticToken;

    #[test]
    fn replacement_hits_original_byte_ranges_and_leaves_machine_selection_and_history_intact() {
        let text = "é = 65 + 65 + next();";
        let first = text.find("65").unwrap();
        let second = text.rfind("65").unwrap();
        let call = text.find("next").unwrap();
        let info = SemanticInfo {
            tokens: vec![SemanticToken {
                start: call,
                end: call + 4,
                kind: TokenKind::Call { target: 0x1040 },
            }],
            integers: [first, second]
                .map(|start| IntegerToken {
                    start,
                    end: start + 2,
                    value: 65,
                    bytes: 4,
                })
                .into(),
            ..Default::default()
        };
        let mut app = semantic_app();
        let mappings = vec![CodeMapping {
            start: second,
            end: call + 4,
            addresses: vec![0x1004],
        }];
        show_code(&mut app, text, mappings.clone(), info.clone());
        app.select_instruction(0x1004);
        let before = (app.revision, app.result_revision, app.history.clone());
        app.set_integer_format(first, Some(Format::Character));
        app.set_integer_format(second + 1, Some(Format::Binary));
        let code = app.code.clone().unwrap();
        let mut job =
            code.highlighted()
                .selected_line_job(text, 0..text.len(), 13.0, &app.semantic.ranges);
        let projection = app.integer_formats.layout(&code, 0, &mut job);
        assert_eq!(job.text, "é = 'A' + 0b1000001 + next();");
        assert_eq!(app.integer_formats.copy(&code, 0..text.len()), job.text);
        assert_eq!(app.decompiled(), text);
        assert_eq!(app.semantic.mappings.as_ref(), mappings);
        let changed = job.text.find("0b").unwrap();
        assert_eq!(projection.source(changed + 7), second);
        assert_eq!(
            app.semantic.addresses_at(projection.source(changed + 7)),
            [0x1004]
        );
        let call_byte = projection.source(job.text.find("next").unwrap() + 2);
        assert_eq!(app.decompiler_call_target(call_byte), Some(0x1040));
        let color = job
            .sections
            .iter()
            .find(|s| s.byte_range.start.0 == changed)
            .unwrap();
        assert_eq!(color.format.background, theme::CURRENT_LINE);
        assert_eq!(color.format.color, theme::SYNTAX_CONSTANT);
        let ctx = egui::Context::default();
        app.undo(&ctx);
        assert_eq!(
            app.integer_formats.copy(&code, 0..text.len()),
            "é = 'A' + 65 + next();"
        );
        assert_eq!(
            before,
            (app.revision, app.result_revision, app.history.clone())
        );
        assert_eq!(app.history_label(true), "Redo constant display");
        app.redo(&ctx);
        assert_eq!(app.integer_formats.copy(&code, 0..text.len()), job.text);
        assert_eq!(
            before,
            (app.revision, app.result_revision, app.history.clone())
        );
        app.undo(&ctx);
        app.edit_annotation(
            code.address(),
            crate::session::Annotation {
                comment: "Source label".into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!app.can_redo_edit());
        assert_eq!(app.history_label(false), "Undo annotation");
        app.undo(&ctx);
        assert_eq!(app.history_label(false), "Undo constant display");
        assert_eq!(
            app.integer_formats.copy(&code, 0..text.len()),
            "é = 'A' + 65 + next();"
        );
        // Reuse requires both the exact text and the same verified source mark.
        show_code(&mut app, text, vec![], SemanticInfo::default());
        assert_eq!(
            app.integer_formats
                .copy(app.code.as_ref().unwrap(), 0..text.len()),
            text
        );
        let changed = text.replace("next", "other");
        show_code(&mut app, &changed, mappings, info);
        assert_eq!(
            app.integer_formats
                .copy(app.code.as_ref().unwrap(), 0..changed.len()),
            changed
        );
        app.clear_views();
        assert_eq!(app.integer_formats.copy(&code, 0..text.len()), text);
    }

    #[test]
    fn only_visible_spelling_changes_use_an_undo_step_and_a_format_slot() {
        for chars in [1998, 1999] {
            let mut app = semantic_app();
            let mut text = "é".repeat(chars - 1);
            text.push(' ');
            let start = text.len();
            text.push_str("65");
            let token = IntegerToken {
                start,
                end: text.len(),
                value: 65,
                bytes: 4,
            };
            let info = SemanticInfo {
                integers: vec![token],
                ..Default::default()
            };
            show_code(&mut app, &text, vec![], info);
            app.set_integer_format(start, Some(Format::Signed));
            app.set_integer_format(start, Some(Format::Unsigned));
            assert!(app.undo.is_empty());
            app.set_integer_format(start, Some(Format::Character));
            let code = app.code.clone().unwrap();
            let visible = chars == 1998;
            assert_eq!(app.undo.len(), usize::from(visible));
            assert_eq!(
                app.integer_formats.copy(&code, start..text.len()),
                if visible { "'A'" } else { "65" }
            );
            app.set_integer_format(start, Some(Format::Unsigned));
            assert!(app.integer_formats.replacement(&code, token).is_none());
            assert_eq!(app.integer_formats.copy(&code, 0..text.len()), text);
            if visible {
                app.undo(&egui::Context::default());
                assert_eq!(app.integer_formats.copy(&code, start..text.len()), "'A'");
            }
        }
    }

    #[test]
    fn conversion_is_width_aware_and_cannot_bridge_an_address_boundary() {
        let mut token = IntegerToken {
            start: 0,
            end: 4,
            value: 255,
            bytes: 1,
        };
        assert_eq!(Format::Signed.render(token).unwrap(), "(-1)");
        assert_eq!(Format::Character.render(token).unwrap(), "'\\xff'");
        token.bytes = 4;
        assert_eq!(Format::Signed.render(token).unwrap(), "255");
        assert_eq!(Format::Octal.render(token).unwrap(), "0377");
        assert_eq!(
            Format::Character.render(IntegerToken {
                value: 256,
                ..token
            }),
            None
        );
        let code = PreparedDecompilation::prepare(
            0x1000,
            "0xff".into(),
            vec![CodeMapping {
                start: 1,
                end: 4,
                addresses: vec![0x1000],
            }],
            SemanticInfo {
                integers: vec![token],
                ..Default::default()
            },
        );
        assert!(integer(&code, 0).is_none());
    }
}
