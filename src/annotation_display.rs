//! Presentation-only annotation rows. Source bytes and semantic ranges stay intact.
use std::collections::BTreeMap;

use crate::model::{CodeMapping, Instruction};
use crate::session::{Annotation, CommentKind};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CodeRow {
    Source(usize),
    Comment(u64),
    Note(u64, CommentKind),
    UnmappedHeading,
}

/// Fixed-pixel markers stay separate from syntax and the live PC strip.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Marker {
    pub color: Option<[u8; 3]>,
    pub bookmark: bool,
    pub note: bool,
}

impl Marker {
    pub fn at(note: Option<&Annotation>, function_color: Option<[u8; 3]>) -> Self {
        Self {
            color: note.and_then(|n| n.marks.address_color).or(function_color),
            bookmark: note.is_some_and(|n| n.marks.bookmark.is_some()),
            note: note.is_some_and(Annotation::has_comment),
        }
    }

    pub fn paint(self, painter: &eframe::egui::Painter, rect: eframe::egui::Rect) {
        use eframe::egui::{Color32, vec2};
        if let Some([r, g, b]) = self.color {
            painter.rect_filled(
                rect.with_min_x(rect.right() - 5.).shrink2(vec2(0., 1.)),
                1.,
                Color32::from_rgb(r, g, b),
            );
        }
        if self.note {
            painter.circle_filled(
                rect.right_center() - vec2(20., 0.),
                3.,
                Color32::from_rgb(240, 136, 62),
            );
        }
        if self.bookmark {
            painter.circle_filled(rect.right_center() - vec2(11., 0.), 3.5, Color32::GOLD);
        }
    }
}

/// A statement can contain several annotated instructions. Keep the gutter
/// bounded without conflating an address color with a semantic selection.
#[derive(Default)]
pub(crate) struct LineMarks {
    pub colors: Vec<[u8; 3]>,
    pub bookmark: bool,
    pub note: bool,
}

/// Keep only the extra rows. The program's instruction indices stay stable
/// in history, selection, folds and keyboard commands. Row translation is a
/// binary search over notes, even for very large functions.
#[derive(Default)]
pub(crate) struct ListingNotes(Vec<ListingNote>);

struct ListingNote {
    row: usize,
    instruction: usize,
    kind: CommentKind,
}

impl ListingNotes {
    fn insert(&mut self, index: usize, note: &Annotation) {
        for kind in [CommentKind::Plate, CommentKind::Pre, CommentKind::Post] {
            if !kind.field(note).is_empty() {
                self.0.push(ListingNote {
                    row: index + self.0.len() + usize::from(kind == CommentKind::Post),
                    instruction: index,
                    kind,
                });
            }
        }
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn instruction_row(&self, index: usize) -> usize {
        index
            + self.0.partition_point(|note| {
                note.instruction < index
                    || note.instruction == index && note.kind != CommentKind::Post
            })
    }

    pub fn page(&self, index: usize, count: usize, down: bool, page: usize) -> usize {
        let start = self.instruction_row(index);
        let target = if down {
            start
                .saturating_add(page)
                .min((count + self.len()).saturating_sub(1))
        } else {
            start.saturating_sub(page)
        };
        let (next, _) = self.at(target);
        // A page containing only notes of the current instruction must
        // still advance to the next instruction if there is one.
        if down {
            next.max(index + 1).min(count.saturating_sub(1))
        } else {
            next.min(index.saturating_sub(1))
        }
    }

    pub fn at(&self, row: usize) -> (usize, Option<CommentKind>) {
        let count = self.0.partition_point(|note| note.row < row);
        if let Some(note) = self.0.get(count).filter(|note| note.row == row) {
            (note.instruction, Some(note.kind))
        } else {
            (row - count, None)
        }
    }
}

#[derive(Default)]
pub(crate) struct CommentRows {
    pub rows: Vec<CodeRow>,
    pub listing: ListingNotes,
    /// Raw source line -> first rendered row (including its comments), for
    /// one-shot counterpart scrolling.
    pub source_rows: Vec<usize>,
    pub comment_rows: BTreeMap<u64, usize>,
    pub inline: BTreeMap<usize, u64>,
    pub marks: BTreeMap<usize, LineMarks>,
    /// Every mapped PC -> raw line of its first print mark (`lines.len()` when
    /// beyond the displayed source). Display-only; a comment for the PC renders
    /// above that line.
    first_lines: BTreeMap<u64, usize>,
}

impl CommentRows {
    pub fn new<'a>(
        entry: Option<u64>,
        lines: &[(usize, usize)],
        mappings: &[CodeMapping],
        listing: impl IntoIterator<Item = &'a Instruction>,
        annotations: &BTreeMap<u64, Annotation>,
    ) -> Self {
        let has_comment = |address: &u64| {
            annotations
                .get(address)
                .is_some_and(Annotation::has_comment)
        };
        // Each mapping reference is visited once. A repeated PC uses its first
        // genuine print mark; several PCs sharing a statement retain every note.
        let mut first_lines = BTreeMap::new();
        for mapping in mappings {
            let line = lines.partition_point(|(_, end)| *end <= mapping.start);
            for address in &mapping.addresses {
                first_lines.entry(*address).or_insert(line);
            }
        }
        let mut anchors: BTreeMap<u64, usize> = first_lines
            .iter()
            .filter(|(address, _)| has_comment(address))
            .map(|(&address, &line)| (address, line))
            .collect();
        if let Some(entry) = entry.filter(has_comment) {
            // An unmapped function entry's note belongs at its header.
            anchors.entry(entry).or_insert(0);
        }
        let mut result = Self::default();
        for (index, instruction) in listing.into_iter().enumerate() {
            if let Some(note) = annotations
                .get(&instruction.address)
                .filter(|note| note.has_comment())
            {
                anchors.entry(instruction.address).or_insert(lines.len());
                result.listing.insert(index, note);
            }
        }
        let mut by_line = BTreeMap::<usize, Vec<u64>>::new();
        for (&pc, &line) in &first_lines {
            let Some(note) = annotations.get(&pc) else {
                continue;
            };
            if line >= lines.len()
                || (!note.has_comment()
                    && note.marks.address_color.is_none()
                    && note.marks.bookmark.is_none())
            {
                continue;
            }
            let marks = result.marks.entry(line).or_default();
            marks.bookmark |= note.marks.bookmark.is_some();
            marks.note |= note.has_comment();
            if let Some(color) = note.marks.address_color
                && marks.colors.len() < 3
                && !marks.colors.contains(&color)
            {
                marks.colors.push(color);
            }
        }
        for (address, line) in anchors {
            by_line.entry(line).or_default().push(address);
        }
        for line in 0..lines.len() {
            result.source_rows.push(result.rows.len());
            let pcs = by_line.remove(&line).unwrap_or_default();
            for kind in [CommentKind::Plate, CommentKind::Pre] {
                for &pc in &pcs {
                    if !kind.field(&annotations[&pc]).is_empty() {
                        result.rows.push(CodeRow::Note(pc, kind));
                    }
                }
            }
            // The common case stays inline. Preserve all notes on a shared
            // statement in address order without creating an unbounded row.
            let eol = pcs
                .iter()
                .copied()
                .filter(|pc| !annotations[pc].comment.is_empty());
            if let Some(pc) = eol.clone().next()
                && eol.clone().nth(1).is_none()
                && first_lines.contains_key(&pc)
            {
                result.inline.insert(line, pc);
            } else {
                result.rows.extend(eol.map(CodeRow::Comment));
            }
            result.rows.push(CodeRow::Source(line));
            for pc in pcs {
                if !annotations[&pc].post_comment.is_empty() {
                    result.rows.push(CodeRow::Note(pc, CommentKind::Post));
                }
            }
        }
        if !by_line.is_empty() {
            result.rows.push(CodeRow::UnmappedHeading);
            for pc in by_line.into_values().flatten() {
                for kind in [
                    CommentKind::Plate,
                    CommentKind::Pre,
                    CommentKind::EndOfLine,
                    CommentKind::Post,
                ] {
                    if !kind.field(&annotations[&pc]).is_empty() {
                        result.rows.push(if kind == CommentKind::EndOfLine {
                            CodeRow::Comment(pc)
                        } else {
                            CodeRow::Note(pc, kind)
                        });
                    }
                }
            }
        }
        for (row, kind) in result.rows.iter().enumerate() {
            let pc = match kind {
                CodeRow::Comment(pc) | CodeRow::Note(pc, _) => Some(*pc),
                CodeRow::Source(line) => result.inline.get(line).copied(),
                CodeRow::UnmappedHeading => None,
            };
            if let Some(pc) = pc {
                result.comment_rows.entry(pc).or_insert(row);
            }
        }
        result.first_lines = first_lines;
        result
    }

    /// Whether `pc` appears in a genuine mapping of the current pseudocode.
    pub fn first_line(&self, pc: u64) -> Option<usize> {
        self.first_lines.get(&pc).copied()
    }

    pub fn contains_mapped_pc(&self, pc: u64) -> bool {
        self.first_lines.contains_key(&pc)
    }

    /// The machine address whose comment renders above raw source line
    /// `raw_line`: a PC printed on that line whose first print mark is there.
    /// The mapping containing `byte` is preferred, its `primary` first; then
    /// every mapping on the line in source order. The header and listing
    /// fallbacks never make a line a target.
    pub fn target_on_line(
        &self,
        lines: &[(usize, usize)],
        mappings: &[CodeMapping],
        raw_line: usize,
        byte: Option<usize>,
        primary: Option<u64>,
    ) -> Option<u64> {
        let &(start, end) = lines.get(raw_line)?;
        let eligible = |address: &u64| self.first_lines.get(address) == Some(&raw_line);
        let first = mappings.partition_point(|mapping| mapping.end <= start);
        let on_line = mappings[first..]
            .iter()
            .take_while(|mapping| mapping.start < end);
        if let Some(byte) = byte.filter(|byte| (start..end).contains(byte))
            && let Some(hit) = on_line
                .clone()
                .find(|mapping| mapping.start <= byte && byte < mapping.end)
        {
            let found = primary
                .filter(|address| hit.addresses.contains(address) && eligible(address))
                .or_else(|| hit.addresses.iter().copied().find(eligible));
            if found.is_some() {
                return found;
            }
        }
        on_line
            .flat_map(|mapping| mapping.addresses.iter())
            .copied()
            .find(eligible)
    }
}

/// Maps characters that would hide text, reorder it or break a row to a
/// space: controls, line/paragraph separators and invisible format characters
/// (soft hyphen, zero-width and bidi controls, BOM, annotation anchors).
pub(crate) fn display_char(ch: char) -> char {
    if ch.is_control()
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
        )
    {
        ' '
    } else {
        ch
    }
}

/// A bounded single-line preview, rendered literally by egui, never parsed as C
/// or markup. The full value remains available in the annotation editor.
pub(crate) fn preview(text: &str, limit: usize) -> String {
    let mut chars = text.chars();
    let mut result: String = chars.by_ref().take(limit).map(display_char).collect();
    if chars.next().is_some() {
        result.push('…');
    }
    result
}

const HOVER_COMMENT_CHARS: usize = 4000;
const HOVER_COMMENT_LINES: usize = 40;

#[cfg(test)]
thread_local! {
    /// Test probe: the first six characters of each text `hover_text` formats.
    pub(crate) static HOVER_TEXT_CALLS: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// A bounded multi-line hover: keeps line breaks, sanitizes everything else.
pub(crate) fn hover_text(text: &str) -> String {
    #[cfg(test)]
    HOVER_TEXT_CALLS.with(|calls| calls.borrow_mut().push(text.chars().take(6).collect()));
    let mut result = String::new();
    let (mut chars, mut lines) = (0, 1);
    let mut rest = text.chars().peekable();
    while let Some(ch) = rest.next() {
        if chars == HOVER_COMMENT_CHARS {
            result.push('…');
            break;
        }
        if ch == '\r' && rest.peek() == Some(&'\n') {
            continue;
        }
        if matches!(ch, '\n' | '\r') {
            if lines == HOVER_COMMENT_LINES {
                result.push('…');
                break;
            }
            lines += 1;
            result.push('\n');
        } else {
            result.push(display_char(ch));
        }
        chars += 1;
    }
    result
}

/// The Listing hover text of an annotation: its label and each non-empty
/// comment kind, pre comments marked `↑`. `None` when nothing is shown.
pub(crate) fn annotation_hover(note: &Annotation) -> Option<String> {
    let mut parts = Vec::new();
    if !note.label.is_empty() {
        parts.push(preview(&note.label, 80));
    }
    if !note.comment.is_empty() {
        parts.push(format!("; {}", hover_text(&note.comment)));
    }
    if !note.pre_comment.is_empty() {
        parts.push(format!("↑ {}", hover_text(&note.pre_comment)));
    }
    if !note.post_comment.is_empty() {
        parts.push(format!("↓ {}", hover_text(&note.post_comment)));
    }
    if !note.function_note.is_empty() {
        parts.push(format!("Function · {}", hover_text(&note.function_note)));
    }
    if !note.plate_comment.is_empty() {
        parts.push(format!("Plate · {}", hover_text(&note.plate_comment)));
    }
    if !note.marks.is_empty() || note.has_evidence() {
        parts.push(mark_summary(note));
    }
    (!parts.is_empty()).then(|| parts.join("\n"))
}

pub(crate) fn mark_summary(note: &Annotation) -> String {
    let marks = &note.marks;
    let mut parts = Vec::new();
    if let Some(r) = &note.region {
        parts.push(format!(
            "Reviewed region {} · {:#x} bytes · {}",
            r.name, r.length, r.permissions
        ));
    }
    for r in &note.analyst_refs {
        parts.push(format!(
            "Analyst {} → {:#x} · operand {}{}",
            r.kind,
            r.to,
            r.operand,
            if r.primary { " · primary" } else { "" }
        ));
    }
    if let Some(bookmark) = &marks.bookmark {
        parts.push(format!(
            "★ Bookmark · {}  {}",
            bookmark.category,
            preview(&bookmark.text, 160)
        ));
    }
    if !marks.tags.is_empty() {
        parts.push(format!("Tags · {}", marks.tags.join(", ")));
    }
    for (scope, color) in [
        ("Function", marks.function_color),
        ("Address", marks.address_color),
    ] {
        if let Some([r, g, b]) = color {
            parts.push(format!("{scope} #{r:02X}{g:02X}{b:02X}"));
        }
    }
    parts.join("  ")
}

pub(crate) struct BrowserEntry {
    pub address: u64,
    pub label: String,
    pub comment: String,
    pub pre: String,
    post: String,
    plate: String,
    function: String,
    summary: String,
    flags: [bool; 4],
    // The original notes can be several MiB. Keep the text index lazy:
    // normal listing and graph redraws need only the bounded previews.
    search: std::cell::OnceCell<String>,
}

impl BrowserEntry {
    pub fn matches(&self, note: &Annotation, query: &str) -> bool {
        query.is_empty()
            || self
                .search
                .get_or_init(|| {
                    let address = self.address;
                    format!(
                        "{address:08x} {address:#x} {} {} {} {} {} {} {} {}",
                        note.function_note,
                        note.label,
                        note.comment,
                        note.pre_comment,
                        note.post_comment,
                        note.plate_comment,
                        self.summary,
                        note.marks.bookmark.as_ref().map_or("", |b| &b.text)
                    )
                    .to_lowercase()
                })
                .contains(query)
    }

    /// One row: label, comment, then `↑ pre`, omitting empty parts.
    pub fn text(&self) -> String {
        let mut parts = Vec::with_capacity(3);
        if !self.label.is_empty() {
            parts.push(self.label.clone());
        }
        if !self.comment.is_empty() {
            parts.push(self.comment.clone());
        }
        if !self.pre.is_empty() {
            parts.push(format!("↑ {}", self.pre));
        }
        if !self.post.is_empty() {
            parts.push(format!("↓ {}", self.post));
        }
        if !self.plate.is_empty() {
            parts.push(format!("Plate · {}", self.plate));
        }
        if !self.function.is_empty() {
            parts.push(format!("Function · {}", self.function));
        }
        if !self.summary.is_empty() {
            parts.push(self.summary.clone());
        }
        parts.join("  ")
    }
}

#[derive(Default)]
pub(crate) struct AnnotationBrowser {
    key: Option<(u64, u64)>,
    pub query: String,
    query_used: String,
    pub category: String,
    pub tag: String,
    category_used: String,
    tag_used: String,
    pub comments_only: bool,
    pub bookmarks_only: bool,
    pub tagged_only: bool,
    pub colored_only: bool,
    filters_used: [bool; 4],
    pub entries: Vec<BrowserEntry>,
    pub filtered: Vec<usize>,
    /// End-of-line comment previews, shared with listing/CFG to avoid
    /// rebuilding previews every frame.
    pub comments: BTreeMap<u64, String>,
    pub listing: BTreeMap<u64, String>,
}

impl AnnotationBrowser {
    pub fn update(&mut self, generation: u64, revision: u64, notes: &BTreeMap<u64, Annotation>) {
        let changed = self.key != Some((generation, revision));
        if changed {
            self.entries.clear();
            self.comments.clear();
            self.listing.clear();
            for (&address, note) in notes {
                if !note.comment.is_empty() {
                    self.comments.insert(address, preview(&note.comment, 160));
                }
                if note.empty() {
                    continue;
                }
                let marks = &note.marks;
                let summary = mark_summary(note);
                let mut listing = Vec::new();
                if marks.bookmark.is_some() {
                    listing.push("★".to_string());
                }
                for (kind, marker) in [
                    (CommentKind::Plate, "═ "),
                    (CommentKind::Pre, "↑ "),
                    (CommentKind::EndOfLine, ""),
                    (CommentKind::Post, "↓ "),
                ] {
                    if !kind.field(note).is_empty() {
                        listing.push(format!("{marker}{}", preview(kind.field(note), 160)));
                    }
                }
                if !listing.is_empty() {
                    self.listing.insert(address, listing.join(" · "));
                }
                self.entries.push(BrowserEntry {
                    address,
                    label: preview(&note.label, 80),
                    comment: preview(&note.comment, 160),
                    pre: preview(&note.pre_comment, 160),
                    post: preview(&note.post_comment, 160),
                    plate: preview(&note.plate_comment, 160),
                    function: preview(&note.function_note, 160),
                    flags: [
                        note.has_comment(),
                        marks.bookmark.is_some(),
                        !marks.tags.is_empty(),
                        marks.address_color.is_some() || marks.function_color.is_some(),
                    ],
                    search: Default::default(),
                    summary,
                });
            }
            self.key = Some((generation, revision));
        }
        let filters = [
            self.comments_only,
            self.bookmarks_only,
            self.tagged_only,
            self.colored_only,
        ];
        if changed
            || self.query_used != self.query
            || self.filters_used != filters
            || self.category_used != self.category
            || self.tag_used != self.tag
        {
            let query = self.query.to_lowercase();
            self.filtered = self
                .entries
                .iter()
                .enumerate()
                .filter(|(_, entry)| {
                    if filters
                        .iter()
                        .zip(entry.flags)
                        .any(|(&required, set)| required && !set)
                    {
                        return false;
                    }
                    if query.is_empty() && self.category.is_empty() && self.tag.is_empty() {
                        return true;
                    }
                    let Some(note) = notes.get(&entry.address) else {
                        return false;
                    };
                    if !self.category.is_empty()
                        && note
                            .marks
                            .bookmark
                            .as_ref()
                            .is_none_or(|b| b.category != self.category)
                        || !self.tag.is_empty() && !note.marks.tags.contains(&self.tag)
                    {
                        return false;
                    }
                    entry.matches(note, &query)
                })
                .map(|(index, _)| index)
                .collect();
            self.query_used.clone_from(&self.query);
            self.category_used.clone_from(&self.category);
            self.tag_used.clone_from(&self.tag);
            self.filters_used = filters;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listing_notes_keep_machine_indices_and_visual_page_distances_separate() {
        use CommentKind::*;
        let mut rows = ListingNotes::default();
        let note = Annotation {
            plate_comment: "heading".into(),
            pre_comment: "before".into(),
            post_comment: "after".into(),
            comment: "inline".into(),
            ..Default::default()
        };
        rows.insert(1, &note);
        rows.insert(2, &note);
        assert_eq!(rows.at(0), (0, None));
        assert_eq!(rows.at(1), (1, Some(Plate)));
        assert_eq!(rows.at(2), (1, Some(Pre)));
        assert_eq!(rows.at(3), (1, None));
        assert_eq!(rows.at(4), (1, Some(Post)));
        assert_eq!(rows.at(5), (2, Some(Plate)));
        assert_eq!(rows.at(6), (2, Some(Pre)));
        assert_eq!(rows.at(7), (2, None));
        assert_eq!(rows.at(8), (2, Some(Post)));
        assert_eq!(rows.at(9), (3, None));
        for index in 0..10 {
            assert_eq!(rows.at(rows.instruction_row(index)), (index, None));
        }
        assert_eq!(rows.page(0, 10, true, 4), 1);
        assert_eq!(rows.page(1, 10, true, 1), 2);
        assert_eq!(rows.page(2, 10, false, 1), 1);
        assert_eq!(rows.page(3, 10, false, 6), 1);
        assert_eq!(rows.page(9, 10, true, 1), 9);
    }

    #[test]
    fn colors_follow_first_real_print_marks_without_synthesizing_code_rows() {
        use crate::session::{Bookmark, Markings};
        let notes = [2u64, 4, 6, 8, 10, 12]
            .into_iter()
            .map(|pc| {
                (
                    pc,
                    Annotation {
                        marks: Markings {
                            address_color: Some([pc as u8, 0, 5]),
                            bookmark: (pc == 10).then(|| Bookmark {
                                category: "Review".into(),
                                text: String::new(),
                            }),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                )
            })
            .collect();
        let mappings = [
            CodeMapping {
                start: 0,
                end: 1,
                addresses: vec![2, 4, 6, 8, 10],
            },
            CodeMapping {
                start: 4,
                end: 5,
                addresses: vec![2],
            },
        ];
        let rows = CommentRows::new(Some(12), &[(0, 3), (3, 6)], &mappings, [], &notes);
        assert_eq!(rows.rows, [CodeRow::Source(0), CodeRow::Source(1)]);
        assert_eq!(rows.marks[&0].colors, [[2, 0, 5], [4, 0, 5], [6, 0, 5]]);
        assert!(rows.marks[&0].bookmark);
        assert!(!rows.marks.contains_key(&1));
        let owner = Some([0, 0, 200]);
        assert_eq!(Marker::at(notes.get(&2), owner).color, Some([2, 0, 5]));
        assert_eq!(Marker::at(None, owner).color, owner);
    }

    #[test]
    fn shared_statement_comments_use_first_real_mapping_and_never_nearest_pc() {
        let notes = [0x1004, 0x1008, 0x1009]
            .map(|address| {
                (
                    address,
                    Annotation {
                        comment: format!("comment {address:x}"),
                        ..Default::default()
                    },
                )
            })
            .into_iter()
            .collect();
        let mappings = vec![
            CodeMapping {
                start: 4,
                end: 8,
                addresses: vec![0x1004, 0x1008],
            },
            CodeMapping {
                start: 10,
                end: 12,
                addresses: vec![0x1004],
            },
        ];
        let listing = vec![Instruction {
            address: 0x1009,
            bytes: vec![],
            mnemonic: String::new(),
            operands: String::new(),
        }];
        let rows = CommentRows::new(
            Some(0x1000),
            &[(0, 4), (4, 10), (10, 14)],
            &mappings,
            &listing,
            &notes,
        );
        assert_eq!(
            rows.rows,
            vec![
                CodeRow::Source(0),
                CodeRow::Comment(0x1004),
                CodeRow::Comment(0x1008),
                CodeRow::Source(1),
                CodeRow::Source(2),
                CodeRow::UnmappedHeading,
                CodeRow::Comment(0x1009)
            ]
        );
        assert_eq!(rows.source_rows, [0, 1, 4]);

        // Multi-line, multi-PC evidence: 0x1000 is the mapped function entry,
        // 0x1030 crosses from line 2 into line 3 and lines 3-4 repeat PCs.
        let lines = [(0, 10), (10, 20), (20, 30), (30, 40), (40, 50), (50, 51)];
        let map = |start, end, addresses: &[u64]| CodeMapping {
            start,
            end,
            addresses: addresses.to_vec(),
        };
        let mappings = vec![
            map(12, 14, &[0x1010]),
            map(15, 18, &[0x1000, 0x1014]),
            map(21, 23, &[0x1020]),
            map(24, 27, &[0x1010, 0x1024, 0x1028]),
            map(28, 33, &[0x1030]),
            map(34, 36, &[0x1014, 0x1020]),
            map(37, 39, &[0x1038]),
            map(41, 43, &[0x1020]),
        ];
        let rows_with = |entry, notes: &[u64]| {
            let notes = notes
                .iter()
                .map(|&address| {
                    let note = Annotation {
                        comment: "note".into(),
                        ..Default::default()
                    };
                    (address, note)
                })
                .collect();
            CommentRows::new(Some(entry), &lines, &mappings, std::iter::empty(), &notes)
        };
        let rows = rows_with(0x1000, &[]);
        let target =
            |line, byte, primary| rows.target_on_line(&lines, &mappings, line, byte, primary);
        // The clicked span's winning primary, when its note can appear here.
        assert_eq!(target(2, Some(25), Some(0x1028)), Some(0x1028));
        // A repeated primary yields to a sibling of the clicked span, not the
        // earlier token on the same line.
        assert_eq!(target(2, Some(25), Some(0x1010)), Some(0x1024));
        // Indentation and unknown bytes use the first eligible PC on the line.
        assert_eq!(target(2, Some(20), None), Some(0x1020));
        assert_eq!(target(1, None, None), Some(0x1010));
        assert_eq!(target(1, Some(16), Some(0x1000)), Some(0x1000));
        // Every PC in the clicked token repeats; the crossing span anchors at
        // line 2, so the line's later fresh PC is chosen.
        assert_eq!(target(3, Some(35), Some(0x1014)), Some(0x1038));
        assert_eq!(target(3, Some(30), None), Some(0x1038));
        // The header, an all-repeated line, a blank line and lines out of
        // range have no address.
        for line in [0, 4, 5, 6, usize::MAX] {
            assert_eq!(target(line, None, None), None, "line {line}");
            assert_eq!(target(line, Some(41), Some(0x1020)), None, "line {line}");
        }
        // Each chosen PC renders inline with its requested line.
        for (address, line) in [(0x1024, 2), (0x1038, 3), (0x1010, 1)] {
            let rows = rows_with(0x1000, &[address]);
            let source = rows.source_rows[line];
            assert_eq!(rows.inline[&line], address);
            assert_eq!(rows.rows[source], CodeRow::Source(line));
        }
        // A mapped entry's note sits above its statement, not the header.
        let rows = rows_with(0x1000, &[0x1000, 0x1014]);
        assert_eq!(
            &rows.rows[..5],
            [
                CodeRow::Source(0),
                CodeRow::Comment(0x1000),
                CodeRow::Comment(0x1014),
                CodeRow::Source(1),
                CodeRow::Source(2),
            ]
        );
        // An unmapped entry's note uses the header, which never targets it.
        let rows = rows_with(0x2000, &[0x2000]);
        assert_eq!(
            rows.rows[..2],
            [CodeRow::Comment(0x2000), CodeRow::Source(0)]
        );
        assert_eq!(
            rows.target_on_line(&lines, &mappings, 0, Some(1), None),
            None
        );
    }

    #[test]
    fn browser_searches_full_comments_and_refreshes_edits_and_deletions() {
        let mut notes = BTreeMap::from([(
            1,
            Annotation {
                comment: format!("{}needle", "é".repeat(200)),
                ..Default::default()
            },
        )]);
        let mut browser = AnnotationBrowser {
            query: "needle".into(),
            ..Default::default()
        };
        browser.update(1, 0, &notes);
        assert_eq!(browser.filtered, [0]);
        assert!(!browser.entries[0].comment.contains("needle"));
        for query in ["0x1", "00000001"] {
            browser.query = query.into();
            browser.update(1, 0, &notes);
            assert_eq!(browser.filtered, [0]);
        }
        browser.query = "needle".into();
        notes.get_mut(&1).unwrap().comment = "changed".into();
        browser.update(1, 1, &notes);
        assert!(browser.filtered.is_empty());
        notes.clear();
        browser.update(1, 2, &notes);
        assert!(browser.entries.is_empty() && browser.comments.is_empty());
        assert_eq!(preview("*/\n\t🦀", 4), "*/  …");

        // A pre-only note is listed, searchable and counts as a comment,
        // but never becomes an end-of-line preview.
        notes.insert(
            2,
            Annotation {
                pre_comment: format!("{}\nPre Needle", "é".repeat(200)),
                ..Default::default()
            },
        );
        notes.insert(
            3,
            Annotation {
                label: "only_label".into(),
                ..Default::default()
            },
        );
        browser.query = "pre needle".into();
        browser.comments_only = true;
        browser.update(1, 3, &notes);
        assert_eq!(browser.filtered.len(), 1);
        let entry = &browser.entries[browser.filtered[0]];
        assert_eq!(entry.address, 2);
        assert!(entry.text().starts_with("↑ éé") && entry.comment.is_empty());
        assert!(browser.comments.is_empty());
        browser.query.clear();
        browser.update(1, 3, &notes);
        assert_eq!(browser.filtered.len(), 1);
        browser.comments_only = false;
        browser.update(1, 3, &notes);
        assert_eq!(browser.filtered.len(), 2);
        notes.get_mut(&2).unwrap().comment = "eol".into();
        notes.get_mut(&2).unwrap().label = "both".into();
        browser.update(1, 4, &notes);
        assert!(browser.entries[0].text().starts_with("both  eol  ↑ éé"));
        assert_eq!(browser.comments[&2], "eol");
        notes.get_mut(&2).unwrap().pre_comment.clear();
        notes.get_mut(&2).unwrap().comment.clear();
        browser.comments_only = true;
        browser.update(1, 5, &notes);
        assert!(browser.filtered.is_empty());
    }

    #[test]
    fn exact_mark_filters_do_not_confuse_text_or_substrings_with_membership() {
        use crate::session::{Bookmark, Markings};
        let mut browser = AnnotationBrowser::default();
        let mut notes = BTreeMap::new();
        for (pc, category, tag) in [
            (1, "Review", "loop"),
            (2, "Review later", "loop"),
            (3, "Review", "loop count"),
        ] {
            notes.insert(
                pc,
                Annotation {
                    marks: Markings {
                        bookmark: Some(Bookmark {
                            category: category.into(),
                            text: "Review · loop".into(),
                        }),
                        tags: vec!["extra".into(), tag.into()],
                        ..Default::default()
                    },
                    ..Default::default()
                },
            );
        }
        browser.update(1, 1, &notes);
        assert_eq!(browser.filtered.len(), 3);
        browser.category = "Review".into();
        browser.tag = "loop".into();
        browser.update(1, 1, &notes);
        assert_eq!(browser.filtered, [0]);
        assert!(
            browser
                .entries
                .iter()
                .all(|entry| entry.search.get().is_none())
        );
        browser.tag = "Loop".into();
        browser.update(1, 1, &notes);
        assert!(browser.filtered.is_empty());
        browser.tag.clear();
        browser.query = "count".into();
        browser.update(1, 1, &notes);
        assert_eq!(browser.filtered, [2]);
        notes.get_mut(&3).unwrap().marks.tags.clear();
        browser.update(1, 2, &notes);
        assert!(browser.filtered.is_empty());
    }

    #[test]
    fn previews_and_hovers_never_carry_controls_or_bidi_overrides() {
        assert_eq!(
            preview("a\u{202E}b\u{200B}c\u{2066}d\u{FEFF}", 10),
            "a b c d "
        );
        assert_eq!(preview("x\u{2028}y\u{00AD}z", 10), "x y z");
        let long = "é".repeat(200);
        let cut = preview(&long, 120);
        assert_eq!(cut.chars().count(), 121);
        assert!(cut.ends_with('…'));
        // Hovers keep line structure but nothing invisible or reordering.
        assert_eq!(
            hover_text("one\u{202E}\r\ntwo\rthree\t!"),
            "one \ntwo\nthree !"
        );
        let many = (0..100)
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        let hover = hover_text(&many);
        assert_eq!(hover.lines().count(), 40);
        assert!(hover.ends_with("39…"));
        let hover = hover_text(&"x".repeat(5000));
        assert_eq!(hover.chars().count(), 4001);
        assert!(hover.ends_with('…'));
        // A listing hover names only the parts that exist.
        let note = |label: &str, comment: &str, pre: &str| Annotation {
            label: label.into(),
            comment: comment.into(),
            pre_comment: pre.into(),
            ..Default::default()
        };
        assert_eq!(annotation_hover(&note("", "", "")), None);
        assert_eq!(annotation_hover(&note("", "a\nb", "")).unwrap(), "; a\nb");
        assert_eq!(annotation_hover(&note("", "", "above")).unwrap(), "↑ above");
        assert_eq!(
            annotation_hover(&note("name", "eol", "pre")).unwrap(),
            "name\n; eol\n↑ pre"
        );
    }
}
