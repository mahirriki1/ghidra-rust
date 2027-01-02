//! A common staging path for Ghidra XML and reviewed cross-program matches.
//! Every proposal changes one field. Nothing is written until the chosen
//! values pass session, inventory and undo budgets on the file thread.
use super::*;
use crate::session::{AnalystReference, Bookmark, Markings, ReviewedRegion};

mod batch;
mod ghidra;
mod matched;
mod migration;
pub(super) use migration::Migration;
mod review;
#[cfg(test)]
mod tests;

pub(super) use batch::Batch;
pub(super) use review::Review;

pub(super) const MIGRATION_LOADER_ERROR: &str = "Ghidra imports cannot identify a raw firmware map or a selected Mach-O slice by file hash alone.";
const MAX_FIELDS: usize = 4096;
const MAX_VALUES: usize = 1024 * 1024;
const STALE: &str = "Program, analysis or selection changed. Review the annotations again.";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Slot {
    Label,
    Comment(CommentKind),
    Bookmark,
    Tags,
    AddressColor,
    FunctionColor,
    Region,
    References,
}

impl Slot {
    fn title(self) -> &'static str {
        match self {
            Self::Label => "Name",
            Self::Comment(kind) => kind.title(),
            Self::Bookmark => "Bookmark",
            Self::Tags => "Function tags",
            Self::AddressColor => "Address color",
            Self::FunctionColor => "Function color",
            Self::Region => "Reviewed region",
            Self::References => "Analyst references",
        }
    }

    fn function_only(self) -> bool {
        matches!(
            self,
            Self::Tags | Self::FunctionColor | Self::Comment(CommentKind::Function)
        )
    }

    fn read(self, note: &Annotation) -> Option<Field> {
        match self {
            Self::Label => (!note.label.is_empty()).then(|| Field::Label(note.label.clone())),
            Self::Comment(kind) => {
                (!kind.field(note).is_empty()).then(|| match note.note_colors[kind as usize] {
                    Some(color) => Field::Styled(kind, kind.field(note).into(), color),
                    None => Field::Comment(kind, kind.field(note).into()),
                })
            }
            Self::Bookmark => note.marks.bookmark.clone().map(Field::Bookmark),
            Self::Tags => {
                (!note.marks.tags.is_empty()).then(|| Field::Tags(note.marks.tags.clone()))
            }
            Self::AddressColor => note.marks.address_color.map(Field::AddressColor),
            Self::FunctionColor => note.marks.function_color.map(Field::FunctionColor),
            Self::Region => note.region.clone().map(Field::Region),
            Self::References => (!note.analyst_refs.is_empty())
                .then(|| Field::References(note.analyst_refs.clone())),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Field {
    Label(String),
    Comment(CommentKind, String),
    Styled(CommentKind, String, [u8; 3]),
    Bookmark(Bookmark),
    Tags(Vec<String>),
    AddressColor([u8; 3]),
    FunctionColor([u8; 3]),
    Region(ReviewedRegion),
    References(Vec<AnalystReference>),
}

impl Field {
    fn slot(&self) -> Slot {
        match self {
            Self::Label(_) => Slot::Label,
            Self::Comment(kind, _) | Self::Styled(kind, _, _) => Slot::Comment(*kind),
            Self::Bookmark(_) => Slot::Bookmark,
            Self::Tags(_) => Slot::Tags,
            Self::AddressColor(_) => Slot::AddressColor,
            Self::FunctionColor(_) => Slot::FunctionColor,
            Self::Region(_) => Slot::Region,
            Self::References(_) => Slot::References,
        }
    }

    fn valid(&self) -> bool {
        match self {
            Self::Label(s) => {
                !s.is_empty()
                    && s == s.trim()
                    && s.len() <= MAX_FUNCTION_NAME_BYTES
                    && !s.chars().any(theme::label_control)
            }
            Self::Comment(_, s) | Self::Styled(_, s, _) => {
                !s.is_empty() && s.len() <= crate::session::MAX_COMMENT_BYTES
            }
            Self::Bookmark(mark) => Markings {
                bookmark: Some(mark.clone()),
                ..Default::default()
            }
            .validate()
            .is_ok(),
            Self::Tags(tags) => {
                !tags.is_empty()
                    && Markings {
                        tags: tags.clone(),
                        ..Default::default()
                    }
                    .validate()
                    .is_ok()
            }
            Self::AddressColor(_) | Self::FunctionColor(_) => true,
            Self::Region(r) => r.valid(),
            Self::References(rs) => {
                !rs.is_empty()
                    && rs.len() <= crate::session::MAX_ANALYST_REFS
                    && rs.iter().all(AnalystReference::valid)
            }
        }
    }

    fn text(&self) -> String {
        match self {
            Self::Label(s) | Self::Comment(_, s) | Self::Styled(_, s, _) => s.clone(),
            Self::Bookmark(mark) => format!("{} · {}", mark.category, mark.text),
            Self::Tags(tags) => tags.join(", "),
            Self::Region(r) => format!(
                "{} · {:#x} bytes · {} (metadata only)",
                r.name, r.length, r.permissions
            ),
            Self::References(rs) => rs
                .iter()
                .map(|r| {
                    format!(
                        "{} → {:#x} operand {}{}",
                        r.kind,
                        r.to,
                        r.operand,
                        if r.primary { " primary" } else { "" }
                    )
                })
                .collect::<Vec<_>>()
                .join(" · "),
            Self::AddressColor([r, g, b]) | Self::FunctionColor([r, g, b]) => {
                format!("#{r:02X}{g:02X}{b:02X}")
            }
        }
    }

    fn write(self, note: &mut Annotation) {
        match self {
            Self::Label(s) => note.label = s,
            Self::Comment(kind, s) => {
                *kind.field_mut(note) = s;
                note.note_colors[kind as usize] = None;
            }
            Self::Styled(kind, s, color) => {
                *kind.field_mut(note) = s;
                note.note_colors[kind as usize] = Some(color);
            }
            Self::Bookmark(mark) => note.marks.bookmark = Some(mark),
            Self::Tags(tags) => note.marks.tags = tags,
            Self::AddressColor(color) => note.marks.address_color = Some(color),
            Self::FunctionColor(color) => note.marks.function_color = Some(color),
            Self::Region(r) => note.region = Some(r),
            Self::References(rs) => note.analyst_refs = rs,
        }
    }
}

#[derive(PartialEq, Eq)]
struct Evidence {
    pc: u64,
    original: String,
    destination: String,
    changed: bool,
}

#[derive(Clone)]
struct Proposal {
    source: Option<Arc<Evidence>>,
    address: u64,
    value: Field,
}

#[derive(Default)]
struct Candidates {
    entries: BTreeMap<(u64, Slot), Option<Proposal>>,
    bytes: usize,
    skipped: usize,
    ambiguous: usize,
}

impl Candidates {
    fn offer(
        &mut self,
        source: Option<Arc<Evidence>>,
        destination: Option<u64>,
        value: Field,
    ) -> Result<(), String> {
        let Some(address) = destination.filter(|_| value.valid()) else {
            self.skipped += 1;
            return Ok(());
        };
        let key = (address, value.slot());
        if let Some(previous) = self.entries.get_mut(&key) {
            if previous
                .as_ref()
                .is_some_and(|p| p.value != value || p.source != source)
            {
                *previous = None;
                self.ambiguous += 1;
            }
            return Ok(());
        }
        self.bytes = self.bytes.saturating_add(value.text().len());
        if self.entries.len() == MAX_FIELDS || self.bytes > MAX_VALUES {
            return Err(
                "Review exceeds 4,096 fields or 1 MiB of values. Select a smaller range.".into(),
            );
        }
        self.entries.insert(
            key,
            Some(Proposal {
                source,
                address,
                value,
            }),
        );
        Ok(())
    }
}

struct Incoming {
    origin: String,
    proposals: Candidates,
}

#[derive(Clone, PartialEq, Eq)]
struct Version {
    id: u64,
    generation: u64,
    selection: u64,
    address: Option<u64>,
    comment: CommentOrigin,
    hex: Option<(u64, u64)>,
    revision: u64,
    inventory: u64,
    graphs: u64,
    hash: String,
}

impl Version {
    fn read(app: &DesktopApp, id: u64) -> Option<Self> {
        let app = app.program_by_id(id)?;
        Some(Self {
            id,
            generation: app.generation,
            selection: app.selection_generation,
            address: app.selected,
            // A click on whitespace or in Hex may move the annotation
            // target without changing the selected listing instruction.
            comment: app.comment_origin,
            hex: app.hex.focused_span(),
            revision: app.revision,
            inventory: app.source_epochs.inventory,
            graphs: app.results.graph_epoch(),
            hash: app.info.as_ref()?.sha256.clone(),
        })
    }
}

#[derive(Clone)]
struct Binding {
    target: Version,
    source: Option<Version>,
}

impl Binding {
    fn capture(app: &DesktopApp, source: Option<u64>) -> Option<Self> {
        let target = Version::read(app, app.active_program_id())?;
        let source = if let Some(id) = source {
            Some(Version::read(app, id)?)
        } else {
            None
        };
        Some(Self { target, source })
    }

    fn current(&self, app: &DesktopApp) -> bool {
        app.active_program_id() == self.target.id
            && Version::read(app, self.target.id).as_ref() == Some(&self.target)
            && self
                .source
                .as_ref()
                .is_none_or(|s| Version::read(app, s.id).as_ref() == Some(s))
    }
}

pub(super) struct Reply {
    binding: Binding,
    result: Result<Option<Stage>, String>,
}

enum Stage {
    Migrate(Box<Migration>),
    Review(Incoming),
    Apply(Batch),
}

impl DesktopApp {
    #[cfg(test)]
    pub(super) fn apply_review_additions_for_test(
        &mut self,
        ctx: &egui::Context,
    ) -> Result<(), String> {
        let mut review = self.transfer.take().ok_or("No annotation review")?;
        review.select_additions();
        self.apply_transfer(review.binding.clone(), review.proposals(), ctx)
    }

    pub(super) fn finish_transfer(&mut self, reply: Reply, ctx: &egui::Context) {
        self.migration_cancel = None;
        if !reply.binding.current(self) || self.navigation_commands_blocked() {
            self.status = STALE.into();
            return;
        }
        match reply.result {
            Ok(Some(Stage::Migrate(m))) => self.migration = Some(m),
            Ok(Some(Stage::Review(input))) => self.review_annotations(reply.binding, input),
            Ok(Some(Stage::Apply(batch))) => {
                let fields = batch.fields;
                let edit = self.swap_annotations(batch, ctx);
                self.record_edit(edit);
                self.status = format!(
                    "Applied {fields} annotation fields · Undo restores the previous values"
                );
            }
            Ok(None) => {}
            Err(error) => self.status = error,
        }
    }

    fn review_annotations(&mut self, binding: Binding, incoming: Incoming) {
        match Review::new(self, binding, incoming) {
            Ok(review) => self.transfer = Some(review),
            Err(error) => self.status = error,
        }
    }

    fn apply_transfer(
        &mut self,
        binding: Binding,
        proposals: Vec<Proposal>,
        ctx: &egui::Context,
    ) -> Result<(), String> {
        if !binding.current(self) || self.navigation_commands_blocked() {
            return Err(STALE.into());
        }
        let target = self
            .binary_protection
            .clone()
            .ok_or("No protected binary")?;
        let source = match &binding.source {
            Some(s) => Some(
                self.program_by_id(s.id)
                    .and_then(|app| app.binary_protection.clone())
                    .ok_or(STALE)?,
            ),
            None => None,
        };
        let session = self.session.as_ref().ok_or(STALE)?.bounded_copy()?;
        let info = Batch::inventory(self.info.as_ref().ok_or(STALE)?, &proposals);
        self.file_task(ctx, move || {
            let prepare = || {
                target.ensure_bound(&binding.target.hash)?;
                target.verify_current_snapshot()?;
                if let (Some(guard), Some(version)) = (source, &binding.source) {
                    guard.ensure_bound(&version.hash)?;
                    guard.verify_current_snapshot()?;
                }
                Batch::prepare(info, session, proposals).map(|batch| Some(Stage::Apply(batch)))
            };
            let result = prepare();
            FileEvent::Transfer(Box::new(Reply { binding, result }))
        });
        Ok(())
    }
}

/// Extensions can only add labels. Keep the transfer representation private
/// and run the normal session, range and undo preflight before publication.
pub(super) fn prepare_labels(
    info: BinaryInfo,
    session: Session,
    labels: Vec<(u64, String)>,
) -> Result<Batch, String> {
    let mut seen = std::collections::BTreeSet::new();
    let mut names: std::collections::BTreeSet<_> = session
        .annotations
        .values()
        .filter(|note| !note.label.is_empty())
        .map(|note| note.label.clone())
        .collect();
    let mut proposals = Vec::new();
    for (address, text) in labels {
        if !seen.insert(address)
            || !names.insert(text.clone())
            || session
                .annotations
                .get(&address)
                .is_some_and(|n| !n.label.is_empty())
            || function_at(&info.functions, address).is_some()
        {
            return Err(format!("Conflicting label at {address:#x}"));
        }
        proposals.push(Proposal {
            source: None,
            address,
            value: Field::Label(text),
        });
    }
    Batch::prepare(info, session, proposals)
}

/// Use only the inert XML reader. No migration plan or converter can run here.
pub(super) fn preview_xml(
    path: &Path,
    architecture: &str,
    hash: &str,
    comments: bool,
    stop: &std::sync::atomic::AtomicBool,
) -> Result<Vec<(u64, String)>, String> {
    let data = ghidra::collect(
        ghidra::read_xml(path)?,
        architecture,
        hash,
        &mut migration::Document::default(),
        stop,
    )?;
    Ok(data
        .proposals
        .entries
        .into_values()
        .flatten()
        .filter_map(|p| match p.value {
            Field::Label(text) if !comments => Some((p.address, text)),
            Field::Comment(kind, text) | Field::Styled(kind, text, _) if comments => {
                Some((p.address, format!("{} · {text}", kind.title())))
            }
            _ => None,
        })
        .collect())
}
