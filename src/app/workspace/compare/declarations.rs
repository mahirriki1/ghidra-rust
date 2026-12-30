//! Compare declarations already verified and adopted for each image.
//! The pairing key is evidence for review only. A navigation endpoint is
//! always a dense record ID in the exact table from which it was captured.
use super::*;
use crate::linkage::{ExportTarget, ImportKind, ImportScope, Linkage, import_locations};
use crate::linkage_ui::{LinkageItem, Place, Table, destination};
use std::fmt::Write;
use std::sync::Weak;

#[cfg(test)]
mod tests;

pub(super) struct Capture {
    table: Arc<Linkage>,
    width: u64,
}

impl Capture {
    pub(super) fn new(app: &DesktopApp) -> Option<Self> {
        Some(Self {
            table: app.linkage.prepared()?.shared_linkage(),
            width: app.pointer_width(),
        })
    }
}

/// Names are exact, case-sensitive declarations. The ELF version belongs
/// to the key. A named export changing its ordinal is a changed declaration.
/// A missing name pairs by ordinal only, never by a rendered fallback label.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Key<'a> {
    name: Option<&'a str>,
    ordinal: Option<u32>,
    library: Option<&'a str>,
    scope: Option<ImportScope>,
    version: Option<&'a str>,
}

fn key(source: &Linkage, kind: Table, id: usize) -> Key<'_> {
    match kind {
        Table::Imports => {
            let entry = &source.imports[id];
            Key {
                name: entry.raw.as_deref(),
                ordinal: entry.ordinal.filter(|_| entry.raw.is_none()),
                library: entry
                    .library
                    .map(|i| source.libraries[i as usize].name.as_str()),
                scope: entry.scope,
                version: entry.version.as_deref(),
            }
        }
        Table::Exports => {
            let entry = &source.exports[id];
            Key {
                name: entry.raw.as_deref(),
                ordinal: entry.ordinal.filter(|_| entry.raw.is_none()),
                library: None,
                scope: None,
                version: entry.version.as_deref(),
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Observation {
    Left,
    Right,
    Same,
    Attributes,
    Locations,
    Both,
}

impl Observation {
    fn label(self) -> &'static str {
        match self {
            Self::Left => "Left only",
            Self::Right => "Right only",
            Self::Same => "Same declaration",
            Self::Attributes => "Attributes changed",
            Self::Locations => "Locations changed",
            Self::Both => "Attributes and locations",
        }
    }
}

struct Pair {
    ids: [Option<u32>; 2],
    observation: Observation,
}

#[derive(Default)]
struct Rows {
    pairs: Vec<Pair>,
    all: Vec<usize>,
    changes: Vec<usize>,
    ambiguous: usize,
}

impl Rows {
    fn build(kind: Table, tables: [&Linkage; 2], stop: &AtomicBool) -> Result<Self, String> {
        // Borrow names for this job only. The worker budgets bound the map
        // by the sum of the two record counts, even for duplicate names.
        let mut keys = BTreeMap::<Key<'_>, ([Option<u32>; 2], bool)>::new();
        for (side, table) in tables.into_iter().enumerate() {
            let count = match kind {
                Table::Imports => table.imports.len(),
                Table::Exports => table.exports.len(),
            };
            for index in 0..count {
                if stop.load(Ordering::Relaxed) {
                    return Err("Comparison canceled".into());
                }
                let (ids, duplicate) = keys.entry(key(table, kind, index)).or_default();
                *duplicate |= ids[side].replace(index as u32).is_some();
            }
        }
        let mut rows = Self::default();
        for (ids, duplicate) in keys.into_values() {
            if stop.load(Ordering::Relaxed) {
                return Err("Comparison canceled".into());
            }
            if duplicate {
                rows.ambiguous += 1;
                continue;
            }
            let observation = match ids {
                [Some(left), Some(right)] => {
                    let [a, b] = tables;
                    let (metadata, locations) = match kind {
                        Table::Imports => {
                            let (x, y) = (&a.imports[left as usize], &b.imports[right as usize]);
                            (
                                x.ordinal != y.ordinal || x.kind != y.kind || x.weak != y.weak,
                                x.stub != y.stub
                                    || x.slot != y.slot
                                    || import_locations(a, x) != import_locations(b, y),
                            )
                        }
                        Table::Exports => {
                            let (x, y) = (&a.exports[left as usize], &b.exports[right as usize]);
                            (
                                x.ordinal != y.ordinal
                                    || std::mem::discriminant(&x.target)
                                        != std::mem::discriminant(&y.target)
                                    || matches!((&x.target, &y.target),
                                        (ExportTarget::Forwarder { target: a }, ExportTarget::Forwarder { target: b }) if a != b),
                                x.target.address() != y.target.address(),
                            )
                        }
                    };
                    match (metadata, locations) {
                        (true, true) => Observation::Both,
                        (true, false) => Observation::Attributes,
                        (false, true) => Observation::Locations,
                        (false, false) => Observation::Same,
                    }
                }
                [Some(_), None] => Observation::Left,
                [None, Some(_)] => Observation::Right,
                [None, None] => unreachable!("key inserted for a declaration"),
            };
            if observation != Observation::Same {
                rows.changes.push(rows.pairs.len());
            }
            rows.all.push(rows.pairs.len());
            rows.pairs.push(Pair { ids, observation });
        }
        Ok(rows)
    }
}

#[derive(Default)]
pub(super) struct Report {
    tables: [Weak<Linkage>; 2],
    widths: [u64; 2],
    imports: Rows,
    exports: Rows,
    omitted: Option<&'static str>,
}

const REPLACED: &str = "A declaration table changed. Compare again.";

pub(super) fn compare(inputs: [Option<Capture>; 2], cancel: &AtomicBool) -> Result<Report, String> {
    let [Some(a), Some(b)] = inputs else {
        return Ok(Report::unavailable(
            "Wait for Imports and Exports to load in both programs, then compare again.",
        ));
    };
    let tables = [a.table.as_ref(), b.table.as_ref()];
    if tables.iter().any(|table| table.partial()) {
        return Ok(Report::unavailable(
            "At least one declaration table is partial. Review the gaps in Imports and Exports.",
        ));
    }
    Ok(Report {
        imports: Rows::build(Table::Imports, tables, cancel)?,
        exports: Rows::build(Table::Exports, tables, cancel)?,
        tables: [Arc::downgrade(&a.table), Arc::downgrade(&b.table)],
        widths: [a.width, b.width],
        omitted: None,
    })
}

impl Report {
    fn unavailable(reason: &'static str) -> Self {
        Self {
            omitted: Some(reason),
            ..Self::default()
        }
    }

    fn current(&self, app: &DesktopApp, ids: [u64; 2]) -> bool {
        self.omitted.is_none()
            && ids.into_iter().enumerate().all(|(side, id)| {
                app.program_by_id(id)
                    .and_then(|p| p.linkage.prepared())
                    .is_some_and(|current| {
                        Weak::ptr_eq(
                            &self.tables[side],
                            &Arc::downgrade(&current.shared_linkage()),
                        )
                    })
            })
    }

    pub(super) fn expire(&mut self, app: &DesktopApp, ids: [u64; 2]) {
        if self.omitted.is_none() && !self.current(app, ids) {
            *self = Self::unavailable(REPLACED);
        }
    }

    pub(super) fn view(&self, kind: Table) -> Result<View<'_>, &'static str> {
        if let Some(reason) = self.omitted {
            return Err(reason);
        }
        let [a, b] = &self.tables;
        Ok(View {
            kind,
            tables: [a.upgrade().ok_or(REPLACED)?, b.upgrade().ok_or(REPLACED)?],
            widths: self.widths,
            rows: match kind {
                Table::Imports => &self.imports,
                Table::Exports => &self.exports,
            },
        })
    }

    pub(super) fn resolve(
        &self,
        app: &DesktopApp,
        ids: [u64; 2],
        side: usize,
        kind: Table,
        row: usize,
    ) -> Result<(LinkageItem, Place), &'static str> {
        if !self.current(app, ids) {
            return Err(REPLACED);
        }
        self.view(kind)?
            .endpoint(row, side)
            .ok_or("The declaration has no verified destination")
    }
}

pub(super) struct View<'a> {
    kind: Table,
    tables: [Arc<Linkage>; 2],
    widths: [u64; 2],
    rows: &'a Rows,
}

impl View<'_> {
    fn key(&self, row: usize) -> Key<'_> {
        let ids = self.rows.pairs[row].ids;
        let side = usize::from(ids[0].is_none());
        key(&self.tables[side], self.kind, ids[side].unwrap() as usize)
    }

    pub(super) fn ambiguous(&self) -> usize {
        self.rows.ambiguous
    }

    /// Both indices preserve raw name order with ordinal-only records first.
    pub(super) fn matching(&self, changed: bool, prefix: &str) -> &[usize] {
        let rows = if changed {
            &self.rows.changes
        } else {
            &self.rows.all
        };
        if prefix.is_empty() {
            return rows;
        }
        let name = |i| self.key(i).name.unwrap_or("");
        let after = &rows[rows.partition_point(|&i| name(i) < prefix)..];
        &after[..after.partition_point(|&i| name(i).starts_with(prefix))]
    }

    pub(super) fn cells(&self, row: usize) -> [String; 4] {
        let pair = &self.rows.pairs[row];
        let key = self.key(row);
        let symbol = key
            .name
            .map(theme::display_label)
            .unwrap_or_else(|| format!("Ordinal {}", key.ordinal.unwrap()));
        let version = key.version.map(theme::display_label).unwrap_or_default();
        let (second, third) = match self.kind {
            Table::Imports => {
                let owner = key
                    .library
                    .map(theme::display_label)
                    .or_else(|| key.scope.map(|scope| format!("Scope · {}", scope.label())))
                    .unwrap_or_default();
                (owner, version)
            }
            Table::Exports => {
                let kinds = [0, 1].map(|side| {
                    pair.ids[side].map(|id| match self.tables[side].exports[id as usize].target {
                        ExportTarget::Code { .. } => "Code",
                        ExportTarget::Resolver { .. } => "Resolver",
                        ExportTarget::Data { .. } => "Data",
                        ExportTarget::Forwarder { .. } => "Forwarder",
                        ExportTarget::Unresolved => "Unresolved",
                    })
                });
                let targets = match kinds {
                    [Some(a), Some(b)] if a != b => format!("{a} → {b}"),
                    [a, b] => a.or(b).unwrap().into(),
                };
                (version, targets)
            }
        };
        [symbol, second, third, pair.observation.label().to_owned()]
    }

    fn endpoint(&self, row: usize, side: usize) -> Option<(LinkageItem, Place)> {
        let id = self.rows.pairs.get(row)?.ids[side]?;
        let item = match self.kind {
            Table::Imports => LinkageItem::Import(id),
            Table::Exports => LinkageItem::Export(id),
        };
        let place = destination(&self.tables[side], item, self.widths[side])?;
        Some((item, place))
    }

    pub(super) fn detail(&self, row: usize, side: usize) -> (String, Option<Destination>) {
        let Some(id) = self.rows.pairs[row].ids[side] else {
            return ("No matching declaration".into(), None);
        };
        let source = &self.tables[side];
        let (mut text, ordinal) = match self.kind {
            Table::Imports => {
                let entry = &source.imports[id as usize];
                let mut text = match entry.kind {
                    ImportKind::Normal => "Normal".to_owned(),
                    ImportKind::Delay => "Delay load".to_owned(),
                };
                if entry.weak {
                    text.push_str(" · weak");
                }
                if let Some(stub) = entry.stub {
                    let _ = write!(text, " · stub {stub:#x}");
                }
                if let Some(slot) = entry.slot {
                    let _ = write!(text, " · slot {slot:#x}");
                }
                let extra = source.locations.partition_point(|l| l.import <= id)
                    - source.locations.partition_point(|l| l.import < id);
                if extra > 0 {
                    let _ = write!(text, " · {extra} additional locations");
                }
                (text, entry.ordinal)
            }
            Table::Exports => {
                let entry = &source.exports[id as usize];
                let text = match &entry.target {
                    ExportTarget::Code { address } => format!("Code {address:#x}"),
                    ExportTarget::Resolver { address } => format!("Resolver {address:#x}"),
                    ExportTarget::Data { address } => format!("Data {address:#x}"),
                    ExportTarget::Forwarder { target } => {
                        format!("Forwards to {}", theme::display_label(target))
                    }
                    ExportTarget::Unresolved => "Unresolved".to_owned(),
                };
                (text, entry.ordinal)
            }
        };
        if let Some(ordinal) = ordinal {
            let _ = write!(text, " · ordinal {ordinal}");
        }
        let to = self.endpoint(row, side).map(|_| Destination::Declaration {
            kind: self.kind,
            row,
        });
        (text, to)
    }
}
