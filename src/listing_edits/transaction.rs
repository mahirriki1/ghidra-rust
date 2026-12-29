//! Atomic listing edits. Run on a background thread with immutable snapshots.
//! A failed proposal replaces neither the inventory nor any analyst work.
use super::*;
use crate::type_store::{BuiltinId, Ty, history::ProjectTypes};

#[derive(Clone, Debug)]
pub(crate) enum Change {
    Disassemble(Selection),
    Data {
        span: Span,
        element: BuiltinId,
    },
    Clear(Span),
    Function {
        entry: u64,
        create: bool,
        selection: Selection,
    },
    Remove(u64),
}

impl Change {
    pub(crate) fn selection(&self) -> Option<&Selection> {
        match self {
            Self::Disassemble(s) | Self::Function { selection: s, .. } => Some(s),
            _ => None,
        }
    }
}

/// Only the changed entry belongs in undo. Later discovery of unrelated
/// functions must survive it. The type manager already bounds its own history.
#[derive(Clone, Debug)]
pub(crate) struct Edit {
    pub(crate) address: u64,
    before: Definitions,
    function: Option<Option<FunctionInfo>>,
    types: Option<(String, String)>,
}

impl Edit {
    pub(crate) fn bytes(&self) -> usize {
        self.before.history_bytes()
            + 256
            + self
                .function
                .as_ref()
                .and_then(Option::as_ref)
                .map_or(0, |f| f.name.len())
    }

    pub(crate) fn changes_types(&self) -> bool {
        self.types.is_some()
    }

    pub(crate) fn undo(
        &self,
        mut info: BinaryInfo,
        mut types: ProjectTypes,
    ) -> Result<Prepared, String> {
        if let Some((after, before)) = &self.types
            && (types.assignment_digest() != after
                || !types.undo(crate::project::type_abi(&info)?)?
                || types.assignment_digest() != before)
        {
            return Err("Data types changed since this edit. Use Data Type Manager history to restore the object".into());
        }
        if let Some(original) = &self.function {
            let pos = info
                .functions
                .binary_search_by_key(&self.address, |f| f.address);
            match (pos, original) {
                (Err(i), Some(f)) => info.functions.insert(i, f.clone()),
                (Ok(i), None) => {
                    info.functions.remove(i);
                }
                _ => return Err("Function inventory changed since this edit".into()),
            }
        }
        Prepared::checked(info, self.before.clone(), types, self.address, None)
    }
}

pub(crate) struct Prepared {
    pub(crate) definitions: Definitions,
    pub(crate) types: ProjectTypes,
    pub(crate) functions: Vec<FunctionInfo>,
    pub(crate) address: u64,
    pub(crate) undo: Option<Edit>,
}

impl Prepared {
    fn checked(
        info: BinaryInfo,
        definitions: Definitions,
        types: ProjectTypes,
        address: u64,
        undo: Option<Edit>,
    ) -> Result<Self, String> {
        definitions.validate_inventory(&info.functions)?;
        // Desktop labels may be longer than their replay spelling.
        if info.functions.len() > crate::model::MAX_FUNCTIONS
            || info
                .functions
                .iter()
                .map(|f| crate::model::json_escaped_len(crate::model::inventory_spelling(&f.name)))
                .sum::<usize>()
                > crate::model::MAX_FUNCTION_NAME_JSON_BYTES
        {
            return Err("This edit would exceed the function inventory budget".into());
        }
        types.store().validate_listing_assignments(
            &info.architecture,
            &info.sections,
            &definitions,
        )?;
        Ok(Self {
            definitions,
            types,
            functions: info.functions,
            address,
            undo,
        })
    }
}

/// A mutable copy of compact boundaries only. Rebuild and validate indexes
/// once, after the entire edit succeeds.
struct Builder {
    record: Record,
    units: BTreeMap<u64, u64>,
}

impl Builder {
    fn new(defs: &Definitions) -> Self {
        Self {
            record: defs.0.record.clone(),
            units: defs.0.units.clone(),
        }
    }

    fn insert(&mut self, span: Span) -> Result<(), String> {
        if let Some((&start, &end)) = self.units.range(..span.end).next_back()
            && end > span.start
            && (start != span.start || end != span.end)
        {
            return Err(format!(
                "Instruction overlaps {start:#x}..{end:#x}. Clear the conflicting code first"
            ));
        }
        self.units.insert(span.start, span.end);
        Ok(())
    }

    fn clear(&mut self, span: Span, sections: &[SectionInfo]) -> Result<(), String> {
        let section = span.section(sections)?;
        if !section.executable {
            return Ok(());
        }
        if !section.backs(span.start, span.length()) {
            return Err("Code may only be cleared in file-backed executable bytes".into());
        }
        if let Some(p) = self.record.bodies.iter().find(|p| p.span.overlaps(span)) {
            return Err(format!(
                "Edit or remove function {:#x} before clearing its body",
                p.entry
            ));
        }
        for (&start, &end) in self.units.range(..span.end) {
            if end > span.start && (start < span.start || end > span.end) {
                return Err(format!(
                    "Select the complete instruction at {start:#x}..{end:#x}"
                ));
            }
        }
        self.units.retain(|&pc, _| !span.contains(pc));
        let mut combined = span;
        self.record.cleared.retain(|s| {
            if s.end < span.start || s.start > span.end || !section.backs(s.start, s.length()) {
                return true;
            }
            combined.start = combined.start.min(s.start);
            combined.end = combined.end.max(s.end);
            false
        });
        self.record.cleared.push(combined);
        self.record.cleared.sort_unstable_by_key(|s| s.start);
        Ok(())
    }

    fn finish(self, info: &BinaryInfo) -> Result<Definitions, String> {
        let mut record = self.record;
        record.runs.clear();
        record.lengths.clear();
        let mut previous = None;
        for (&pc, &end) in &self.units {
            if previous != Some(pc) {
                record.runs.push((pc, 0));
            }
            record.runs.last_mut().expect("run started").1 += 1;
            record.lengths.push((end - pc) as u8);
            previous = Some(end);
        }
        // Explicitly redefined instructions punch holes in the suppression
        // intervals. Each interval and instruction is consumed at most once.
        for span in std::mem::take(&mut record.cleared) {
            let mut cursor = self
                .units
                .range(..span.start)
                .next_back()
                .map_or(span.start, |(_, &end)| span.start.max(end));
            for (&pc, &end) in self.units.range(span.start..span.end) {
                if cursor < pc {
                    record.cleared.push(Span {
                        start: cursor,
                        end: pc,
                    });
                }
                cursor = end;
            }
            if cursor < span.end {
                record.cleared.push(Span {
                    start: cursor,
                    end: span.end,
                });
            }
        }
        record.bodies.sort_unstable_by_key(|p| p.span.start);
        record.removed.sort_unstable();
        Definitions::build(record, info)
    }
}

/// Coalesce adjacent instructions only inside the same section. Addresses
/// must be ordered and disjoint (validated disassembly or a checked view).
pub(crate) fn ranges(
    sections: &[SectionInfo],
    spans: impl IntoIterator<Item = Span>,
) -> Result<Vec<Span>, String> {
    let mut out: Vec<Span> = Vec::new();
    for span in spans {
        if let Some(previous) = out.last_mut()
            && previous.end == span.start
            && span.section(sections)?.address <= previous.start
        {
            previous.end = span.end;
        } else {
            out.push(span);
        }
    }
    Ok(out)
}

fn selected_data(types: &ProjectTypes, span: Span, clear: bool) -> Result<Vec<u64>, String> {
    let store = types.store();
    if let Some((base, _, _)) = store.memory_at(span.start)
        && base < span.start
    {
        return Err(format!(
            "Select the whole typed object starting at {base:#x}"
        ));
    }
    let mut objects = Vec::new();
    for (&base, _) in store.memory_types().range(span.start..span.end) {
        if !clear {
            return Err(format!(
                "Clear the data object at {base:#x} first, or edit it with T"
            ));
        }
        let (_, _, size) = store.memory_at(base).ok_or("Missing typed object layout")?;
        if u64::from(size) > span.end - base {
            return Err(format!(
                "Select the complete {size}-byte object at {base:#x}"
            ));
        }
        objects.push(base);
    }
    Ok(objects)
}

impl Definitions {
    /// `known` includes all retained function views, including instruction
    /// streams hidden by another view in Program scope. No address is treated
    /// as owned merely because it is near a function entry.
    pub(crate) fn prepare<'a>(
        &self,
        mut info: BinaryInfo,
        mut types: ProjectTypes,
        change: Change,
        decoded: &[Instruction],
        known: impl Iterator<Item = &'a FunctionView> + Clone,
        label: Option<String>,
    ) -> Result<Prepared, String> {
        let mut builder = Builder::new(self);
        let mut replacement = BTreeMap::new();
        if let Some(selection) = change.selection() {
            selection.check(&info, decoded)?;
            for i in decoded {
                let span = Span::new(i.address, i.bytes.len() as u64)?;
                self.check_overlap(span)?;
                selected_data(&types, span, false)?;
                if matches!(change, Change::Disassemble(_)) && self.unit_at(i.address).is_some() {
                    return Err(format!("Code is already defined at {:#x}", i.address));
                }
                replacement.insert(span.start, span.end);
            }
        } else if !decoded.is_empty() {
            return Err("Unexpected instruction stream for this edit".into());
        }
        let mut function = None;
        let mut data_undo = None;
        // Collect only the edited function's old instructions. Two automatic
        // views can decode different streams at an offcut. Dropping one
        // owner must not pin its interpretation over a surviving view.
        let previous_owner = match change {
            Change::Remove(entry)
            | Change::Function {
                entry,
                create: false,
                ..
            } => Some(entry),
            _ => None,
        };
        let mut retained = BTreeMap::new();
        if let Some(entry) = previous_owner {
            for view in known.clone().filter(|v| v.address == entry) {
                for i in view.blocks.iter().flat_map(|block| &block.instructions) {
                    let span = Span::new(i.address, i.bytes.len() as u64)?;
                    retained.insert(span.start, span.end);
                }
            }
        }
        let mut found_code = false;
        for view in known {
            let other = previous_owner.is_some_and(|entry| entry != view.address);
            for i in view.blocks.iter().flat_map(|block| &block.instructions) {
                let span = Span::new(i.address, i.bytes.len() as u64)?;
                if other {
                    // One wider instruction can cover several old units.
                    // Keep exact shared units, removing each conflict once.
                    while let Some((&start, &end)) = retained.range(..span.end).next_back()
                        && end > span.start
                        && (start != span.start || end != span.end)
                    {
                        retained.remove(&start);
                    }
                }
                match change {
                    Change::Data { span: selected, .. } if selected.overlaps(span) => {
                        return Err(format!(
                            "Clear the instruction at {:#x} before defining data",
                            i.address
                        ));
                    }
                    Change::Clear(selected) if selected.overlaps(span) => {
                        if span.start < selected.start || span.end > selected.end {
                            return Err(format!(
                                "Select the complete instruction at {:#x}..{:#x}",
                                span.start, span.end
                            ));
                        }
                        found_code = true;
                    }
                    _ => {}
                }
                if let Some((&start, &end)) = replacement.range(..span.end).next_back()
                    && end > span.start
                {
                    if start != span.start || end != span.end {
                        return Err(format!(
                            "Selection cuts or overlaps the instruction at {:#x}..{:#x}",
                            span.start, span.end
                        ));
                    }
                    if matches!(change, Change::Disassemble(_)) {
                        return Err(format!(
                            "Instruction already decoded at {start:#x}. Clear it first"
                        ));
                    }
                    if let Change::Function { entry, .. } = change
                        && view.address != entry
                        && function_at(&info.functions, view.address).is_some()
                    {
                        return Err(format!(
                            "Instruction at {start:#x} belongs to function {:#x}. Edit that body first",
                            view.address
                        ));
                    }
                }
            }
        }
        for (start, end) in retained {
            // An existing offcut entry remains independent. Never pin an
            // ambiguous instruction across that entry when removing an owner.
            let n = info.functions.partition_point(|f| f.address < start);
            let next = n + usize::from(
                previous_owner == Some(start)
                    && info.functions.get(n).is_some_and(|f| f.address == start),
            );
            if info.functions.get(next).is_none_or(|f| f.address >= end) {
                builder.insert(Span { start, end })?;
            }
        }
        for (&start, &end) in &replacement {
            builder.insert(Span { start, end })?;
        }
        let address = match change {
            Change::Disassemble(_) => decoded[0].address,
            Change::Data { span, element } => {
                let abi = crate::project::type_abi(&info)?;
                if span.length() > MAX_BYTE_READ as u64 {
                    return Err(format!(
                        "Select at most {MAX_BYTE_READ} bytes to define data"
                    ));
                }
                span.section(&info.sections)?;
                selected_data(&types, span, false)?;
                if let Some((&pc, &end)) = self.0.units.range(..span.end).next_back()
                    && end > span.start
                {
                    return Err(format!(
                        "Clear the instruction at {pc:#x} before defining data"
                    ));
                }
                let unit = element
                    .layout(abi.organization())
                    .ok_or("Choose a fixed-size type")?
                    .size;
                if unit == 0 || !span.length().is_multiple_of(u64::from(unit)) {
                    return Err(format!(
                        "Select a multiple of {unit} bytes for {}",
                        element.name()
                    ));
                }
                let count = span.length() as u32 / unit;
                let mut ty = Ty::builtin(element);
                if count > 1 {
                    ty = Ty::array(ty, count);
                }
                builder.clear(span, &info.sections)?;
                let before = types.assignment_digest().to_owned();
                types.commit(abi, |edit| edit.set_memory_type(span.start, Some(ty)))?;
                data_undo = Some((types.assignment_digest().to_owned(), before));
                span.start
            }
            Change::Clear(span) => {
                let section = span.section(&info.sections)?;
                let objects = selected_data(&types, span, true)?;
                if span.length() > MAX_BYTE_READ as u64
                    && !types
                        .store()
                        .memory_at(span.start)
                        .is_some_and(|(base, _, n)| {
                            base == span.start && u64::from(n) == span.length()
                        })
                {
                    return Err(format!(
                        "Select at most {MAX_BYTE_READ} bytes or one whole object"
                    ));
                }
                if !objects.is_empty() {
                    let abi = crate::project::type_abi(&info)?;
                    let before = types.assignment_digest().to_owned();
                    types.commit(abi, |edit| {
                        for base in objects {
                            edit.set_memory_type(base, None)?;
                        }
                        Ok(())
                    })?;
                    data_undo = Some((types.assignment_digest().to_owned(), before));
                } else if !section.executable {
                    return Err("The selection is already undefined".into());
                }
                builder.clear(span, &info.sections)?;
                span.start
            }
            Change::Function { entry, create, .. } => {
                let position = info.functions.binary_search_by_key(&entry, |f| f.address);
                if create {
                    let Err(index) = position else {
                        return Err(format!(
                            "A function already starts at {entry:#x}. Choose Edit function body"
                        ));
                    };
                    let name = label
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| format!("FUN_{entry:08x}"));
                    info.functions.insert(
                        index,
                        FunctionInfo {
                            address: entry,
                            name,
                        },
                    );
                    function = Some(None);
                    builder.record.removed.retain(|&pc| pc != entry);
                } else if position.is_err() {
                    return Err(format!("No function starts at {entry:#x}"));
                }
                if !replacement.contains_key(&entry) {
                    return Err(format!(
                        "Include the entry instruction at {entry:#x} in the body"
                    ));
                }
                builder.record.bodies.retain(|p| p.entry != entry);
                let spans = ranges(
                    &info.sections,
                    replacement
                        .into_iter()
                        .map(|(start, end)| Span { start, end }),
                )?;
                builder
                    .record
                    .bodies
                    .extend(spans.into_iter().map(|span| Part { entry, span }));
                entry
            }
            Change::Remove(entry) => {
                let i = info
                    .functions
                    .binary_search_by_key(&entry, |f| f.address)
                    .map_err(|_| format!("No function starts at {entry:#x}"))?;
                function = Some(Some(info.functions.remove(i)));
                builder.record.bodies.retain(|p| p.entry != entry);
                builder.record.removed.push(entry);
                entry
            }
        };
        let next = builder.finish(&info)?;
        if self.digest() == next.digest() && data_undo.is_none() && !found_code {
            return Err("The listing already has these definitions".into());
        }
        let undo = Edit {
            address,
            before: self.clone(),
            function,
            types: data_undo,
        };
        Prepared::checked(info, next, types, address, Some(undo))
    }
}
