//! Atomic listing edits. Run on a background thread with immutable snapshots.
//! A failed proposal replaces neither the inventory nor any analyst work.
use super::*;
use crate::type_store::{BuiltinId, Ty, TypeRef, history::ProjectTypes};

#[derive(Clone, Debug)]
pub(crate) enum Change {
    Disassemble(Selection),
    Data {
        span: Span,
        element: BuiltinId,
    },
    Formatted(data::Formatted),
    Array {
        span: Span,
        element: TypeRef,
        dimensions: Vec<u32>,
    },
    Clear(Span),
    AllowAnalysis(Span),
    Function {
        entry: u64,
        create: bool,
        selection: Selection,
    },
    Remove(u64),
}

impl Change {
    fn storage(&self, types: &ProjectTypes, info: &BinaryInfo, span: Span) -> Result<Ty, String> {
        let abi = crate::project::type_abi(info)?;
        match self {
            Self::Formatted(item) => {
                item.validate(info)?;
                item.storage(u64::from(abi.organization().pointer_size()))
            }
            Self::Array {
                element,
                dimensions,
                ..
            } => {
                let mut layouts = types.store().layouts(abi);
                let mut ty = Ty::Ref(*element);
                let stride = layouts.of(&ty)?.size;
                if stride == 0 || !span.length().is_multiple_of(u64::from(stride)) {
                    return Err(format!(
                        "Select a multiple of the {stride}-byte element size"
                    ));
                }
                let count = span.length() as u32 / stride;
                if let Some(total) = data::element_count(dimensions)? {
                    if total != count {
                        return Err(format!(
                            "The selection holds exactly {count} elements of {stride} bytes each"
                        ));
                    }
                    for &n in dimensions.iter().rev() {
                        ty = Ty::array(ty, n);
                    }
                } else {
                    ty = Ty::array(ty, count);
                }
                if u64::from(layouts.of(&ty)?.size) != span.length() {
                    return Err("The array does not fill this selection".into());
                }
                Ok(ty)
            }
            Self::Data { element, .. } => {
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
                let ty = Ty::builtin(*element);
                Ok(if count > 1 { Ty::array(ty, count) } else { ty })
            }
            _ => unreachable!("only a data edit needs storage"),
        }
    }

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
    scope: Scope,
    before: Arc<[u8]>,
    prior_digest: String,
    function: Option<Option<FunctionInfo>>,
    types: Option<crate::type_store::history::Step>,
    expected: String,
}

impl Edit {
    pub(crate) fn bytes(&self) -> usize {
        self.before.len()
            + self.scope.bytes()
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

    pub(crate) fn restores_function(&self) -> bool {
        matches!(self.function, Some(Some(_)))
    }

    pub(crate) fn applies_to(&self, defs: &Definitions, types: &ProjectTypes, redo: bool) -> bool {
        defs.digest() == self.expected
            && self
                .types
                .as_ref()
                .is_none_or(|id| Some(id) == types.step(redo))
    }

    /// Capture only the entry affected by this step. Discoveries and names
    /// outside it may have changed since the original transaction.
    pub(crate) fn inverse(&self, defs: &Definitions, info: &BinaryInfo) -> Self {
        Self {
            address: self.address,
            scope: self.scope.clone(),
            before: defs.0.encoded.clone(),
            prior_digest: defs.digest().to_owned(),
            function: self
                .function
                .as_ref()
                .map(|_| function_at(&info.functions, self.address).cloned()),
            types: self.types.clone(),
            expected: self.prior_digest.clone(),
        }
    }

    pub(crate) fn undo(&self, info: BinaryInfo, types: ProjectTypes) -> Result<Prepared, String> {
        self.restore(info, types, false)
    }

    pub(crate) fn restore(
        &self,
        mut info: BinaryInfo,
        mut types: ProjectTypes,
        redo: bool,
    ) -> Result<Prepared, String> {
        if let Some(step) = &self.types {
            if types.step(redo) != Some(step) {
                return Err(
                    "Data types changed since this edit. Restore the latest project change first"
                        .into(),
                );
            }
            let abi = crate::project::type_abi(&info)?;
            let restored = if redo {
                types.redo(abi)?
            } else {
                types.undo(abi)?
            };
            if !restored || types.step(!redo) != Some(step) {
                return Err("The requested type history is no longer available".into());
            }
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
        let before = if self.before.is_empty() {
            Definitions::default()
        } else {
            Definitions::decode(&self.before, &info)?
        };
        let mut prepared =
            Prepared::checked(info, before, types, self.address, self.scope.clone(), None)?;
        prepared.redo = redo;
        Ok(prepared)
    }
}

pub(crate) struct Prepared {
    pub(crate) definitions: Definitions,
    pub(crate) scope: Scope,
    pub(crate) impact: Impact,
    pub(crate) inventory: (String, String),
    pub(crate) refresh: Option<Box<crate::discovery::Refresh>>,
    pub(crate) types: ProjectTypes,
    pub(crate) functions: Vec<FunctionInfo>,
    pub(crate) address: u64,
    pub(crate) undo: Option<Edit>,
    pub(crate) redo: bool,
}

impl Prepared {
    fn checked(
        info: BinaryInfo,
        definitions: Definitions,
        types: ProjectTypes,
        address: u64,
        scope: Scope,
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
            scope,
            impact: Impact::default(),
            inventory: crate::function_results::inventory_digests(&info.functions),
            refresh: None,
            types,
            functions: info.functions,
            address,
            undo,
            redo: false,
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
        if section.executable && !section.backs(span.start, span.length()) {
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
            if s.end < span.start
                || s.start > span.end
                || s.start < section.address
                || s.end - section.address > section.size
            {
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

    fn allow_analysis(&mut self, span: Span) -> Result<(), String> {
        let i = self.record.cleared.partition_point(|s| s.end <= span.start);
        let previous = self
            .record
            .cleared
            .get(i)
            .copied()
            .filter(|s| s.start <= span.start && span.end <= s.end)
            .ok_or("Select only bytes explicitly marked undefined")?;
        self.record.cleared.splice(
            i..=i,
            [
                Span {
                    start: previous.start,
                    end: span.start,
                },
                Span {
                    start: span.end,
                    end: previous.end,
                },
            ]
            .into_iter()
            .filter(|s| s.start < s.end),
        );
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
        let scope = Scope::changed(self, &change, decoded)?;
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
                    Change::Data { span: selected, .. }
                    | Change::Array { span: selected, .. }
                    | Change::Formatted(data::Formatted { span: selected, .. })
                        if selected.overlaps(span) =>
                    {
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
            Change::Data { span, .. }
            | Change::Array { span, .. }
            | Change::Formatted(data::Formatted { span, .. }) => {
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
                let ty = change.storage(&types, &info, span)?;
                if let Change::Formatted(item) = change {
                    builder.record.formats.push(item);
                    builder
                        .record
                        .formats
                        .sort_unstable_by_key(|d| d.span.start);
                }
                if span.section(&info.sections)?.executable {
                    builder.clear(span, &info.sections)?;
                }
                types.commit(abi, |edit| edit.set_memory_type(span.start, Some(ty)))?;
                data_undo = Some(types.step(false).ok_or("Missing data history")?.clone());
                span.start
            }
            Change::AllowAnalysis(span) => {
                span.section(&info.sections)?;
                selected_data(&types, span, false)?;
                builder.allow_analysis(span)?;
                span.start
            }
            Change::Clear(span) => {
                span.section(&info.sections)?;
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
                    types.commit(abi, |edit| {
                        for base in objects {
                            edit.set_memory_type(base, None)?;
                        }
                        Ok(())
                    })?;
                    data_undo = Some(types.step(false).ok_or("Missing data history")?.clone());
                    builder
                        .record
                        .formats
                        .retain(|d| !span.contains(d.span.start));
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
            scope: scope.clone(),
            before: self.0.encoded.clone(),
            prior_digest: self.digest().to_owned(),
            function,
            types: data_undo,
            expected: next.digest().to_owned(),
        };
        Prepared::checked(info, next, types, address, scope, Some(undo))
    }
}
