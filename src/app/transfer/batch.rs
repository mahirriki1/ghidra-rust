//! An accepted import is one undo step. Preflight the complete resulting
//! session off-thread and retain only the changed records for undo/redo.
use super::*;

const MAX_BATCH_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone)]
struct Record {
    address: u64,
    note: Option<Annotation>,
    // Present only when this batch renames an actual inventory function.
    name: Option<String>,
}

impl Record {
    fn bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.note.as_ref().map_or(0, Annotation::bytes)
            + self.name.as_ref().map_or(0, String::len)
    }
}

#[derive(Clone)]
pub(in crate::app) struct Batch {
    changes: Vec<Record>,
    pub(super) fields: usize,
}

impl Batch {
    pub(in crate::app) fn bytes(&self) -> usize {
        self.changes.iter().map(Record::bytes).sum()
    }

    pub(in crate::app) fn affected(&self) -> impl Iterator<Item = u64> + '_ {
        self.changes.iter().map(|item| item.address)
    }

    /// Most reviews only need the exact function entries carrying tags or
    /// colors. A rename additionally needs the full replay name budget.
    pub(super) fn inventory(info: &BinaryInfo, proposals: &[Proposal]) -> BinaryInfo {
        let mut snapshot = info_without_functions(info);
        for proposal in proposals {
            let slot = proposal.value.slot();
            if slot != Slot::Label && !slot.function_only() {
                continue;
            }
            let Some(function) = function_at(&info.functions, proposal.address) else {
                continue;
            };
            if slot == Slot::Label {
                snapshot.functions.clone_from(&info.functions);
                return snapshot;
            }
            snapshot.functions.push(function.clone());
        }
        snapshot.functions.sort_unstable_by_key(|f| f.address);
        snapshot.functions.dedup_by_key(|f| f.address);
        snapshot
    }

    pub(super) fn prepare(
        mut info: BinaryInfo,
        mut session: Session,
        proposals: Vec<Proposal>,
    ) -> Result<Self, String> {
        if proposals.is_empty()
            || proposals.len() > MAX_FIELDS
            || info.sha256 != session.binary_sha256
        {
            return Err("Invalid transfer selection".into());
        }
        let ranges = crate::selection::MappedRanges::new(&info.sections)?;
        let fields = proposals.len();
        let mut changed = BTreeMap::new();
        let mut before_bytes = 0usize;
        let mut renamed = false;
        for proposal in proposals {
            let address = proposal.address;
            let slot = proposal.value.slot();
            if !ranges.contains(address)
                || !proposal.value.valid()
                || (slot.function_only() && function_at(&info.functions, address).is_none())
            {
                return Err(format!("Invalid annotation at {address:#x}"));
            }
            let name = changed.entry(address).or_insert_with(|| {
                before_bytes = before_bytes.saturating_add(
                    std::mem::size_of::<Record>()
                        + session
                            .annotations
                            .get(&address)
                            .map_or(0, Annotation::bytes),
                );
                None
            });
            if let Field::Label(label) = &proposal.value
                && let Ok(index) = info.functions.binary_search_by_key(&address, |f| f.address)
            {
                let function = &mut info.functions[index];
                before_bytes = before_bytes.saturating_add(function.name.len());
                function.name.clone_from(label);
                *name = Some(label.clone());
                renamed = true;
            }
            proposal
                .value
                .write(session.annotations.entry(address).or_default());
        }
        session.upgrade_version();
        session.validate_ranges(&info.sections, &info.architecture)?;
        session.checked_json()?;
        if renamed {
            // The worker's names are bounded even when an older project has
            // longer display symbols. Check the actual replay projection.
            for f in &mut info.functions {
                f.name.truncate(inventory_name(&f.name).len());
            }
            validate_functions(&info.functions, MAX_FUNCTION_NAME_BYTES, true)?;
        }
        let changes = changed
            .into_iter()
            .map(|(address, name)| Record {
                address,
                name,
                note: session.annotations.remove(&address),
            })
            .collect();
        let batch = Self { fields, changes };
        if before_bytes > MAX_BATCH_BYTES || batch.bytes() > MAX_BATCH_BYTES {
            return Err("The edit is too large for one undo step. Review fewer addresses.".into());
        }
        Ok(batch)
    }
}

impl DesktopApp {
    /// The caller owns the checked binding (or an edit from this program's
    /// chronological history). Exchange in place, preserving decoded data,
    /// signatures, other annotations and the active selection.
    pub(in crate::app) fn swap_annotations(
        &mut self,
        mut batch: Batch,
        ctx: &egui::Context,
    ) -> Edit {
        let session = self.session.as_mut().expect("open session");
        let mut renamed = Vec::new();
        for change in &mut batch.changes {
            let pc = change.address;
            change.note = match change.note.take() {
                Some(next) => session.annotations.insert(pc, next),
                None => session.annotations.remove(&pc),
            };
            if self.comment_draft_address == Some(pc) {
                self.analyst.refresh_after_transfer(
                    ctx,
                    &mut self.comment_edit,
                    change.note.as_ref(),
                    session.annotations.get(&pc),
                );
            }
            if let Some(name) = &mut change.name
                && let Some(info) = self.info.as_mut()
                && let Ok(index) = info.functions.binary_search_by_key(&pc, |f| f.address)
            {
                std::mem::swap(name, &mut info.functions[index].name);
                renamed.push(pc);
            }
        }
        session.upgrade_version();
        self.program.evidence.replace_annotations();
        self.annotation_edited();
        if !renamed.is_empty() {
            if self
                .view()
                .is_some_and(|view| renamed.binary_search(&view.address).is_ok())
            {
                self.editor_address = None;
            }
            // prepare() emitted records from an ordered map. Keep the same
            // address order through Apply, Undo and Redo.
            self.function_names_edited(&renamed);
            self.clear_decompilation();
            // One normal replay binds the entire new inventory. Sending one
            // Rename request per proposal would overflow the worker queue.
            if let Some(path) = self.binary_path.clone() {
                let follow = self.view().map(|view| Request::Graph {
                    address: view.address,
                });
                self.start_open(path, true, follow, ctx);
            }
        }
        Edit {
            batch: Some(batch),
            ..Default::default()
        }
    }
}
