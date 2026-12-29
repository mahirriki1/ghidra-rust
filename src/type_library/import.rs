//! Resolve a batch against one immutable snapshot. Compute all identities
//! before copying the first record so cycles and forward references work.
use super::{Catalog, graph};
use crate::{
    project::ProjectData,
    type_store::{
        Abi, CategoryId, Kind, TypeId, TypeRecord, TypeRef, TypeStore,
        conflict::{ConflictNames, ConflictPolicy, ConflictResult, resolve_distinct},
        for_each_ref,
        history::{ProjectTypes, TypeEdit},
    },
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Clone, Debug)]
pub struct ImportOptions {
    pub destination: CategoryId,
    pub selected: BTreeSet<TypeId>,
    pub policy: ConflictPolicy,
    pub overrides: BTreeMap<TypeId, ConflictPolicy>,
}

impl ImportOptions {
    fn distinct(&self, record: &TypeRecord, old: Option<&TypeRecord>) -> ImportRow {
        let mut row = ImportRow {
            incoming: record.id,
            local: TypeId(0),
            existing: old.map(|r| r.id),
            decision: Decision::Add,
            dependency: !self.selected.contains(&record.id),
        };
        let Some(old) = old else { return row };
        let policy = self
            .overrides
            .get(&record.id)
            .copied()
            .unwrap_or(self.policy);
        row.local = old.id;
        // A literal Foo_conflict2 and an alias generated for Foo are unrelated,
        // even when both are structures with the same displayed name.
        let automatic = policy == ConflictPolicy::ReplaceEmptyOrRenameAndAdd;
        row.decision = if automatic && old.logical_name() != record.logical_name() {
            Decision::Rename
        } else {
            match resolve_distinct(policy, Some(&record.kind), Some(&old.kind)) {
                ConflictResult::RenameAndAdd => Decision::Rename,
                ConflictResult::UseExisting => Decision::Keep,
                ConflictResult::ReplaceExisting
                    if automatic && matches!(old.kind, Kind::Opaque(_)) =>
                {
                    Decision::Complete
                }
                ConflictResult::ReplaceExisting => Decision::Replace,
            }
        };
        row
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Add,
    Rename,
    Complete,
    Replace,
    Reuse,
    Keep,
    ProjectDependency,
}

impl Decision {
    pub fn changes_project(self) -> bool {
        matches!(
            self,
            Self::Add | Self::Rename | Self::Complete | Self::Replace
        )
    }
}

#[derive(Clone, Debug)]
pub struct ImportRow {
    pub incoming: TypeId,
    pub local: TypeId,
    pub existing: Option<TypeId>,
    pub decision: Decision,
    pub dependency: bool,
}

#[derive(Debug)]
pub struct ImportPlan {
    before: ProjectTypes,
    pub(crate) after: ProjectTypes,
    abi: Abi,
    pub rows: Vec<ImportRow>,
}

impl ImportPlan {
    pub fn result(&self) -> &ProjectTypes {
        &self.after
    }

    pub fn changes(&self) -> usize {
        self.rows
            .iter()
            .filter(|r| r.decision.changes_project())
            .count()
    }

    /// The exact reviewed batch is one undo step. The project rechecks
    /// assignment spans and invalidates its derived results on publication.
    pub fn apply(self, project: &mut ProjectData) -> Result<(), String> {
        project.change_types(|types, abi| {
            if !self.before.same_snapshot(types) || abi != self.abi {
                return Err("The project changed. Preview this import again.".into());
            }
            *types = self.after;
            Ok(())
        })
    }
}

impl Catalog {
    pub fn all(&self, destination: CategoryId) -> ImportOptions {
        ImportOptions {
            destination,
            selected: self.ids().collect(),
            policy: if self.is_debug_source() {
                ConflictPolicy::RenameAndAdd
            } else {
                ConflictPolicy::ReplaceEmptyOrRenameAndAdd
            },
            overrides: BTreeMap::new(),
        }
    }

    pub fn preview(
        &self,
        project: &ProjectTypes,
        abi: Abi,
        options: &ImportOptions,
    ) -> Result<ImportPlan, String> {
        project.check_abi(abi)?;
        if self.abi != abi {
            return Err(format!(
                "ABI mismatch. Source uses {:?}, project uses {abi:?}",
                self.abi
            ));
        }
        if self.binding.as_ref().is_some_and(|(base, folder)| {
            !base.same_snapshot(project) || *folder != options.destination
        }) {
            return Err("Project or destination changed. Parse the headers again.".into());
        }
        if options.selected.is_empty()
            || options
                .selected
                .iter()
                .any(|id| !self.sources.contains_key(id))
        {
            return Err("Select at least one source definition".into());
        }
        let target = project.store();
        let folders = existing_folders(&self.store, target, options.destination)?;
        let choices = self.decisions(target, options, &folders)?;
        let mut after = project.clone();
        let (rows, _) = after.commit(abi, |edit| {
            let mut rows = Vec::with_capacity(choices.len());
            let mut next = edit.store().next_type_id().0;
            let mut ids = BTreeMap::new();
            for (id, mut row) in choices {
                if matches!(row.decision, Decision::Add | Decision::Rename) {
                    row.local = TypeId(next);
                    next = next.checked_add(1).ok_or("Type identities exhausted")?;
                }
                ids.insert(id, row.local);
                rows.push(row);
            }
            self.copy(edit, options, &rows, &ids, folders)?;
            Ok(rows)
        })?;
        Ok(ImportPlan {
            before: project.clone(),
            after,
            abi,
            rows,
        })
    }

    fn decisions(
        &self,
        target: &TypeStore,
        options: &ImportOptions,
        folders: &BTreeMap<CategoryId, CategoryId>,
    ) -> Result<BTreeMap<TypeId, ImportRow>, String> {
        let existing = target.import_hashes(&BTreeMap::new())?;
        let mut incoming = self.store.import_hashes(&BTreeMap::new())?;
        // One graph hash per record, including every reachable definition.
        // Visiting each pair's whole graph separately would be quadratic on
        // large chains. Conflict aliases use their full logical names here.
        let mut matches = BTreeMap::new();
        for r in target.records() {
            matches.entry((r.category, existing[&r.id])).or_insert(r.id);
        }
        let collision = |r: &TypeRecord| target.find(*folders.get(&r.category)?, &r.name);
        let equivalent = |r: &TypeRecord, hash: [u8; 32]| {
            collision(r)
                .filter(|old| existing[&old.id] == hash)
                .map(|old| old.id)
                .or_else(|| matches.get(&(*folders.get(&r.category)?, hash)).copied())
        };
        // After explicitly keeping a local child (including a definition
        // that satisfies a forward), its parents can match earlier copies.
        let mut retained = BTreeMap::new();
        for r in self.store.records() {
            if self.pinned.contains_key(&r.id) || equivalent(r, incoming[&r.id]).is_some() {
                continue;
            }
            let row = options.distinct(r, collision(r));
            if row.decision == Decision::Keep {
                retained.insert(r.id, existing[&row.local]);
            }
        }
        if !retained.is_empty() {
            incoming = self.store.import_hashes(&retained)?;
        }

        // Only reachable replacements can invalidate prior matches. Walk
        // reverse project edges once, reconsidering each affected source
        // row at most once. A kept or reused row needs no incoming children.
        let mut parents = BTreeMap::<TypeId, Vec<TypeId>>::new();
        for record in target.records() {
            for_each_ref(&record.kind, &mut |r| {
                if let TypeRef::User(child) = r {
                    parents.entry(child).or_default().push(record.id);
                }
            });
        }
        let mut rows = BTreeMap::new();
        let mut reused = BTreeMap::<TypeId, Vec<TypeId>>::new();
        let mut invalidated = BTreeSet::new();
        let mut needed = options.selected.clone();
        let mut pending: VecDeque<_> = needed.iter().copied().collect();
        while let Some(id) = pending.pop_front() {
            let record = self.store.get(id).expect("validated source dependency");
            let mut row = options.distinct(record, collision(record));
            if let Some(&local) = self.pinned.get(&id) {
                row.local = local;
                row.existing = Some(local);
                row.decision = Decision::ProjectDependency;
            } else if !retained.contains_key(&id)
                && let Some(local) = equivalent(record, incoming[&id])
                && !invalidated.contains(&local)
            {
                row.local = local;
                row.existing = Some(local);
                row.decision = Decision::Reuse;
                reused.entry(local).or_default().push(id);
            }
            if row.decision.changes_project() {
                for_each_ref(&record.kind, &mut |r| {
                    if let TypeRef::User(child) = r
                        && needed.insert(child)
                    {
                        pending.push_back(child);
                    }
                });
            }
            if matches!(row.decision, Decision::Replace | Decision::Complete) {
                let mut changed = vec![row.local];
                while let Some(local) = changed.pop() {
                    if invalidated.insert(local) {
                        pending.extend(reused.remove(&local).unwrap_or_default());
                        changed.extend(parents.remove(&local).unwrap_or_default());
                    }
                }
            }
            rows.insert(id, row);
        }
        Ok(rows)
    }

    fn copy(
        &self,
        edit: &mut TypeEdit<'_>,
        options: &ImportOptions,
        rows: &[ImportRow],
        ids: &BTreeMap<TypeId, TypeId>,
        mut folders: BTreeMap<CategoryId, CategoryId>,
    ) -> Result<(), String> {
        let mut reserved = BTreeMap::<CategoryId, BTreeSet<String>>::new();
        for r in edit.store().records() {
            reserved
                .entry(r.category)
                .or_default()
                .insert(r.name.clone());
        }
        for row in rows.iter().filter(|r| r.decision.changes_project()) {
            let r = self.store.get(row.incoming).expect("catalog record");
            for id in graph::ancestors(&self.store, r.category) {
                if !folders.contains_key(&id) {
                    let category = self.store.category(id).expect("catalog category");
                    let parent = folders[&category.parent];
                    folders.insert(id, edit.add_category(parent, &category.name)?);
                }
            }
            // Never allocate a generated name that would shadow a later
            // literal declaration, even if the latter is not a dependency.
            reserved
                .entry(folders[&r.category])
                .or_default()
                .insert(r.name.clone());
        }
        let mut allocators = BTreeMap::new();
        for row in rows.iter().filter(|r| r.decision.changes_project()) {
            let mut r = self
                .store
                .get(row.incoming)
                .expect("catalog record")
                .clone();
            r.category = folders[&r.category];
            if row.decision == Decision::Rename {
                let taken = &reserved[&r.category];
                let names = allocators
                    .entry(r.category)
                    .or_insert_with(|| ConflictNames::new(|name| taken.contains(name)));
                let name = names.assign(r.logical_name())?;
                r.name = name.display;
                r.conflict_base = name.conflict_base;
            }
            graph::remap(&mut r.kind, ids)?;
            r.revision = 0;
            if matches!(row.decision, Decision::Replace | Decision::Complete) {
                r.id = row.local;
                edit.replace(r)?;
            } else if edit.insert(r)? != row.local {
                return Err("Import identity allocation changed".into());
            }
            let mut entry = self.sources[&row.incoming].clone();
            entry.revision = edit
                .store()
                .get(row.local)
                .expect("installed type")
                .revision;
            edit.record_source(row.local, entry);
        }
        debug_assert_eq!(folders[&CategoryId::ROOT], options.destination);
        Ok(())
    }
}

/// Match existing category paths beneath the chosen destination. Only
/// create missing paths after pruning definitions the user chose to keep.
fn existing_folders(
    source: &TypeStore,
    target: &TypeStore,
    destination: CategoryId,
) -> Result<BTreeMap<CategoryId, CategoryId>, String> {
    if destination != CategoryId::ROOT && target.category(destination).is_none() {
        return Err("Unknown destination category".into());
    }
    let mut folders = BTreeMap::from([(CategoryId::ROOT, destination)]);
    let children: BTreeMap<_, _> = target
        .categories()
        .map(|c| ((c.parent, c.name.as_str()), c.id))
        .collect();
    for category in source.categories() {
        let mut parent = destination;
        for id in graph::ancestors(source, category.id) {
            let name = &source.category(id).expect("validated source").name;
            let Some(&child) = children.get(&(parent, name.as_str())) else {
                break;
            };
            folders.insert(id, child);
            parent = child;
        }
    }
    Ok(folders)
}
