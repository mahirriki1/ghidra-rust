//! Project-local transactions. Only validated states are shared with save jobs.
use super::sources::{self, Provenance, Sources};
use super::{Abi, Category, CategoryId, MAX_STORE_BYTES, Ty, TypeId, TypeRecord, TypeStore};
use crate::semantic::LocalIdentity;
use sha2::{Digest, Sha256};
use std::{collections::VecDeque, sync::Arc};

const MAX_HISTORY: usize = 32;
const HISTORY_BYTES: usize = 2 * MAX_STORE_BYTES;

#[derive(Clone, Debug, Default)]
pub struct ProjectTypes {
    current: Arc<TypeStore>,
    // The container matters even with no assignments (e.g. i386 long double).
    // Empty, never-edited projects acquire their ABI on first publication.
    abi: Option<Abi>,
    sources: Arc<Sources>,
    // A prototype can be the first use of a definition, long after the
    // manager closes. Prepare its immutable replay bytes and transitive
    // record hashes during validation, never while rendering the UI.
    payload: Option<Arc<Payload>>,
    // Encoded snapshots bound retained history even for large records. Cloning
    // a project for a save shares these allocations. History stays in memory.
    undo: VecDeque<Snapshot>,
    redo: VecDeque<Snapshot>,
}

/// Both directions of one edit share this identity. Encoded bytes are not
/// a reliable history key because undo retains the highest allocated IDs.
#[derive(Clone, Debug, Default)]
pub(crate) struct Step(Arc<()>);

impl PartialEq for Step {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

#[derive(Clone, Debug)]
struct Snapshot {
    step: Step,
    store: Arc<[u8]>,
    sources: Option<Arc<[u8]>>,
}

impl Snapshot {
    fn len(&self) -> usize {
        self.store.len() + self.sources.as_deref().map_or(0, <[u8]>::len)
    }
}

#[derive(Debug)]
struct Payload {
    bytes: Arc<[u8]>,
    digest: String,
    hashes: super::hash::Hashes,
}

impl Payload {
    // Prepare canonical replay bytes and prototype hashes before mutating
    // either history stack. Provenance stays with the desktop snapshots.
    fn prepare(store: &TypeStore, bytes: Vec<u8>) -> Result<Option<Arc<Self>>, String> {
        if store.is_empty() && !store.has_assignments() {
            return Ok(None);
        }
        Ok(Some(Arc::new(Self {
            digest: format!("{:x}", Sha256::digest(&bytes)),
            bytes: bytes.into(),
            hashes: store.content_hashes()?,
        })))
    }
}

/// A transaction can change records but cannot replace the ID allocator.
pub struct TypeEdit<'a>(&'a mut TypeStore, &'a mut Arc<Sources>);

impl TypeEdit<'_> {
    pub fn store(&self) -> &TypeStore {
        self.0
    }
    pub fn add_category(&mut self, parent: CategoryId, name: &str) -> Result<CategoryId, String> {
        self.0.add_category(parent, name)
    }
    /// Rename and move atomically. Either change alone could collide with a sibling.
    pub fn update_category(
        &mut self,
        id: CategoryId,
        parent: CategoryId,
        name: &str,
    ) -> Result<(), String> {
        let old = self.0.category(id).ok_or("Unknown category")?;
        self.0.check_category_placement(id, parent, name)?;
        let moved = old.parent != parent;
        let updated = Category {
            id,
            parent,
            name: name.to_owned(),
        };
        let previous = self
            .0
            .categories
            .insert(id, updated)
            .expect("checked category");
        // A whole subtree can push a descendant past the nesting limit.
        // Restore the original link even if the caller handles the error.
        if moved
            && self
                .0
                .categories()
                .any(|c| self.0.category_depth(c.id).is_none())
        {
            self.0.categories.insert(id, previous);
            return Err(
                "Moving this category would create a cycle or exceed the nesting limit".into(),
            );
        }
        Ok(())
    }
    pub fn remove_category(&mut self, id: CategoryId) -> Result<(), String> {
        self.0.category(id).ok_or("Unknown category")?;
        if self.0.categories().any(|c| c.parent == id) || self.0.records().any(|r| r.category == id)
        {
            return Err("Only empty categories can be deleted".into());
        }
        self.0.categories.remove(&id);
        Ok(())
    }
    pub fn insert(&mut self, record: TypeRecord) -> Result<TypeId, String> {
        self.0.insert(record)
    }
    pub fn replace(&mut self, record: TypeRecord) -> Result<(), String> {
        self.0.replace(record)
    }
    pub fn rename(&mut self, id: TypeId, name: &str) -> Result<(), String> {
        self.0.rename(id, name)
    }
    pub fn remove(&mut self, id: TypeId) -> Result<TypeRecord, String> {
        let record = self.0.remove(id).ok_or("Unknown type")?;
        if self.1.contains_key(&id) {
            Arc::make_mut(self.1).remove(&id);
        }
        Ok(record)
    }

    pub(crate) fn record_source(&mut self, id: TypeId, entry: Provenance) {
        Arc::make_mut(self.1).insert(id, entry);
    }

    /// Assign or replace the type of this exact semantic identity. Pass
    /// `None` to clear it. Storage width is checked after all edits.
    pub fn set_local_type(
        &mut self,
        identity: LocalIdentity,
        ty: Option<Ty>,
    ) -> Result<(), String> {
        self.0.assignments.set_local(identity, ty)
    }

    /// Set or clear the object starting at this address. A replacement can
    /// resize it if the resulting span fits and overlaps no other object.
    pub fn set_memory_type(&mut self, address: u64, ty: Option<Ty>) -> Result<(), String> {
        self.0.assignments.set_memory(address, ty)
    }
}

impl ProjectTypes {
    pub(crate) fn check_abi(&self, abi: Abi) -> Result<(), String> {
        if let Some(bound) = self.abi
            && bound != abi
        {
            return Err(format!(
                "ABI mismatch. Project types use {bound:?}, requested {abi:?}"
            ));
        }
        Ok(())
    }

    pub fn store(&self) -> &TypeStore {
        &self.current
    }

    pub fn provenance(&self, id: TypeId) -> Option<&Provenance> {
        self.sources.get(&id)
    }

    pub(crate) fn encoded_sources(&self, abi: Abi) -> Result<Option<Vec<u8>>, String> {
        self.check_abi(abi)?;
        sources::encode(self.store(), &self.sources, abi)
    }

    pub(crate) fn load_sources(&mut self, bytes: &[u8], abi: Abi) -> Result<(), String> {
        self.check_abi(abi)?;
        let sources = sources::decode(bytes, self.store(), abi)?;
        // Ensure a noncanonical document fits after normalisation as well.
        sources::encode(self.store(), &sources, abi)?;
        self.sources = Arc::new(sources);
        Ok(())
    }

    fn snapshot(&self, abi: Abi, step: Step) -> Result<Snapshot, String> {
        Ok(Snapshot {
            step,
            store: self.encoded(abi)?,
            sources: self.encoded_sources(abi)?.map(Into::into),
        })
    }

    pub fn assignment_bytes(&self) -> Option<Arc<[u8]>> {
        self.payload
            .as_ref()
            .filter(|_| self.current.has_assignments())
            .map(|p| p.bytes.clone())
    }

    pub fn assignment_digest(&self) -> &str {
        self.payload
            .as_ref()
            .filter(|_| self.current.has_assignments())
            .map_or("", |p| &p.digest)
    }

    pub(crate) fn replay(&self, definitions: bool) -> Option<(Arc<[u8]>, String)> {
        let payload = self.payload.as_ref()?;
        (definitions || self.current.has_assignments())
            .then(|| (payload.bytes.clone(), payload.digest.clone()))
    }

    pub(crate) fn type_hash(&self, id: TypeId) -> Option<&[u8; 32]> {
        self.payload.as_ref()?.hashes.get(&id)
    }

    pub(crate) fn encoded(&self, abi: Abi) -> Result<Arc<[u8]>, String> {
        self.check_abi(abi)?;
        match &self.payload {
            Some(p) => Ok(p.bytes.clone()),
            None => Ok(self.current.encode(abi)?.into()),
        }
    }

    /// A stale job must be rejected even after an undo to identical content.
    pub(crate) fn same_snapshot(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.current, &other.current) && Arc::ptr_eq(&self.sources, &other.sources)
    }

    pub fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }

    /// The byte cap can evict a type snapshot before the desktop's own
    /// history limit. Listing commands must retire dependent undo steps too.
    pub(crate) fn undo_depth(&self) -> usize {
        self.undo.len()
    }

    pub(crate) fn redo_depth(&self) -> usize {
        self.redo.len()
    }

    pub(crate) fn step(&self, redo: bool) -> Option<&Step> {
        let stack = if redo { &self.redo } else { &self.undo };
        stack.back().map(|snapshot| &snapshot.step)
    }

    pub(crate) fn discard_redo(&mut self) {
        self.redo.clear();
    }

    pub fn can_redo(&self) -> bool {
        !self.redo.is_empty()
    }

    pub(crate) fn pristine(&self) -> bool {
        self.current.next_id == 1
            && self.current.next_category == 1
            && !self.current.has_assignments()
    }

    pub(crate) fn loaded(bytes: &[u8], abi: Abi) -> Result<Self, String> {
        let store = TypeStore::decode(bytes, abi)?;
        // A valid external document need not have canonical ordering or
        // spacing. Never forward unnormalized project bytes to a worker.
        Ok(Self {
            abi: Some(abi),
            payload: Payload::prepare(&store, store.encode(abi)?)?,
            current: Arc::new(store),
            ..Self::default()
        })
    }

    pub(crate) fn commit<T>(
        &mut self,
        abi: Abi,
        edit: impl FnOnce(&mut TypeEdit<'_>) -> Result<T, String>,
    ) -> Result<(T, bool), String> {
        self.check_abi(abi)?;
        let mut next = (*self.current).clone();
        let mut sources = self.sources.clone();
        let result = edit(&mut TypeEdit(&mut next, &mut sources))?;
        let after = next.encode(abi)?;
        let after_sources = sources::encode(&next, &sources, abi)?;
        let before = self.snapshot(abi, Step::default())?;
        if before.store.as_ref() == after && before.sources.as_deref() == after_sources.as_deref() {
            return Ok((result, false));
        }
        let payload = Payload::prepare(&next, after)?;
        self.redo.clear();
        self.undo.push_back(before);
        self.trim_history(true);
        self.abi = Some(abi);
        self.sources = sources;
        self.payload = payload;
        self.current = Arc::new(next);
        Ok((result, true))
    }

    pub(crate) fn undo(&mut self, abi: Abi) -> Result<bool, String> {
        self.restore(abi, false)
    }

    pub(crate) fn redo(&mut self, abi: Abi) -> Result<bool, String> {
        self.restore(abi, true)
    }

    fn restore(&mut self, abi: Abi, redo: bool) -> Result<bool, String> {
        self.check_abi(abi)?;
        let source = if redo { &self.redo } else { &self.undo };
        let Some(bytes) = source.back() else {
            return Ok(false);
        };
        let mut restored = TypeStore::decode(&bytes.store, abi)?;
        let sources = bytes
            .sources
            .as_deref()
            .map(|s| sources::decode(s, &restored, abi))
            .transpose()?
            .unwrap_or_default();
        // Undo must never allow a stale handle to alias a later allocation.
        restored.next_id = self.current.next_id;
        restored.next_category = self.current.next_category;
        // The larger counters can push a near-limit store over its byte cap.
        let after = restored.encode(abi)?;
        let before = self.snapshot(abi, bytes.step.clone())?;
        let payload = Payload::prepare(&restored, after)?;
        let (from, to) = if redo {
            (&mut self.redo, &mut self.undo)
        } else {
            (&mut self.undo, &mut self.redo)
        };
        from.pop_back();
        to.push_back(before);
        self.trim_history(redo);
        self.sources = Arc::new(sources);
        self.payload = payload;
        self.current = Arc::new(restored);
        Ok(true)
    }

    fn trim_history(&mut self, preserve_undo: bool) {
        // A history step can replace a small snapshot with a much larger one.
        // Evict the most distant state first, preserving the immediate reverse.
        while self.undo.len() + self.redo.len() > MAX_HISTORY
            || self
                .undo
                .iter()
                .chain(&self.redo)
                .map(Snapshot::len)
                .sum::<usize>()
                > HISTORY_BYTES
        {
            if self.undo.len() > self.redo.len()
                || (self.undo.len() == self.redo.len() && !preserve_undo)
            {
                self.undo.pop_front();
            } else {
                self.redo.pop_front();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::type_store::{BuiltinId, Composite, Field, Kind, MAX_CATEGORY_DEPTH, Ty};

    const ABI: Abi = Abi::X64Gcc;
    const ROOT: CategoryId = CategoryId::ROOT;

    fn insert_node(edit: &mut TypeEdit<'_>) -> Result<(CategoryId, TypeId), String> {
        let category = edit.add_category(ROOT, "list")?;
        let link = Ty::pointer(Ty::user(edit.store().next_type_id()));
        let mut node = TypeRecord::new(
            "Node",
            Kind::Struct(Composite::packed(vec![Field::new("next", link)])),
        );
        node.category = category;
        Ok((category, edit.insert(node)?))
    }

    #[test]
    fn undo_redo_preserve_identity_and_a_new_branch_cannot_reuse_deleted_ids() {
        let mut types = ProjectTypes::default();
        assert!(!types.undo(ABI).unwrap());
        let ((category, node), _) = types.commit(ABI, insert_node).unwrap();
        let saved = types.clone();
        assert!(types.undo(ABI).unwrap());
        assert!(!types.pristine());
        assert!(!types.can_undo());
        assert!(types.can_redo());
        assert!(types.store().category(category).is_none());
        assert!(types.store().get(node).is_none());
        assert!(types.redo(ABI).unwrap());
        assert!(!types.redo(ABI).unwrap());
        assert_eq!(
            types.store().encode(ABI).unwrap(),
            saved.store().encode(ABI).unwrap()
        );
        assert!(!types.same_snapshot(&saved));
        let restored = types.store().find(category, "Node").unwrap();
        assert!(restored.refers_to(node));
        assert!(!restored.refers_to(types.store().next_type_id()));

        types.undo(ABI).unwrap();
        let ((new_category, new_node), _) = types.commit(ABI, insert_node).unwrap();
        assert!(new_category > category && new_node > node);
        assert!(!types.can_redo());
    }

    #[test]
    fn failed_and_unchanged_edits_leave_redo_and_active_snapshot_intact() {
        let mut types = ProjectTypes::default();
        let ((category, node), _) = types.commit(ABI, insert_node).unwrap();
        types
            .commit(ABI, |edit| edit.rename(node, "Entry"))
            .unwrap();
        types.undo(ABI).unwrap();
        let saved = types.clone();
        let (_, changed) = types
            .commit(ABI, |edit| edit.update_category(category, ROOT, "list"))
            .unwrap();
        assert!(!changed);
        assert!(
            types
                .commit(ABI, |edit| {
                    edit.update_category(category, ROOT, "changed")?;
                    edit.insert(TypeRecord::new(
                        "Invalid",
                        Kind::typedef(Ty::user(TypeId(999))),
                    ))
                })
                .is_err()
        );
        assert!(types.same_snapshot(&saved));
        assert!(types.redo(ABI).unwrap());
        assert_eq!(types.store().find(category, "Entry").unwrap().id, node);
        assert_eq!(types.store().category(category).unwrap().name, "list");
    }

    #[test]
    fn bad_provenance_or_wrong_abi_cannot_publish_a_valid_edit_or_consume_redo() {
        let mut types = ProjectTypes::default();
        let ((_, node), _) = types.commit(ABI, insert_node).unwrap();
        types
            .commit(ABI, |edit| {
                edit.set_memory_type(0x2000, Some(Ty::user(node)))
            })
            .unwrap();
        let digest = types.assignment_digest().to_owned();
        assert!(!digest.is_empty());
        assert!(types.undo(ABI).unwrap());
        let saved = types.clone();
        let invalid = types.commit(ABI, |edit| {
            edit.rename(node, "InvalidBatch")?;
            edit.record_source(
                node,
                Provenance {
                    revision: 0,
                    previously_edited: false,
                    sources: vec![],
                },
            );
            Ok(())
        });
        assert!(invalid.unwrap_err().contains("source history"));
        assert!(types.redo(Abi::X64Windows).is_err());
        assert!(types.same_snapshot(&saved));
        assert!(types.assignment_bytes().is_none());
        assert!(types.redo(ABI).unwrap());
        assert_eq!(types.assignment_digest(), digest);
        assert_eq!(types.store().get(node).unwrap().name, "Node");
        assert!(types.provenance(node).is_none());
    }

    #[test]
    fn category_operations_keep_references_and_reject_cycles_collisions_and_nonempty_removal() {
        let mut types = ProjectTypes::default();
        let ((folder, leaf, dest, ty), _) = types
            .commit(ABI, |edit| {
                let folder = edit.add_category(ROOT, "src")?;
                let leaf = edit.add_category(folder, "item")?;
                let dest = edit.add_category(ROOT, "dest")?;
                edit.add_category(dest, "src")?;
                edit.add_category(ROOT, "nested")?;
                let mut record =
                    TypeRecord::new("Value", Kind::typedef(Ty::builtin(BuiltinId::Int)));
                record.category = leaf;
                Ok((folder, leaf, dest, edit.insert(record)?))
            })
            .unwrap();
        types
            .commit(ABI, |edit| {
                assert!(edit.remove_category(ROOT).is_err());
                assert!(edit.remove_category(folder).is_err());
                assert!(edit.remove_category(leaf).is_err());
                assert!(edit.update_category(folder, ROOT, "dest").is_err());
                assert!(edit.update_category(folder, ROOT, "bad/path").is_err());
                assert!(edit.update_category(folder, leaf, "changed").is_err());
                assert!(edit.update_category(folder, dest, "src").is_err());
                let mut deep = dest;
                for _ in 1..MAX_CATEGORY_DEPTH - 1 {
                    deep = edit.add_category(deep, "sub")?;
                }
                assert!(edit.update_category(folder, deep, "changed").is_err());
                assert_eq!(edit.store().category(folder).unwrap().parent, ROOT);
                assert_eq!(edit.store().category(folder).unwrap().name, "src");
                // Two separate edits would each hit a sibling name conflict.
                edit.update_category(folder, dest, "nested")
            })
            .unwrap();
        assert_eq!(types.store().find(leaf, "Value").unwrap().id, ty);
        assert_eq!(types.store().category(folder).unwrap().parent, dest);
        types
            .commit(ABI, |edit| {
                edit.remove(ty)?;
                edit.remove_category(leaf)?;
                edit.remove_category(folder)
            })
            .unwrap();
        assert!(types.store().category(folder).is_none());
        types.undo(ABI).unwrap();
        assert_eq!(types.store().category(folder).unwrap().name, "nested");
        assert_eq!(types.store().find(leaf, "Value").unwrap().id, ty);
    }

    #[test]
    fn history_keeps_the_nearest_states_in_both_directions_within_one_budget() {
        let mut types = ProjectTypes::default();
        for i in 0..=MAX_HISTORY {
            types
                .commit(ABI, |edit| edit.add_category(ROOT, &format!("c{i}")))
                .unwrap();
        }
        for _ in 0..MAX_HISTORY {
            assert!(types.undo(ABI).unwrap());
        }
        assert!(!types.can_undo());
        assert_eq!(types.store().categories().count(), 1);
        for _ in 0..MAX_HISTORY {
            assert!(types.redo(ABI).unwrap());
        }
        assert!(!types.can_redo());

        // Two near-cap states fit, but no extra states in either direction.
        let large = Snapshot {
            step: Step::default(),
            store: vec![0; MAX_STORE_BYTES].into(),
            sources: None,
        };
        types.undo.push_back(large.clone());
        types.redo.push_back(large);
        types.trim_history(true);
        assert_eq!((types.undo.len(), types.redo.len()), (1, 1));
        // A definition store and its source metadata can now exceed half
        // the byte budget. Prefer the state we just left in an exact tie.
        types.redo.back_mut().unwrap().sources = Some(vec![1].into());
        types.trim_history(false);
        assert!(types.undo.is_empty() && types.redo.len() == 1);
        types.undo.push_back(types.redo.back().unwrap().clone());
        types.trim_history(true);
        assert!(types.redo.is_empty() && types.undo.len() == 1);
    }
}
