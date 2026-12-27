//! Project-local transactions. Only validated states are shared with save jobs.
use super::{Abi, CategoryId, MAX_STORE_BYTES, TypeId, TypeRecord, TypeStore};
use std::{collections::VecDeque, sync::Arc};

const MAX_UNDO: usize = 32;
const UNDO_BYTES: usize = 2 * MAX_STORE_BYTES;

#[derive(Clone, Debug, Default)]
pub struct ProjectTypes {
    current: Arc<TypeStore>,
    // Encoded snapshots bound retained history even for large records. Cloning
    // a project for a save shares these allocations. History stays in memory.
    undo: VecDeque<Arc<[u8]>>,
}

/// A transaction can change records but cannot replace the ID allocator.
pub struct TypeEdit<'a>(&'a mut TypeStore);

impl TypeEdit<'_> {
    pub fn store(&self) -> &TypeStore {
        self.0
    }
    pub fn add_category(&mut self, parent: CategoryId, name: &str) -> Result<CategoryId, String> {
        self.0.add_category(parent, name)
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
        self.0.remove(id).ok_or_else(|| "Unknown type".into())
    }
}

impl ProjectTypes {
    pub fn store(&self) -> &TypeStore {
        &self.current
    }

    pub(crate) fn pristine(&self) -> bool {
        self.current.next_id == 1 && self.current.next_category == 1
    }

    pub(crate) fn loaded(store: TypeStore) -> Self {
        Self {
            current: Arc::new(store),
            undo: VecDeque::new(),
        }
    }

    pub(crate) fn commit<T>(
        &mut self,
        abi: Abi,
        edit: impl FnOnce(&mut TypeEdit<'_>) -> Result<T, String>,
    ) -> Result<(T, bool), String> {
        let mut next = (*self.current).clone();
        let result = edit(&mut TypeEdit(&mut next))?;
        let after = next.encode(abi)?;
        let before = self.current.encode(abi)?;
        if before == after {
            return Ok((result, false));
        }
        self.undo.push_back(before.into());
        while self.undo.len() > MAX_UNDO
            || self.undo.iter().map(|v| v.len()).sum::<usize>() > UNDO_BYTES
        {
            self.undo.pop_front();
        }
        self.current = Arc::new(next);
        Ok((result, true))
    }

    pub(crate) fn undo(&mut self, abi: Abi) -> Result<bool, String> {
        let Some(bytes) = self.undo.back() else {
            return Ok(false);
        };
        let mut restored = TypeStore::decode(bytes, abi)?;
        // Undo must never allow a stale handle to alias a later allocation.
        restored.next_id = self.current.next_id;
        restored.next_category = self.current.next_category;
        // The larger counters can push a near-limit store over its byte cap.
        restored.encode(abi)?;
        self.current = Arc::new(restored);
        self.undo.pop_back();
        Ok(true)
    }
}
