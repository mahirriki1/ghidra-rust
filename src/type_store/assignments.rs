//! Applied types belong to the same validated snapshot as their definitions.
//! Never persist engine ids, mutable display names or computed byte spans.
use super::{Abi, Kind, Layout, Layouts, RecordLayout, Ty, TypeId, TypeRef, TypeStore, check_ty};
use crate::{
    model::SectionInfo,
    semantic::{
        LocalIdentity, MAX_FUNCTION_RENAMES, MAX_LOCAL_RENAMES, mapped_data_span,
        validate_data_sections,
    },
};
use std::{
    collections::{BTreeMap, btree_map::Entry},
    sync::{Arc, OnceLock},
};

/// As for renames, each local has a bounded, independently verified identity.
pub const MAX_LOCAL_TYPES: usize = MAX_LOCAL_RENAMES;
pub const MAX_FUNCTION_LOCAL_TYPES: usize = MAX_FUNCTION_RENAMES;
pub const MAX_MEMORY_TYPES: usize = 4_096;

#[derive(Clone, Default, Debug)]
pub(super) struct Assignments {
    pub(super) locals: BTreeMap<LocalIdentity, Ty>,
    pub(super) memory: BTreeMap<u64, Ty>,
    // Fill during validation, away from the listing's render path. Any record
    // edit can resize a deeply nested field, so invalidate on all such edits.
    index: OnceLock<Arc<MemoryIndex>>,
}

#[derive(Debug)]
struct MemoryIndex {
    abi: Abi,
    sizes: BTreeMap<u64, u32>,
    // One shared placement table per distinct applied composite, even when
    // many objects/arrays of that type appear at different addresses.
    composites: BTreeMap<TypeId, (RecordLayout, Vec<usize>)>,
}

impl Assignments {
    pub(super) fn invalidate(&mut self) {
        self.index.take();
    }

    pub(super) fn set_local(
        &mut self,
        identity: LocalIdentity,
        ty: Option<Ty>,
    ) -> Result<(), String> {
        let ty = checked(ty)?;
        identity.validate()?;
        match ty {
            Some(ty) => {
                if self.locals.len() >= MAX_LOCAL_TYPES && !self.locals.contains_key(&identity) {
                    return Err(format!(
                        "A project can have at most {MAX_LOCAL_TYPES} typed variables"
                    ));
                }
                self.locals.insert(identity, ty);
            }
            None => {
                self.locals.remove(&identity);
            }
        }
        Ok(())
    }

    pub(super) fn set_memory(&mut self, address: u64, ty: Option<Ty>) -> Result<(), String> {
        match checked(ty)? {
            Some(ty) => {
                if self.memory.len() >= MAX_MEMORY_TYPES && !self.memory.contains_key(&address) {
                    return Err(format!(
                        "A project can have at most {MAX_MEMORY_TYPES} typed memory locations"
                    ));
                }
                self.memory.insert(address, ty);
            }
            None => {
                self.memory.remove(&address);
            }
        }
        self.invalidate();
        Ok(())
    }
}

// Never retain (or recursively drop) arbitrarily deep caller-supplied types,
// even if a transaction handles the error and continues with another edit.
fn checked(ty: Option<Ty>) -> Result<Option<Ty>, String> {
    if let Some(ty) = ty {
        if let Err(error) = check_ty(&ty, false) {
            super::dispose_types(vec![ty]);
            return Err(error);
        }
        return Ok(Some(ty));
    }
    Ok(None)
}

fn object_layout(layouts: &mut Layouts<'_>, ty: &Ty) -> Result<Layout, String> {
    let layout = layouts.of(ty)?;
    if layout.size == 0 {
        return Err("An applied type must occupy at least one byte".into());
    }
    let mut archive = false;
    super::walk_ty(ty, &mut |node| {
        archive |= matches!(node, Ty::Ref(TypeRef::Archive(_)));
    });
    if archive {
        return Err("Archive types cannot be applied directly".into());
    }
    Ok(layout)
}

impl TypeStore {
    pub fn has_assignments(&self) -> bool {
        !self.local_types().is_empty() || !self.memory_types().is_empty()
    }

    pub fn local_types(&self) -> &BTreeMap<LocalIdentity, Ty> {
        &self.assignments.locals
    }

    pub fn memory_types(&self) -> &BTreeMap<u64, Ty> {
        &self.assignments.memory
    }

    /// Object layout for an assignment preview. The target's storage or
    /// address range is checked on the completed transaction.
    pub fn assignment_layout(&self, abi: Abi, ty: &Ty) -> Result<Layout, String> {
        object_layout(&mut self.layouts(abi), ty)
    }

    /// Closest assignment starting at or below the address in a validated
    /// snapshot. Returns its base, type and computed size in bytes.
    pub fn memory_preceding(&self, address: u64) -> Option<(u64, &Ty, u32)> {
        let index = self.assignments.index.get()?;
        let (&start, ty) = self.memory_types().range(..=address).next_back()?;
        Some((start, ty, *index.sizes.get(&start)?))
    }

    /// The unique assignment covering this byte, including internal padding.
    pub fn memory_at(&self, address: u64) -> Option<(u64, &Ty, u32)> {
        self.memory_preceding(address)
            .filter(|(start, _, size)| address - start < u64::from(*size))
    }

    /// Placement information for a directly applied structure/union, after
    /// following typedef and array layers to the underlying composite id.
    pub fn memory_layout(&self, id: TypeId) -> Option<&RecordLayout> {
        Some(&self.assignments.index.get()?.composites.get(&id)?.0)
    }

    /// Indices of members with storage, in (byte offset, declaration) order.
    pub fn memory_members(&self, id: TypeId) -> Option<&[usize]> {
        Some(&self.assignments.index.get()?.composites.get(&id)?.1)
    }

    /// Bind a validated store to the project's checked image mapping. A local
    /// may outlive its original analysis, but the function must still be code.
    /// Every memory object must fit one non-executable mapped section, even
    /// when it includes bytes from the section's zero-filled tail.
    pub fn validate_assignments(
        &self,
        architecture: &str,
        sections: &[SectionInfo],
    ) -> Result<(), String> {
        self.validate_listing_assignments(architecture, sections, &Default::default())
    }

    /// Executable memory is available for a data assignment only where a
    /// validated listing decision already bars instruction recovery. Recheck
    /// the *whole* object, including after indirect changes to named layouts.
    pub(crate) fn validate_listing_assignments(
        &self,
        architecture: &str,
        sections: &[SectionInfo],
        definitions: &crate::listing_edits::Definitions,
    ) -> Result<(), String> {
        if !self.has_assignments() && definitions.formats().is_empty() {
            return Ok(());
        }
        let (width, _) = crate::architecture::properties(architecture)
            .ok_or("Unknown architecture for applied types")?;
        crate::listing_edits::data::check_storage(definitions.formats(), self, width)?;
        validate_data_sections(sections)?;
        for id in self.local_types().keys() {
            if (width == 4 && id.function > u64::from(u32::MAX))
                || !crate::call_analysis::code_address_in_sections(
                    sections,
                    architecture,
                    id.function,
                )
            {
                return Err(format!(
                    "Typed variable's function {:#x} is not aligned executable file-backed code",
                    id.function
                ));
            }
        }
        if self.memory_types().is_empty() {
            return Ok(());
        }
        let index = self
            .assignments
            .index
            .get()
            .ok_or("Memory types require layout validation")?;
        for (&start, &size) in &index.sizes {
            let end = start
                .checked_add(u64::from(size))
                .ok_or("Memory type address overflows")?;
            let reserved = definitions.cleared(start).is_some_and(|s| end <= s.end)
                && (crate::listing_edits::Span { start, end })
                    .section(sections)
                    .is_ok_and(|s| s.executable && s.backs(start, u64::from(size)));
            if (width == 4 && end > 1 << 32)
                || !reserved && !mapped_data_span(sections, start, u64::from(size))
            {
                return Err(format!(
                    "The {size}-byte type at {start:#x} must fit in one non-executable data section or a cleared executable range"
                ));
            }
        }
        Ok(())
    }

    pub(super) fn check_assignments(&self, layouts: &mut Layouts<'_>) -> Result<(), String> {
        if self.local_types().len() > MAX_LOCAL_TYPES
            || self.memory_types().len() > MAX_MEMORY_TYPES
        {
            return Err("Too many applied types".into());
        }
        // LocalIdentity orders by function first. Reused stack/register slots
        // may legitimately have different identities over a function's life.
        let mut previous = None;
        let mut count = 0;
        for (id, ty) in self.local_types() {
            id.validate()?;
            if previous != Some(id.function) {
                previous = Some(id.function);
                count = 0;
            }
            count += 1;
            if count > MAX_FUNCTION_LOCAL_TYPES {
                return Err(format!(
                    "Function {:#x} exceeds {MAX_FUNCTION_LOCAL_TYPES} typed variables",
                    id.function
                ));
            }
            let size = object_layout(layouts, ty)
                .map_err(|e| format!("Typed variable in function {:#x}: {e}", id.function))?
                .size;
            if size != id.size {
                return Err(format!(
                    "Variable in function {:#x} has {} bytes of storage, but the type occupies {size} bytes",
                    id.function, id.size
                ));
            }
        }
        if self.memory_types().is_empty() {
            return Ok(());
        }
        let index = &self.assignments.index;
        let active = if let Some(known) = index.get() {
            known
        } else {
            let built = self.build_memory_index(layouts)?;
            index.get_or_init(|| Arc::new(built))
        };
        if active.abi != layouts.abi() {
            return Err("Applied memory types belong to a different ABI".into());
        }
        Ok(())
    }

    fn build_memory_index(&self, layouts: &mut Layouts<'_>) -> Result<MemoryIndex, String> {
        let mut built = MemoryIndex {
            abi: layouts.abi(),
            sizes: BTreeMap::new(),
            composites: BTreeMap::new(),
        };
        let mut previous_end = 0;
        for (&start, ty) in self.memory_types() {
            let size = object_layout(layouts, ty)
                .map_err(|e| format!("Typed memory at {start:#x}: {e}"))?
                .size;
            if start < previous_end {
                return Err(format!(
                    "Typed memory at {start:#x} overlaps an existing assignment"
                ));
            }
            previous_end = start
                .checked_add(u64::from(size))
                .ok_or_else(|| format!("Typed memory at {start:#x} overflows the address space"))?;
            built.sizes.insert(start, size);
            if let Some(id) = self.applied_composite(ty)
                && let Entry::Vacant(slot) = built.composites.entry(id)
            {
                let layout = layouts.record(TypeRef::User(id))?;
                let mut order: Vec<_> = layout
                    .members
                    .iter()
                    .enumerate()
                    .filter_map(|(i, member)| member.filter(|m| m.length != 0).map(|_| i))
                    .collect();
                order.sort_unstable_by_key(|&i| (layout.members[i].unwrap().offset, i));
                slot.insert(((*layout).clone(), order));
            }
        }
        Ok(built)
    }

    // The layout pass already rejected all by-value cycles and excessive
    // nesting. Never descend through pointer targets when indexing objects.
    fn applied_composite<'a>(&'a self, mut ty: &'a Ty) -> Option<TypeId> {
        loop {
            match ty {
                Ty::Array { element, .. } => ty = element,
                Ty::Ref(TypeRef::User(id)) => match &self.get(*id)?.kind {
                    Kind::Typedef(alias) => ty = &alias.ty,
                    Kind::Struct(_) | Kind::Union(_) => return Some(*id),
                    _ => return None,
                },
                _ => return None,
            }
        }
    }
}

#[cfg(test)]
mod tests;
