//! Every edge matters, including pointers through incomplete records,
//! callbacks inside arrays, and all return and parameter types.
use crate::type_store::{
    CategoryId, FunctionShape, Kind, MAX_CATEGORY_DEPTH, Ty, TypeId, TypeRef, TypeStore,
    for_each_ref,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub(super) fn closure(
    store: &TypeStore,
    roots: &BTreeSet<TypeId>,
) -> Result<BTreeSet<TypeId>, String> {
    let mut needed = roots.clone();
    let mut pending: VecDeque<_> = roots.iter().copied().collect();
    while let Some(id) = pending.pop_front() {
        let record = store
            .get(id)
            .ok_or("Unknown type in selection or dependency graph")?;
        for_each_ref(&record.kind, &mut |reference| {
            if let TypeRef::User(next) = reference
                && needed.insert(next)
            {
                pending.push_back(next);
            }
        });
    }
    Ok(needed)
}

pub(super) fn ancestors(store: &TypeStore, mut folder: CategoryId) -> Vec<CategoryId> {
    let mut ids = Vec::new();
    // Input is already validated. Keep the depth bound local to this walk.
    while let Some(category) = store.category(folder) {
        ids.push(folder);
        folder = category.parent;
        if ids.len() == MAX_CATEGORY_DEPTH {
            break;
        }
    }
    ids.reverse();
    ids
}

/// Remap only validated, depth-bounded expressions. A missing target is an
/// error even when its old numeric ID happens to exist in the destination.
pub(super) fn remap(kind: &mut Kind, ids: &BTreeMap<TypeId, TypeId>) -> Result<(), String> {
    fn shape(f: &mut FunctionShape, ids: &BTreeMap<TypeId, TypeId>) -> Result<(), String> {
        ty(&mut f.ret, ids)?;
        for param in &mut f.params {
            ty(&mut param.ty, ids)?;
        }
        Ok(())
    }
    fn ty(value: &mut Ty, ids: &BTreeMap<TypeId, TypeId>) -> Result<(), String> {
        match value {
            Ty::Ref(TypeRef::User(id)) => *id = *ids.get(id).ok_or("Missing type dependency")?,
            Ty::Ref(TypeRef::Archive(_)) => {
                return Err("A library cannot depend on a live archive".into());
            }
            Ty::Ref(TypeRef::Builtin(_)) => (),
            Ty::Pointer { to, .. } => ty(to, ids)?,
            Ty::Array { element, .. } => ty(element, ids)?,
            Ty::Function(f) => shape(f, ids)?,
        }
        Ok(())
    }
    match kind {
        Kind::Struct(c) | Kind::Union(c) => {
            for field in &mut c.fields {
                ty(&mut field.ty, ids)?;
            }
        }
        Kind::Typedef(alias) => ty(&mut alias.ty, ids)?,
        Kind::FunctionDef(f) => shape(f, ids)?,
        Kind::Opaque(_) | Kind::Enum { .. } => (),
    }
    Ok(())
}
