//! Install a validated project snapshot on one fresh worker engine. Global
//! objects live as long as the engine. Local type locks last for one rendering
//! and are bound to a verified, unmodified analysis of that function.
pub(super) mod registry;

use crate::{
    local_symbols::Locals,
    semantic::LocalIdentity,
    type_store::{Abi, TypeStore},
};
use ghidra_decompiler::{
    address::Address,
    architecture::Architecture,
    database::{Database, ScopeId, Symbol, SymbolId},
    error::{Error, Result},
    funcdata::Funcdata,
    program::Program,
    types::TypeId,
    varnode::Varnode,
};
use std::collections::BTreeMap;

const MAX_GLOBAL_WARNINGS: usize = 8;

/// All TypeIds here are owned by the same engine, never serialized.
pub(crate) struct AppliedTypes {
    address_bytes: u32,
    locals: BTreeMap<u64, Vec<LocalType>>,
    warnings: Vec<String>,
}

struct LocalType {
    identity: LocalIdentity,
    ty: std::result::Result<TypeId, String>,
}

/// Called once, before analysis, on an engine discarded on any assignment
/// change. In particular no retained cache or inferred local can refer to
/// another snapshot. The caller has already checked sections and ABI.
#[cfg(test)]
fn install_types(program: &mut Program, store: &TypeStore, abi: Abi) -> Result<AppliedTypes> {
    install_for_replay(program, store, abi).map(|(types, _)| types)
}

pub(crate) fn install_for_replay(
    program: &mut Program,
    store: &TypeStore,
    abi: Abi,
) -> Result<(AppliedTypes, registry::Cache)> {
    if program.language_id() != abi.language() {
        return Err(Error::Lowlevel(
            "Project types have an incompatible ABI".into(),
        ));
    }
    let arch = program.architecture();
    let mut types = AppliedTypes {
        address_bytes: abi.organization().pointer_size(),
        locals: BTreeMap::new(),
        warnings: Vec::new(),
    };
    let mut registry = registry::Registry::new(store, abi);
    let mut omitted = 0;
    for (&address, ty) in store.memory_types() {
        let result = match registry.assignment(arch, ty) {
            Ok(id) => global(arch, address, id)?,
            Err(reason) => Some(reason),
        };
        if let Some(reason) = result {
            if types.warnings.len() < MAX_GLOBAL_WARNINGS {
                types.warnings.push(format!(
                    "Memory type at {address:#x} not applied in decompiler: {reason}"
                ));
            } else {
                omitted += 1;
            }
        }
    }
    if omitted != 0 {
        types.warnings.push(format!(
            "{omitted} more memory types not applied in decompiler"
        ));
    }
    for (identity, ty) in store.local_types() {
        types
            .locals
            .entry(identity.function)
            .or_default()
            .push(LocalType {
                identity: identity.clone(),
                ty: registry.assignment(arch, ty),
            });
    }
    Ok((types, registry.finish()))
}

/// A loader data symbol may be retyped only at exactly the same span.
/// Never move another symbol or silently consume adjacent imports/labels.
fn global(arch: &mut Architecture, offset: u64, ty: TypeId) -> Result<Option<String>> {
    let space = arch
        .manager
        .get_default_data_space()
        .ok_or_else(|| Error::Lowlevel("Missing data space".into()))?;
    let size = arch.types_mut()?.get(ty).get_size();
    if space.get_word_size() != 1
        || size <= 0
        || offset
            .checked_add(size as u64 - 1)
            .is_none_or(|last| last > space.get_highest())
    {
        return Ok(Some("unsupported address or size".into()));
    }
    let addr = Address::new(space.clone(), offset);
    let db = arch.symboltab_ref()?;
    let scope = db
        .get_global_scope()
        .ok_or_else(|| Error::Lowlevel("Missing global scope".into()))?;
    let symbol = if let Some(existing) = db.scope_find_overlap(scope, &addr, size) {
        let id = db.entry(existing).symbol;
        if db.symbol(id).is_type_locked()
            || super::globals::unique_span(db, &space, id) != Some((offset, size as u64))
        {
            return Ok(Some("conflicts with an existing symbol".into()));
        }
        Database::scope_retype_symbol(arch, scope, id, ty)?;
        id
    } else {
        let mut name = format!("DAT_{offset:08x}");
        if db.scope_find_first_by_name(scope, &name).is_some() {
            name = db.scope_make_name_unique(scope, &name)?;
        }
        let entry = Database::scope_add_symbol_at(
            arch,
            scope,
            &name,
            Some(ty),
            &addr,
            &Address::invalid(),
        )?;
        arch.symboltab_ref()?.entry(entry).symbol
    };
    lock(arch, scope, symbol)?;
    Ok(None)
}

fn lock(arch: &mut Architecture, scope: ScopeId, symbol: SymbolId) -> Result<()> {
    let types = arch
        .types
        .as_deref()
        .ok_or_else(|| Error::Lowlevel("Missing type factory".into()))?;
    let db = arch
        .symboltab
        .as_deref_mut()
        .ok_or_else(|| Error::Lowlevel("Missing symbol table".into()))?;
    db.scope_set_attribute(types, scope, symbol, Varnode::TYPELOCK | Varnode::NAMELOCK);
    Ok(())
}

#[derive(Default)]
pub(super) struct LocalLocks {
    symbols: BTreeMap<SymbolId, SavedSymbol>,
    model_lock: Option<bool>,
}

struct SavedSymbol {
    ty: Option<TypeId>,
    flags: u32,
    display_flags: u32,
    locked_name: Option<(String, String)>,
}

impl LocalLocks {
    fn save(&mut self, id: SymbolId, db: &Database) {
        let symbol = db.symbol(id);
        self.symbols.entry(id).or_insert(SavedSymbol {
            ty: symbol.tp,
            flags: symbol.flags,
            display_flags: symbol.dispflags,
            locked_name: symbol
                .is_name_locked()
                .then(|| (symbol.name.clone(), symbol.display_name.clone())),
        });
    }

    /// Program::decompile clears *unlocked* locals. Restore the exact previous
    /// lock state before the final cleanup, even on a printer error or panic.
    pub(super) fn restore(&mut self, data: &mut Funcdata, arch: &mut Architecture) -> Result<()> {
        if let Some(locked) = self.model_lock.take() {
            data.get_func_proto_mut().set_model_lock(locked);
        }
        let db = arch.symboltab_mut()?;
        for (id, saved) in std::mem::take(&mut self.symbols) {
            if db.symbols.contains(id) {
                if let Some((name, display)) = saved.locked_name {
                    if db.symbol(id).name != name {
                        db.scope_rename_symbol(db.symbol(id).scope, id, &name)?;
                    }
                    db.symbol_mut(id).display_name = display;
                }
                let sym = db.symbol_mut(id);
                sym.tp = saved.ty;
                sym.flags = saved.flags;
                sym.dispflags = saved.display_flags;
            }
        }
        Ok(())
    }
}

impl AppliedTypes {
    pub(crate) fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Match only genuine recovered variables, before changing the analysis.
    /// Then run the engine again with those exact symbols type-locked. This
    /// lets its pointer arithmetic, structure fields and casts reflect the
    /// assignment instead of editing the already-printed declaration.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply(
        &self,
        data: &mut Funcdata,
        arch: &mut Architecture,
        analysis: &mut super::preserved::Analysis<'_>,
        locals: &mut Locals,
        saved: &mut LocalLocks,
        signature_context: &str,
        signature_owned: bool,
    ) -> Result<()> {
        let mut warnings = Vec::new();
        let mut targets = BTreeMap::new();
        let function = data.baseaddr.get_offset();
        let db = arch.symboltab_ref()?;
        let mut parameters = false;
        for assignment in self.locals.get(&function).into_iter().flatten() {
            let identity = &assignment.identity;
            let prefix = || {
                format!(
                    "Local type at {} not applied",
                    identity.storage_description(self.address_bytes)
                )
            };
            let Some((&id, _)) = locals
                .symbols
                .iter()
                .find(|&(_, &index)| locals.variables[index].identity == *identity)
            else {
                warnings.push(format!(
                    "{}: absent, ambiguous, or incompatible identity",
                    prefix()
                ));
                continue;
            };
            let ty = match &assignment.ty {
                Ok(ty) => *ty,
                Err(reason) => {
                    warnings.push(format!("{}: {reason}", prefix()));
                    continue;
                }
            };
            let sym = db.symbol(id);
            let types = arch.types.as_deref().expect("loaded type factory");
            if sym
                .tp
                .is_none_or(|original| types.get(original).get_size() != identity.size as i32)
                || types.get(ty).get_size() != identity.size as i32
                || !matches!(
                    sym.category,
                    Symbol::FUNCTION_PARAMETER | Symbol::NO_CATEGORY
                )
            {
                warnings.push(format!("{}: unsupported or changed storage", prefix()));
                continue;
            }
            parameters |= sym.category == Symbol::FUNCTION_PARAMETER;
            targets.insert(id, (identity, ty));
        }
        if !targets.is_empty() {
            let scope = data.localmap.expect("captured local scope");
            for &id in targets.keys() {
                saved.save(id, db);
            }
            if parameters {
                // A prototype's input storage is locked as a group. Preserve
                // the other parameters exactly and restore the model flag.
                let count = db.scope_get_category_size(scope, Symbol::FUNCTION_PARAMETER as i32);
                for i in 0..count {
                    if let Some(id) =
                        db.scope_get_category_symbol(scope, Symbol::FUNCTION_PARAMETER as i32, i)
                    {
                        saved.save(id, db);
                    }
                }
                saved.model_lock = Some(data.get_func_proto().is_model_locked());
                data.get_func_proto_mut().set_model_lock(true);
            }
            for (&id, &(_, ty)) in &targets {
                Database::scope_retype_symbol(arch, scope, id, ty)?;
            }
            for &id in saved.symbols.keys() {
                lock(arch, scope, id)?;
            }
            // Only the second pass can supply marks to the printer.
            locals.global_members.clear();
            arch.clear_analysis(data);
            analysis.repeat(data, arch)?;
            let typed =
                crate::local_symbols::capture(data, arch, signature_context, signature_owned)?;
            let reference = std::mem::replace(locals, typed);
            let db = arch.symboltab_ref()?;
            for (&id, saved_symbol) in &saved.symbols {
                // Arena IDs are not reused. Require the original, retained
                // symbol and unchanged storage before restoring its pre-lock
                // fingerprint. This includes other parameters locked as a
                // group, whose uses can change when a pointer is retyped.
                let Some(&index) = reference.symbols.get(&id) else {
                    continue;
                };
                let original = &reference.variables[index].identity;
                let expected = targets.get(&id).map(|&(_, ty)| ty).or(saved_symbol.ty);
                let Some(&index) = locals.symbols.get(&id) else {
                    continue;
                };
                let v = &mut locals.variables[index];
                if v.identity.storage == original.storage
                    && v.identity.offset == original.offset
                    && v.identity.size == original.size
                    && db.symbol(id).tp == expected
                {
                    v.identity.clone_from(original);
                }
            }
            locals.retain_verified(&reference);
            for (id, (original, ty)) in targets {
                if !locals.symbols.get(&id).is_some_and(|&index| {
                    locals.variables[index].identity == *original && db.symbol(id).tp == Some(ty)
                }) {
                    warnings.push(format!(
                        "Retyped {} has no uniquely recovered variable after analysis",
                        original.storage_description(self.address_bytes)
                    ));
                }
            }
        }
        locals
            .warnings
            .extend(warnings.into_iter().chain(self.warnings.iter().cloned()));
        Ok(())
    }
}

#[cfg(test)]
mod tests;
