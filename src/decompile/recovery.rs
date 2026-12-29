//! Summarize the final high p-code without modifying engine symbols. Only
//! single-origin constant displacements are followed. A call through a table
//! provides a slot expression, never a dynamic receiver type or a destination.
use super::{Architecture, BTreeMap, BTreeSet, Funcdata, OpCode, OpId, PcodeOp, stack::Stack};
use crate::{
    local_symbols::Locals,
    semantic::{
        AccessKind::{self, *},
        MAX_FIELD_END, MAX_RECOVERY_FACTS, RecoveryFact, plausible_layout,
    },
};
use ghidra_decompiler::{space::SpaceRef, varnode::VarnodeId};
use std::sync::Arc;

const MAX_PATH: usize = 12;
const MAX_OPERATIONS: usize = 16_384;
const MAX_FACTS_EXAMINED: usize = MAX_RECOVERY_FACTS * 8;

#[derive(Default)]
struct Facts {
    first: BTreeMap<(usize, u32, AccessKind), RecoveryFact>,
    invalid: BTreeSet<usize>,
    roots: BTreeMap<usize, VarnodeId>,
    incomplete_offsets: bool,
}

impl Facts {
    fn add(&mut self, local: usize, offset: u32, kind: AccessKind, bytes: u32, pc: u64) {
        let fact = RecoveryFact {
            local,
            offset,
            kind,
            bytes,
            pc,
        };
        let saved = self.first.entry((local, offset, kind)).or_insert(fact);
        if saved.bytes != bytes && kind.field() {
            self.invalid.insert(local);
        }
        // Use one real operation as a witness. If widths differ, never
        // combine a width from a later operation with an earlier PC.
        if (pc, bytes) < (saved.pc, saved.bytes) {
            *saved = fact;
        }
    }

    fn finish(self) -> Vec<RecoveryFact> {
        let records: Vec<_> = self.first.into_values().collect();
        let mut result = Vec::new();
        for group in records.chunk_by(|a, b| a.local == b.local) {
            let candidate = !self.incomplete_offsets
                && !self.invalid.contains(&group[0].local)
                && plausible_layout(group);
            // Never truncate a layout into a subset that appears consistent.
            if group.len() > MAX_RECOVERY_FACTS - result.len() {
                continue;
            }
            result.extend(
                group
                    .iter()
                    .copied()
                    .filter(|f| !f.kind.field() || candidate),
            );
        }
        result
    }
}

struct Analysis<'a> {
    data: &'a Funcdata,
    arch: &'a Architecture,
    memory: SpaceRef,
    width: u32,
    locals: &'a Locals,
    stack: &'a Stack,
    protected: BTreeSet<usize>,
}

impl Analysis<'_> {
    fn ram(&self, op: &PcodeOp) -> bool {
        op.get_in_option(0)
            .and_then(|id| self.data.vn(id).get_space_from_const(&self.arch.manager))
            .is_some_and(|space| Arc::ptr_eq(&space, &self.memory))
    }

    fn constant(&self, id: VarnodeId) -> Option<i64> {
        let node = self.data.vn(id);
        if !node.is_constant() || node.is_annotation() || !(1..=8).contains(&node.get_size()) {
            return None;
        }
        let shift = 64 - node.get_size() * 8;
        Some(((node.get_offset() << shift) as i64) >> shift)
    }

    /// Return an unchanged input or the result of a pointer load. No
    /// MULTIEQUAL, dynamic index, extension, truncation, or call is crossed.
    fn origin(&self, mut id: VarnodeId) -> Option<(VarnodeId, u32)> {
        let mut displacement = 0i64;
        for _ in 0..MAX_PATH {
            let node = self.data.vn(id);
            if node.is_spacebase()
                || node.is_persist()
                || node.is_constant()
                || node.get_size() != self.width as i32
            {
                return None;
            }
            if node.is_input() {
                return Some((id, u32::try_from(displacement).ok()?));
            }
            let op = self.data.op(node.get_def()?);
            if op.is_dead() {
                return None;
            }
            let left = op.get_in_option(0)?;
            let mut base = left;
            let delta = match op.code() {
                OpCode::Load if self.ram(op) => {
                    return Some((id, u32::try_from(displacement).ok()?));
                }
                OpCode::Copy | OpCode::Cast => 0,
                OpCode::IntAdd if self.data.vn(left).is_constant() => {
                    base = op.get_in_option(1)?;
                    self.constant(left)?
                }
                OpCode::IntAdd | OpCode::Ptrsub => self.constant(op.get_in_option(1)?)?,
                OpCode::IntSub => self.constant(op.get_in_option(1)?)?.checked_neg()?,
                OpCode::Ptradd => {
                    let scale = self.constant(op.get_in_option(2)?)?;
                    if scale <= 0 {
                        return None;
                    }
                    self.constant(op.get_in_option(1)?)?.checked_mul(scale)?
                }
                _ => return None,
            };
            displacement = displacement.checked_add(delta)?;
            if displacement.unsigned_abs() >= u64::from(MAX_FIELD_END) {
                return None;
            }
            id = base;
        }
        None
    }

    fn parameter(&self, input: VarnodeId) -> Option<usize> {
        let local = *self.locals.nodes.get(&input)?;
        let variable = self.locals.variables.get(local)?;
        (self.data.vn(input).is_input()
            && variable.identity.size == self.width
            && variable.signature_parameter.is_none()
            && !self.protected.contains(&local))
        .then_some(local)
    }

    /// A byte buffer may have several constant header accesses *and* an
    /// indexed one. Do not silently discard the latter and offer a partial
    /// layout as if every observed displacement had been constant. This is
    /// a veto only. Stop at pointer loads, calls and unrelated expressions.
    fn reject_unknown_offsets(&self, address: VarnodeId, facts: &mut Facts) {
        if facts.incomplete_offsets {
            return;
        }
        // A phi node can select between two buffers. Neither arm proves
        // a field, but both are potential aliases and veto their own layouts.
        // Deduplicate loop-carried values, and avoid claiming a complete
        // layout for any base when this bounded check cannot finish.
        let mut pending = [address; MAX_PATH];
        let mut count = 1;
        for index in 0..MAX_PATH {
            if index == count {
                break;
            }
            let id = pending[index];
            if let Some(local) = self.parameter(id) {
                facts.invalid.insert(local);
                continue;
            }
            let Some(def) = self.data.vn(id).get_def() else {
                continue;
            };
            let op = self.data.op(def);
            let operands = match op.code() {
                OpCode::Copy | OpCode::Cast | OpCode::Ptradd | OpCode::Ptrsub => 1,
                OpCode::IntAdd | OpCode::IntSub => 2,
                OpCode::Multiequal => op.num_input(),
                _ => continue,
            };
            if operands as usize > MAX_PATH {
                facts.incomplete_offsets = true;
                return;
            }
            for slot in 0..operands {
                if let Some(input) = op.get_in_option(slot)
                    && !self.data.vn(input).is_constant()
                    && !pending[..count].contains(&input)
                {
                    if count == MAX_PATH {
                        facts.incomplete_offsets = true;
                        return;
                    }
                    pending[count] = input;
                    count += 1;
                }
            }
        }
    }

    fn field(&self, op: &PcodeOp, pc: u64, facts: &mut Facts) -> Option<()> {
        if !self.ram(op) {
            return None;
        }
        let address = op.get_in_option(1)?;
        let Some((input, offset)) = self.origin(address) else {
            self.reject_unknown_offsets(address, facts);
            return None;
        };
        let local = self.parameter(input)?;
        if *facts.roots.entry(local).or_insert(input) != input {
            facts.invalid.insert(local);
            return None;
        }
        let (kind, value) = if op.code() == OpCode::Load {
            (FieldRead, op.get_out()?)
        } else {
            (FieldWrite, op.get_in_option(2)?)
        };
        let bytes = u32::try_from(self.data.vn(value).get_size()).ok()?;
        facts.add(local, offset, kind, bytes, pc);
        Some(())
    }

    /// Require two independent loads, one from the start of a single
    /// receiver and one from a constant slot in the resulting pointer.
    fn dispatch(&self, op: &PcodeOp, pc: u64, facts: &mut Facts) -> Option<()> {
        let (callee, 0) = self.origin(op.get_in_option(0)?)? else {
            return None;
        };
        let load = self.data.op(self.data.vn(callee).get_def()?);
        if load.code() != OpCode::Load {
            return None;
        }
        let (table, displacement) = self.origin(load.get_in_option(1)?)?;
        let receiver = self.data.op(self.data.vn(table).get_def()?);
        if receiver.code() != OpCode::Load
            || !displacement.is_multiple_of(self.width)
            || displacement / self.width >= crate::class_tables::MAX_PER_TABLE as u32
        {
            return None;
        }
        let (input, 0) = self.origin(receiver.get_in_option(1)?)? else {
            return None;
        };
        let local = self.parameter(input)?;
        facts.add(local, displacement, TableCall, self.width, pc);
        Some(())
    }

    fn stack_value(&self, node: VarnodeId, kind: AccessKind, pc: u64, facts: &mut Facts) {
        let Some(&local) = self.locals.nodes.get(&node) else {
            return;
        };
        if !self.stack.exclusive.contains(&local) {
            return;
        }
        let id = &self.locals.variables[local].identity;
        let vn = self.data.vn(node);
        // The symbol may include inferred padding or a whole array.
        // A narrower varnode at its exact base witnesses only the prefix.
        if vn.get_space().is_some_and(|s| s.get_name() == "stack")
            && vn.get_offset() == id.offset
            && let Ok(bytes) = u32::try_from(vn.get_size())
            && (1..=id.size).contains(&bytes)
        {
            facts.add(local, 0, kind, bytes, pc);
        }
    }
}

pub(super) fn recover(
    data: &Funcdata,
    arch: &Architecture,
    locals: &Locals,
    stack: &Stack,
    entry_stores: &super::entry_stack::EntryStores,
    operations: &BTreeMap<OpId, u64>,
) -> Vec<RecoveryFact> {
    if operations.len() > MAX_OPERATIONS || locals.variables.is_empty() {
        return Vec::new();
    }
    let (Some(memory), Ok(db)) = (arch.manager.get_default_data_space(), arch.symboltab_ref())
    else {
        return Vec::new();
    };
    let width = memory.get_addr_size();
    if memory.get_word_size() != 1 || !matches!(width, 4 | 8) {
        return Vec::new();
    }
    let protected = locals
        .symbols
        .iter()
        .filter_map(|(&sym, &local)| db.symbol(sym).is_type_locked().then_some(local))
        .collect();
    let analysis = Analysis {
        data,
        arch,
        memory,
        width,
        locals,
        stack,
        protected,
    };
    let mut facts = Facts::default();
    let mut remaining = super::MAX_CAPTURED_OPS;
    for (&id, &pc) in operations {
        let op = data.op(id);
        if matches!(op.code(), OpCode::Multiequal | OpCode::Indirect) {
            continue;
        }
        if op.num_input() as usize > remaining || facts.first.len() >= MAX_FACTS_EXAMINED {
            return Vec::new();
        }
        remaining -= op.num_input() as usize;
        if !stack.exclusive.is_empty() {
            if let Some(&local) = stack.marks.get(&(id, op.get_time())) {
                facts.add(
                    local,
                    0,
                    StackAddress,
                    locals.variables[local].identity.size,
                    pc,
                );
            }
            if let Some(out) = op.get_out() {
                analysis.stack_value(out, StackDefinition, pc, &mut facts);
            }
            for slot in 0..op.num_input() {
                if let Some(node) = op.get_in_option(slot) {
                    analysis.stack_value(node, StackUse, pc, &mut facts);
                }
            }
        }
        match op.code() {
            OpCode::Load | OpCode::Store => {
                analysis.field(op, pc, &mut facts);
            }
            OpCode::Callind => {
                analysis.dispatch(op, pc, &mut facts);
            }
            _ => (),
        }
    }
    // A pre-SSA STORE can supply a missing definition address, never a
    // symbol or a print mark. The final pass must independently identify
    // an exclusive address-taken local and a use of exactly that width.
    for &local in &stack.exclusive {
        let get = |kind| facts.first.get(&(local, 0, kind)).copied();
        if let (Some(address), Some(used), None) =
            (get(StackAddress), get(StackUse), get(StackDefinition))
            && let Some(pc) = entry_stores.definition(
                locals.variables[local].identity.offset,
                used.bytes,
                address.pc.min(used.pc),
            )
        {
            facts.add(local, 0, StackDefinition, used.bytes, pc);
        }
    }
    facts.finish()
}
