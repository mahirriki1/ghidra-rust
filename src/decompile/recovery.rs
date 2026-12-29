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
        saved.pc = saved.pc.min(pc);
    }

    fn finish(self) -> Vec<RecoveryFact> {
        let records: Vec<_> = self.first.into_values().collect();
        let mut result = Vec::new();
        for group in records.chunk_by(|a, b| a.local == b.local) {
            let candidate = !self.invalid.contains(&group[0].local) && plausible_layout(group);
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

    fn field(&self, op: &PcodeOp, pc: u64, facts: &mut Facts) -> Option<()> {
        if !self.ram(op) {
            return None;
        }
        let (input, offset) = self.origin(op.get_in_option(1)?)?;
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
        if vn.get_space().is_some_and(|s| s.get_name() == "stack")
            && vn.get_offset() == id.offset
            && vn.get_size() == id.size as i32
        {
            facts.add(local, 0, kind, id.size, pc);
        }
    }
}

pub(super) fn recover(
    data: &Funcdata,
    arch: &Architecture,
    locals: &Locals,
    stack: &Stack,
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
    facts.finish()
}
