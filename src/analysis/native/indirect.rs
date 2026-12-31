//! Bounded constant flow on the displayed graph's p-code. Cross-block
//! evidence is published only after all incoming paths agree.
use super::*;
use crate::data_analysis::{mask, supported, transfer};
use ghidra_decompiler::opcodes::OpCode;
use ghidra_decompiler::program::{InstructionPcode, PcodeOperation, PcodeVarnode};

const MAX_TRACE_OPS: usize = MAX_GRAPH_INSTRUCTIONS * 4;

#[derive(Default)]
pub(in crate::analysis) struct Trace {
    code: BTreeMap<u64, InstructionPcode>,
    charged: usize,
}

impl Trace {
    pub(in crate::analysis) fn observe(&mut self, code: InstructionPcode) {
        let count = code.operations.len();
        self.charged = self.charged.saturating_add(count);
        if count == 0
            || self.charged > MAX_TRACE_OPS
            || count > MAX_DATA_OPERATIONS_PER_INSTRUCTION
            || code
                .operations
                .iter()
                .enumerate()
                .any(|(i, op)| !supported(op) || (i + 1 != count && transfer(op.opcode)))
        {
            return;
        }
        self.code.insert(code.address, code);
    }
}

type Storage = (bool, u64);

fn storage(vn: &PcodeVarnode) -> Option<Storage> {
    match vn.space.as_str() {
        "unique" => Some((true, vn.offset)),
        "register" => Some((false, vn.offset)),
        _ => None,
    }
}

/// Registers and spills share a per-block budget. Stack displacements are
/// relative to the block's incoming SP, never interpreted as image VAs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Value {
    Integer(u128),
    Loaded(IndirectTarget),
    TableSlot(u64),
    Stack(i64),
}

impl Value {
    fn integer(self) -> Option<u128> {
        match self {
            Self::Integer(n) => Some(n),
            _ => None,
        }
    }

    fn target(self) -> Option<IndirectTarget> {
        match self {
            Self::Integer(n) => Some(IndirectTarget {
                target: u64::try_from(n).ok()?,
                pointer_slot: None,
            }),
            Self::Loaded(hint) => Some(hint),
            // An address calculated *from* a loaded table is useful for
            // another checked load. It is never itself a call destination.
            Self::TableSlot(_) | Self::Stack(_) => None,
        }
    }

    fn add(self, delta: i64, size: u32, program: &LoadedProgram) -> Option<Self> {
        match self {
            Self::Integer(n) => {
                let address = u64::try_from(n).ok()?.checked_add_signed(delta)?;
                (address <= mask(size)).then_some(Self::Integer(u128::from(address)))
            }
            Self::Stack(offset) => {
                let address = offset.checked_add(delta)?;
                (address.unsigned_abs() < 65_536).then_some(Self::Stack(address))
            }
            Self::Loaded(base) => {
                let width = program.target.pointer_bytes as u64;
                let offset = u64::try_from(delta).ok()?;
                if u64::from(size) != width
                    || !base.target.is_multiple_of(width)
                    || !offset.is_multiple_of(width)
                    || offset / width >= crate::class_tables::MAX_PER_TABLE as u64
                    || !program
                        .native
                        .read_only(base.target, offset.checked_add(width)?)
                {
                    return None;
                }
                let address = base.target.checked_add(offset)?;
                (address <= mask(size)).then_some(Self::TableSlot(address))
            }
            Self::TableSlot(_) => None,
        }
    }

    fn load(program: &LoadedProgram, address: u64) -> Option<Self> {
        Some(Self::Loaded(IndirectTarget {
            target: program.read_only_pointer(address)?,
            pointer_slot: Some(address),
        }))
    }
}

#[derive(Clone, Default)]
struct Values {
    registers: BTreeMap<Storage, (u32, Value)>,
    spills: BTreeMap<i64, Value>,
    exhausted: bool,
}

impl Values {
    fn begin_block(&mut self, stack: Option<(u64, u32)>) {
        if let Some((offset, size)) = stack
            && self.available()
        {
            self.registers
                .insert((false, offset), (size, Value::Stack(0)));
        }
    }

    fn end_block(&mut self) {
        // Stack offsets use this block's incoming SP as their origin.
        self.spills.clear();
        self.registers
            .retain(|&(unique, _), (_, value)| !unique && !matches!(value, Value::Stack(_)));
    }

    fn intersect(&mut self, other: &Self) -> bool {
        let before = self.registers.len();
        // Equality includes the full register width and source pointer slot.
        self.registers
            .retain(|key, fact| other.registers.get(key) == Some(fact));
        self.registers.len() != before
    }

    fn clear(&mut self) {
        self.registers.clear();
        self.spills.clear();
    }

    fn available(&mut self) -> bool {
        let available = self.registers.len() + self.spills.len() < MAX_DATA_TRACKED_VALUES;
        self.exhausted |= !available;
        available
    }

    fn write(&mut self, out: &PcodeVarnode, next: Option<Value>) {
        let Some((unique, start)) = storage(out) else {
            // A direct memory output may alias any saved value.
            self.spills.clear();
            return;
        };
        let Some(end) = start.checked_add(u64::from(out.size)) else {
            self.clear();
            return;
        };
        // A partial write invalidates the entire tracked value, including
        // overlapping register aliases (e.g. AL in RAX).
        self.registers.retain(|&(space, address), &mut (size, _)| {
            space != unique || address >= end || address.saturating_add(u64::from(size)) <= start
        });
        if let Some(value) = next
            && self.available()
        {
            self.registers.insert((unique, start), (out.size, value));
        }
    }

    fn read(&self, input: &PcodeVarnode, program: &LoadedProgram) -> Option<Value> {
        if !(1..=16).contains(&input.size) {
            return None;
        }
        match input.space.as_str() {
            "const" if input.size <= 8 => {
                Some(Value::Integer(u128::from(input.offset & mask(input.size))))
            }
            "ram" if input.size == program.target.pointer_bytes as u32 => {
                Value::load(program, input.offset)
            }
            _ => {
                let (size, value) = self.registers.get(&storage(input)?)?;
                (*size == input.size).then_some(*value)
            }
        }
    }

    fn store(&mut self, op: &PcodeOperation, program: &LoadedProgram) {
        // Trace::observe checked the STORE shape. An unknown store or a
        // partially overlapping write makes a previous spill unusable.
        let address = &op.inputs[1];
        let input = &op.inputs[2];
        let width = program.target.pointer_bytes as u32;
        let Some(Value::Stack(at)) = self.read(address, program) else {
            self.spills.clear();
            return;
        };
        if op.space.as_deref() != Some("ram")
            || address.size != width
            || !(1..=16).contains(&input.size)
        {
            self.spills.clear();
            return;
        }
        let end = at + i64::from(input.size);
        self.spills
            .retain(|&slot, _| slot >= end || slot + i64::from(width) <= at);
        if input.size == width
            && at.rem_euclid(i64::from(width)) == 0
            && self.available()
            && let Some(value) = self.read(input, program)
        {
            self.spills.insert(at, value);
        }
    }

    fn evaluate(&self, op: &PcodeOperation, program: &LoadedProgram) -> Option<Value> {
        let size = op.output.as_ref()?.size;
        if !(1..=16).contains(&size) {
            return None;
        }
        let bits = u128::MAX >> (128 - size * 8);
        let first = op.inputs.first()?;
        let read = |node| self.read(node, program);
        match op.opcode {
            OpCode::Copy if first.size == size => read(first),
            OpCode::IntZext if first.size < size => Some(Value::Integer(read(first)?.integer()?)),
            // x64 IMUL can sign-extend both sources to 16 bytes and extract
            // the low half, even for a constant array index in a debug build.
            OpCode::IntSext if first.size < size => {
                let n = read(first)?.integer()?;
                let shift = 128 - first.size * 8;
                let signed = ((n << shift) as i128) >> shift;
                Some(Value::Integer(signed as u128 & bits))
            }
            OpCode::IntMult if first.size == size => {
                let second = op.inputs.get(1)?;
                if second.size != size {
                    return None;
                }
                let product = read(first)?
                    .integer()?
                    .checked_mul(read(second)?.integer()?)?;
                (product <= bits).then_some(Value::Integer(product))
            }
            OpCode::Subpiece if first.size >= size => {
                let offset = op.inputs.get(1)?;
                if offset.space != "const" || offset.offset > u64::from(first.size - size) {
                    return None;
                }
                Some(Value::Integer(
                    (read(first)?.integer()? >> (offset.offset * 8)) & bits,
                ))
            }
            OpCode::IntAdd | OpCode::IntSub if first.size == size && size <= 8 => {
                let second = op.inputs.get(1)?;
                if second.size != size {
                    return None;
                }
                let left = read(first)?;
                let right = read(second)?;
                let (base, amount) = match (left, right) {
                    (base, Value::Integer(n)) => (base, n),
                    (Value::Integer(n), base) if op.opcode == OpCode::IntAdd => (base, n),
                    _ => return None,
                };
                let shift = 64 - size * 8;
                let offset = ((u64::try_from(amount).ok()? << shift) as i64) >> shift;
                let delta = if op.opcode == OpCode::IntAdd {
                    offset
                } else {
                    offset.checked_neg()?
                };
                base.add(delta, size, program)
            }
            OpCode::Load
                if op.space.as_deref() == Some("ram")
                    && size == program.target.pointer_bytes as u32 =>
            {
                let address = op.inputs.get(1)?;
                if address.size != size {
                    return None;
                }
                match read(address)? {
                    Value::Stack(at) => self.spills.get(&at).copied(),
                    Value::TableSlot(slot) => Value::load(program, slot),
                    value => Value::load(program, value.target()?.target),
                }
            }
            _ => None,
        }
    }

    fn instruction(
        &mut self,
        code: &InstructionPcode,
        program: &LoadedProgram,
    ) -> Option<IndirectTarget> {
        for op in &code.operations {
            // The walk already checked the machine successors. Branches
            // preserve registers, but instruction temporaries still expire.
            if matches!(op.opcode, OpCode::Branch | OpCode::Cbranch) {
                break;
            }
            if transfer(op.opcode) {
                let result = if op.opcode == OpCode::Callind
                    && op.inputs.len() == 1
                    && op.inputs[0].size == program.target.pointer_bytes as u32
                {
                    self.read(&op.inputs[0], program).and_then(Value::target)
                } else {
                    None
                };
                self.clear();
                return result;
            }
            if op.opcode == OpCode::Store {
                self.store(op, program);
            } else if let Some(out) = &op.output {
                let value = self.evaluate(op, program);
                self.write(out, value);
            }
        }
        self.registers.retain(|&(unique, _), _| !unique);
        None
    }
}

impl Trace {
    fn incoming(
        &self,
        program: &LoadedProgram,
        view: &FunctionView,
        stack: Option<(u64, u32)>,
    ) -> BTreeMap<u64, Values> {
        if program.target.name != "x86-64"
            || !matches!(
                program.target.format,
                object::BinaryFormat::Pe | object::BinaryFormat::Elf
            )
            || !view.warnings.is_empty()
            || self.charged > MAX_TRACE_OPS
        {
            return BTreeMap::new();
        }
        crate::data_analysis::solve(
            view.address,
            &view.blocks,
            &view.edges,
            self.code.len() + self.charged,
            Values::intersect,
            |block, values, remaining| {
                values.begin_block(stack);
                for instruction in &block.instructions {
                    let Some(code) = self.code.get(&instruction.address) else {
                        values.clear();
                        continue;
                    };
                    *remaining = remaining.checked_sub(code.operations.len())?;
                    values.instruction(code, program);
                    if values.exhausted {
                        return None;
                    }
                }
                values.end_block();
                Some(())
            },
        )
        // An edited body can have disconnected blocks, including another
        // predecessor of a reachable join with no state from the entry.
        .filter(|inputs| inputs.len() == view.blocks.len())
        .unwrap_or_default()
    }
}

impl LoadedProgram {
    pub(in crate::analysis) fn annotate_indirect(&mut self, view: &mut FunctionView, trace: Trace) {
        let mut unresolved = BTreeMap::new();
        for (index, call) in view.calls.iter().enumerate() {
            if call.target.is_none() && call.no_return.is_none() {
                unresolved.insert(call.address, index);
            }
        }
        if unresolved.is_empty() {
            return;
        }
        self.prepare_pointers();
        let stack = self
            .program
            .architecture()
            .manager
            .get_stack_space()
            .and_then(|s| s.get_spacebase(0).ok())
            .filter(|sp| {
                sp.space
                    .as_ref()
                    .is_some_and(|s| s.get_name() == "register")
                    && sp.size == self.target.pointer_bytes as u32
            })
            .map(|sp| (sp.offset, sp.size));
        let mut inputs = trace.incoming(self, view, stack);
        for block in &view.blocks {
            if !block
                .instructions
                .iter()
                .any(|i| unresolved.contains_key(&i.address))
            {
                continue;
            }
            let mut values = inputs.remove(&block.address).unwrap_or_default();
            values.begin_block(stack);
            for instruction in &block.instructions {
                let Some(code) = trace.code.get(&instruction.address) else {
                    values.clear();
                    continue;
                };
                if let Some(hint) = values.instruction(code, self)
                    && let Some(&index) = unresolved.get(&instruction.address)
                    && instruction.address.checked_add(code.length as u64) != Some(hint.target)
                    && self
                        .definitions
                        .allows_pc(view.address, instruction.address)
                    && self.definitions.allows_entry(hint.target)
                    && function_at(&self.info.functions, hint.target).is_some()
                    && crate::call_analysis::code_address(&self.info, hint.target)
                {
                    view.calls[index].inferred = Some(hint);
                }
            }
        }
    }
}
