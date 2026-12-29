//! Small, block-local constant flow on the same p-code as the displayed
//! graph. No values cross joins, calls or instructions with internal flow.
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

#[derive(Default)]
struct Values(BTreeMap<Storage, (u32, IndirectTarget)>);

impl Values {
    fn write(&mut self, out: &PcodeVarnode, next: Option<IndirectTarget>) {
        let Some((unique, start)) = storage(out) else {
            return;
        };
        let Some(end) = start.checked_add(u64::from(out.size)) else {
            self.0.clear();
            return;
        };
        // A partial write invalidates the entire tracked value, including
        // overlapping register aliases (e.g. AL in RAX).
        self.0.retain(|&(space, address), &mut (size, _)| {
            space != unique || address >= end || address.saturating_add(u64::from(size)) <= start
        });
        if let Some(value) = next
            && self.0.len() < MAX_DATA_TRACKED_VALUES
        {
            self.0.insert((unique, start), (out.size, value));
        }
    }

    fn read(&self, input: &PcodeVarnode, program: &LoadedProgram) -> Option<IndirectTarget> {
        if !(1..=8).contains(&input.size) {
            return None;
        }
        match input.space.as_str() {
            "const" => Some(IndirectTarget {
                target: input.offset & mask(input.size),
                pointer_slot: None,
            }),
            "ram" if input.size == program.target.pointer_bytes as u32 => Some(IndirectTarget {
                target: program.read_only_pointer(input.offset)?,
                pointer_slot: Some(input.offset),
            }),
            _ => {
                let (size, value) = self.0.get(&storage(input)?)?;
                (*size == input.size).then_some(*value)
            }
        }
    }

    fn evaluate(&self, op: &PcodeOperation, program: &LoadedProgram) -> Option<IndirectTarget> {
        let size = op.output.as_ref()?.size;
        if !(1..=8).contains(&size) {
            return None;
        }
        let first = op.inputs.first()?;
        match op.opcode {
            OpCode::Copy if first.size == size => self.read(first, program),
            OpCode::IntZext if first.size < size => self.read(first, program),
            OpCode::IntAdd | OpCode::IntSub if first.size == size => {
                let second = op.inputs.get(1)?;
                if second.size != size {
                    return None;
                }
                let (base, amount) = if second.space == "const" {
                    (self.read(first, program)?, second)
                } else if op.opcode == OpCode::IntAdd && first.space == "const" {
                    (self.read(second, program)?, first)
                } else {
                    return None;
                };
                let shift = 64 - size * 8;
                let offset = ((amount.offset << shift) as i64) >> shift;
                let delta = if op.opcode == OpCode::IntAdd {
                    offset
                } else {
                    offset.checked_neg()?
                };
                let target = base.target.checked_add_signed(delta)?;
                if base.pointer_slot.is_some() {
                    // Allow a constant slot on a loaded table pointer only
                    // within *one* read-only data range. The intermediate
                    // address cannot be a code target. A later LOAD has to
                    // read and validate the final slot independently.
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
                }
                (target <= mask(size)).then_some(IndirectTarget {
                    target,
                    pointer_slot: base.pointer_slot,
                })
            }
            OpCode::Load
                if op.space.as_deref() == Some("ram")
                    && size == program.target.pointer_bytes as u32 =>
            {
                let address = op.inputs.get(1)?;
                if address.size != size {
                    return None;
                }
                let slot = self.read(address, program)?.target;
                Some(IndirectTarget {
                    target: program.read_only_pointer(slot)?,
                    pointer_slot: Some(slot),
                })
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
            if transfer(op.opcode) {
                let result = if op.opcode == OpCode::Callind
                    && op.inputs.len() == 1
                    && op.inputs[0].size == program.target.pointer_bytes as u32
                {
                    self.read(&op.inputs[0], program)
                } else {
                    None
                };
                self.0.clear();
                return result;
            }
            if let Some(out) = &op.output {
                let value = self.evaluate(op, program);
                self.write(out, value);
            }
        }
        self.0.retain(|&(unique, _), _| !unique);
        None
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
        for block in &view.blocks {
            if !block
                .instructions
                .iter()
                .any(|i| unresolved.contains_key(&i.address))
            {
                continue;
            }
            let mut values = Values::default();
            for instruction in &block.instructions {
                let Some(code) = trace.code.get(&instruction.address) else {
                    values.0.clear();
                    continue;
                };
                if let Some(hint) = values.instruction(code, self)
                    && let Some(&index) = unresolved.get(&instruction.address)
                    && instruction.address.checked_add(code.length as u64) != Some(hint.target)
                    && function_at(&self.info.functions, hint.target).is_some()
                    && crate::call_analysis::code_address(&self.info, hint.target)
                {
                    view.calls[index].inferred = Some(hint);
                }
            }
        }
    }
}
