//! Bounded two-hop recognition for x86-64 ELF. A frame boundary alone says
//! nothing about return behavior and must never create an engine function.
use super::{NoReturnEvidence, NoReturnIndex, OpCode, Program};
use crate::model::{BinaryInfo, FunctionInfo, MAX_DATA_OPERATIONS_PER_INSTRUCTION, function_at};
use crate::pe_symbols::mapped_bytes;

const MAX_BODY_BYTES: u64 = 128;
const MAX_BODY_INSTRUCTIONS: usize = 32;
const MAX_IMAGE_INSTRUCTIONS: usize = 1024;

impl NoReturnIndex {
    /// Uses only the original image, prior to user names, signatures and
    /// discovery. Unsupported unwind data supplies no proof.
    pub(crate) fn inspect_elf(&mut self, program: &Program, info: &BinaryInfo, bytes: &[u8]) {
        if info.format != "ELF" || info.architecture != "x86-64" {
            return;
        }
        let slots = super::elf_slots::imports(bytes, info).unwrap_or_default();
        self.add_slots(slots.keys().copied());
        self.elf_slots
            .extend(slots.keys().filter(|pc| self.slots.contains(pc)));
        let mut records = 0;
        let Some(frames) = crate::elf_function_metadata::frames(bytes, info, &mut records) else {
            return;
        };
        self.exceptions = crate::elf_function_metadata::Exceptions::parse(
            bytes,
            info,
            &frames,
            crate::model::MAX_METADATA_RECORDS - records,
        );
        if (self.terminal_imports.is_empty() && slots.is_empty()) || info.functions_truncated {
            return;
        }
        let mut remaining = MAX_IMAGE_INSTRUCTIONS;
        // Round two can only see results from round one. This makes depth
        // independent of address order and prevents cycles from seeding proof.
        for second in [false, true] {
            let mut found = Vec::new();
            for (&start, &end) in &frames.ranges {
                if remaining == 0 {
                    break;
                }
                if !(5..=MAX_BODY_BYTES).contains(&(end - start))
                    || self.targets.contains(&start)
                    || self.exceptions.has_personality(start)
                {
                    continue;
                }
                // Cheap prefilter before invoking the decoder. No raw match can
                // terminate a block: verify each instruction and the call below.
                let body = mapped_bytes(bytes, &info.sections, start, end - start, true);
                let (relative, indirect) = match body {
                    Some([.., 0xe8, a, b, c, d]) => ([*a, *b, *c, *d], false),
                    Some([.., 0xff, 0x15, a, b, c, d]) => ([*a, *b, *c, *d], true),
                    _ => continue,
                };
                let Some(callee) = end.checked_add_signed(i64::from(i32::from_le_bytes(relative)))
                else {
                    continue;
                };
                let (edge, evidence) = if second {
                    let Some(&evidence) = self.wrappers.get(&callee) else {
                        continue;
                    };
                    if indirect || self.wrappers.contains_key(&start) {
                        continue;
                    }
                    (NoReturnEvidence::InferredWrapper { callee }, evidence)
                } else {
                    let terminal = if indirect
                        && slots.get(&callee) == Some(&true)
                        && self.slots.contains(&callee)
                    {
                        NoReturnEvidence::ImportSlot { slot: callee }
                    } else if !indirect && self.terminal_imports.contains(&callee) {
                        NoReturnEvidence::InferredWrapper { callee }
                    } else {
                        continue;
                    };
                    (terminal, terminal)
                };
                if (start..=end).contains(&callee)
                    || info
                        .functions
                        .get(info.functions.partition_point(|f| f.address <= start))
                        .is_some_and(|f| f.address < end)
                {
                    continue;
                }
                if straight_line(self, program, start, end, edge, &mut remaining) {
                    found.push((start, evidence));
                }
                if remaining == 0 {
                    self.incomplete = true;
                    break;
                }
            }
            if found.is_empty() {
                break;
            }
            self.wrappers.extend(found);
        }
    }

    /// Stripped symbols may only be materialized by discovery or inventory
    /// replay. Mark those prototypes when they become available.
    pub(crate) fn mark_wrappers(&self, program: &mut Program, functions: &[FunctionInfo]) -> bool {
        let mut known = self
            .wrappers
            .keys()
            .copied()
            .filter(|&address| function_at(functions, address).is_some())
            .peekable();
        known.peek().is_none() || super::mark_targets(program, known)
    }
}

fn straight_line(
    index: &NoReturnIndex,
    program: &Program,
    mut pc: u64,
    end: u64,
    evidence: NoReturnEvidence,
    remaining: &mut usize,
) -> bool {
    for _ in 0..MAX_BODY_INSTRUCTIONS {
        if *remaining == 0 {
            return false;
        }
        *remaining -= 1;
        let Some(code) = program.pcode(pc, 1).ok().and_then(|mut list| list.pop()) else {
            return false;
        };
        let Some(next) = pc.checked_add(code.length as u64) else {
            return false;
        };
        if code.address != pc
            || next <= pc
            || next > end
            || code.operations.len() > MAX_DATA_OPERATIONS_PER_INSTRUCTION
        {
            return false;
        }
        for (i, op) in code.operations.iter().enumerate() {
            match op.opcode {
                OpCode::Call | OpCode::Callind => {
                    if next != end || i + 1 != code.operations.len() {
                        return false;
                    }
                    return match (op.opcode, evidence) {
                        (OpCode::Call, NoReturnEvidence::InferredWrapper { callee }) => {
                            code.length == 5
                                && op
                                    .inputs
                                    .first()
                                    .is_some_and(|v| v.space == "ram" && v.offset == callee)
                        }
                        (OpCode::Callind, NoReturnEvidence::ImportSlot { slot }) => {
                            code.length == 6 && index.read_slot(&code, i) == Some(slot)
                        }
                        _ => false,
                    };
                }
                OpCode::Callother
                | OpCode::Branch
                | OpCode::Branchind
                | OpCode::Cbranch
                | OpCode::Return => return false,
                _ => {}
            }
        }
        if next == end {
            return false;
        }
        pc = next;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_bytes_alone_do_not_establish_a_wrapper() {
        // All bodies end with E8 <rel32> or those same bytes as data.
        // The known callee is at 0x1100.
        for (prefix, valid) in [
            (&[0x55, 0x48, 0x89, 0xe5][..], true), // push rbp; mov rbp,rsp
            (&[0x74, 0x05], false),                // a branch bypasses the call
            (&[0xc3], false),                      // a return precedes it
            (&[0xff, 0xd0], false),                // another call
            (&[0x48, 0xb8, 0, 0, 0], false),       // embedded in movabs
            (&[0x90; MAX_BODY_INSTRUCTIONS], false),
        ] {
            let end = 0x1000 + prefix.len() as u64 + 5;
            let mut bytes = prefix.to_vec();
            bytes.push(0xe8);
            bytes.extend((0x1100 - end as i32).to_le_bytes());
            let program = Program::from_raw_bytes(bytes, "x86:LE:64:default:gcc", 0x1000).unwrap();
            let mut remaining = MAX_IMAGE_INSTRUCTIONS;
            let verify = |callee, budget: &mut usize| {
                straight_line(
                    &NoReturnIndex::default(),
                    &program,
                    0x1000,
                    end,
                    NoReturnEvidence::InferredWrapper { callee },
                    budget,
                )
            };
            assert_eq!(verify(0x1100, &mut remaining), valid);
            assert!(remaining < MAX_IMAGE_INSTRUCTIONS);
            assert!(!verify(0x1101, &mut remaining));
            assert!(!verify(0x1100, &mut 0));
        }
    }
}
