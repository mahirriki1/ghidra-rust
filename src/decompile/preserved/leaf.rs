//! Prove a direct x86-64 call preserves the accumulator, using the immutable
//! instruction bytes and the lifter's register writes, never a callee name.
use crate::selection::ExecutableRanges;
use ghidra_decompiler::address::Address;
use ghidra_decompiler::architecture::Architecture;
use ghidra_decompiler::opcodes::OpCode;
use ghidra_decompiler::pcoderaw::VarnodeData;
use ghidra_decompiler::space::{SpaceRef, SpaceType};
use ghidra_decompiler::translate::PcodeEmit;
use std::collections::BTreeSet;
use std::sync::Arc;

const MAX_LEAF_INSTRUCTIONS: usize = 64;

pub(super) fn preserves_rax(
    arch: &Architecture,
    executable: &ExecutableRanges,
    call: u64,
    entry: u64,
    budget: &mut usize,
) -> bool {
    // As in Program::pcode, keep a decoder failure local. We have not
    // modified the caller or its prototype when an optional proof fails.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        prove(arch, executable, call, entry, budget).is_some()
    }))
    .unwrap_or(false)
}

fn prove(
    arch: &Architecture,
    executable: &ExecutableRanges,
    call: u64,
    entry: u64,
    budget: &mut usize,
) -> Option<()> {
    // Do not trust a resolved indirect call, a thunk label, or a CALL used
    // to materialize the program counter. Check the actual E8 rel32.
    *budget = budget.checked_sub(1)?;
    let ram = arch.manager.get_default_code_space()?;
    let loader = arch.loader.as_ref()?;
    let after = call.checked_add(5)?;
    if !executable.contains_span(call, 5) || (call..=after).contains(&entry) {
        return None;
    }
    let mut bytes = [0; 5];
    loader
        .load_fill(&mut bytes, &Address::new(ram.clone(), call))
        .ok()?;
    let [0xe8, a, b, c, d] = bytes else {
        return None;
    };
    if after.checked_add_signed(i32::from_le_bytes([a, b, c, d]).into())? != entry {
        return None;
    }

    let translator = arch.translator().ok()?;
    let rax = translator.get_register("RAX").ok()?;
    let rsp = translator.get_register("RSP").ok()?;
    let mut pending = BTreeSet::from([entry]);
    let mut end = entry;
    let mut remaining = MAX_LEAF_INSTRUCTIONS;
    while let Some(pc) = pending.pop_first() {
        // Only forward conditional edges, with both paths queued. Visiting
        // in order rejects branches into an instruction and jumps over gaps.
        if pc != end || !executable.contains(pc) {
            return None;
        }
        remaining = remaining.checked_sub(1)?;
        *budget = budget.checked_sub(1)?;
        let address = Address::new(ram.clone(), pc);
        let mut effects = Effects {
            ram: &ram,
            executable,
            rax: &rax,
            rsp: &rsp,
            stack: false,
            emitted: false,
            flow: Flow::Next,
        };
        let len = usize::try_from(translator.one_instruction(&mut effects, &address).ok()?).ok()?;
        let mut raw = [0; 15]; // x86 instruction length limit
        if !(1..=raw.len()).contains(&len) || !executable.contains_span(pc, len as u64) {
            return None;
        }
        end = pc.checked_add(len as u64)?;
        if pc < after && call < end {
            return None;
        }
        if matches!(effects.flow, Flow::Next) && effects.emitted && !effects.stack {
            pending.insert(end);
            continue;
        }
        let raw = &mut raw[..len];
        loader.load_fill(raw, &address).ok()?;
        match effects.flow {
            // Only an ordinary near RET may touch the stack.
            Flow::Return if raw == [0xc3] => continue,
            _ if effects.stack => return None,
            Flow::Conditional(target)
                if target >= end
                    && matches!(raw, [0x70..=0x7f, _] | [0x0f, 0x80..=0x8f, _, _, _, _]) =>
            {
                pending.insert(target);
            }
            // An empty lift is inconclusive, except for known inert bytes
            // (NOP and ENDBR64 in ordinary direct control flow).
            Flow::Next if matches!(raw, [0x90] | [0xf3, 0x0f, 0x1e, 0xfa]) => {}
            _ => return None,
        }
        pending.insert(end);
    }
    Some(())
}

enum Flow {
    Next,
    Conditional(u64),
    Return,
    Unknown,
}

struct Effects<'a> {
    ram: &'a SpaceRef,
    executable: &'a ExecutableRanges,
    rax: &'a VarnodeData,
    rsp: &'a VarnodeData,
    stack: bool,
    emitted: bool,
    flow: Flow,
}

// Check byte intervals in the register space. A write to AH, for example,
// does not start at the accumulator's offset.
fn overlaps(register: &VarnodeData, value: &VarnodeData) -> bool {
    register
        .space
        .as_ref()
        .zip(value.space.as_ref())
        .is_some_and(|(a, b)| Arc::ptr_eq(a, b))
        && register.offset < value.offset.saturating_add(value.size.into())
        && value.offset < register.offset.saturating_add(register.size.into())
}

impl PcodeEmit for Effects<'_> {
    fn dump(
        &mut self,
        _: &Address,
        opcode: OpCode,
        output: Option<&VarnodeData>,
        inputs: &[VarnodeData],
    ) -> ghidra_decompiler::error::Result<()> {
        self.emitted = true;
        self.stack |= inputs.iter().chain(output).any(|v| overlaps(self.rsp, v));
        // A RIP-relative memory write may lift directly to a RAM output.
        // Do not follow the original bytes after a known store to code.
        if !matches!(self.flow, Flow::Next)
            || output.is_some_and(|v| {
                overlaps(self.rax, v)
                    || v.space.as_ref().is_some_and(|s| Arc::ptr_eq(s, self.ram))
                        && !self.executable.outside_code(v.offset, v.size.into())
            })
        {
            self.flow = Flow::Unknown;
            return Ok(());
        }
        use OpCode::*;
        self.flow = match opcode {
            Cbranch => match inputs {
                [dest, _]
                    if dest
                        .space
                        .as_ref()
                        .is_some_and(|s| Arc::ptr_eq(s, self.ram)) =>
                {
                    Flow::Conditional(dest.offset)
                }
                _ => Flow::Unknown,
            },
            Return => Flow::Return,
            // Indirect store effects are acceptable only in data memory.
            Load | Store
                if inputs.first().is_some_and(|space| {
                    space
                        .space
                        .as_ref()
                        .is_some_and(|s| s.get_type() == SpaceType::Constant)
                        && space.offset == self.ram.get_index() as u64
                }) =>
            {
                Flow::Next
            }
            Copy | IntEqual | IntNotequal | IntSless | IntSlessequal | IntLess | IntLessequal
            | IntZext | IntSext | IntAdd | IntSub | IntCarry | IntScarry | IntSborrow
            | Int2comp | IntNegate | IntXor | IntAnd | IntOr | IntLeft | IntRight | IntSright
            | IntMult | BoolNegate | BoolXor | BoolAnd | BoolOr | Piece | Subpiece | Popcount
            | Lzcount => Flow::Next,
            // No calls, tail jumps, indirect transfers or opaque user ops.
            _ => Flow::Unknown,
        };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::SectionInfo;
    use ghidra_decompiler::program::Program;

    const BASE: u64 = 0x1000;
    const CALL: &[u8] = &[0xe8, 3, 0, 0, 0, 0xcc, 0xcc, 0xcc];
    const FILL: &[u8] = &[
        0x83, 0x3f, 2, // cmp dword [rdi], 2
        0x76, 6, // jbe done
        0xc7, 7, 1, 0, 0, 0,    // mov dword [rdi], 1
        0xc3, // done: ret
    ];

    fn ranges(length: usize) -> ExecutableRanges {
        ExecutableRanges::new(&[SectionInfo {
            arm_mode: None,
            name: ".text".into(),
            address: BASE,
            size: length as u64,
            file_offset: 0,
            file_size: length as u64,
            executable: true,
        }])
        .unwrap()
    }

    fn program(bytes: Vec<u8>) -> Program {
        Program::from_raw_bytes(bytes, "x86:LE:64:default:gcc", BASE).unwrap()
    }

    #[test]
    fn one_charge_per_attempt_and_one_per_reachable_instruction() {
        let bytes = [CALL, FILL].concat();
        let executable = ranges(bytes.len());
        let mut p = program(bytes);
        let arch = p.architecture();
        let mut left = 9;
        assert!(preserves_rax(arch, &executable, BASE, BASE + 8, &mut left));
        assert_eq!(left, 4);
        assert!(!preserves_rax(arch, &executable, BASE, BASE + 8, &mut left));
        assert_eq!(left, 0);
        assert!(!preserves_rax(arch, &executable, BASE, BASE + 8, &mut left));
    }

    #[test]
    fn windows_x64_call_to_an_earlier_leaf_with_a_near_conditional_branch() {
        let bytes = vec![
            0x83, 0x39, 2, // cmp dword [rcx], 2
            0x0f, 0x86, 6, 0, 0, 0, // jbe done
            0xc7, 1, 1, 0, 0, 0,    // mov dword [rcx], 1
            0xc3, // done: ret
            0xe8, 0xeb, 0xff, 0xff, 0xff, // call rel32 -21
        ];
        let executable = ranges(bytes.len());
        let mut p = Program::from_raw_bytes(bytes, "x86:LE:64:default:windows", BASE).unwrap();
        let mut left = 5;
        assert!(preserves_rax(
            p.architecture(),
            &executable,
            BASE + 16,
            BASE,
            &mut left
        ));
    }

    #[test]
    fn only_a_matching_direct_call_and_complete_executable_spans_qualify() {
        let bytes = [
            CALL,
            FILL,
            &[
                0xe8, 0, 0, 0, 0, 0xc3, 0xe9, 3, 0, 0, 0, 0xcc, 0xcc, 0xcc, 0xc3,
            ],
        ]
        .concat();
        let executable = ranges(bytes.len());
        let mut p = program(bytes);
        let arch = p.architecture();
        let mut left = 64;
        let end = BASE + (CALL.len() + FILL.len()) as u64;
        assert!(!preserves_rax(arch, &executable, BASE, end - 1, &mut left));
        assert!(!preserves_rax(arch, &executable, end, end + 5, &mut left));
        assert!(!preserves_rax(
            arch,
            &executable,
            end + 6,
            end + 14,
            &mut left
        ));
        assert!(!preserves_rax(
            arch,
            &executable,
            u64::MAX - 2,
            BASE + 8,
            &mut left
        ));
        // The bytes are available to the lifter but not all file-backed code.
        let short = ranges(CALL.len() + FILL.len() - 2);
        assert!(!preserves_rax(arch, &short, BASE, BASE + 8, &mut left));
    }

    #[test]
    fn checks_all_exits_register_aliases_and_opaque_instructions() {
        // Keep the cases in one raw image so the architecture loads only once.
        let too_long = [vec![0x90; MAX_LEAF_INSTRUCTIONS], vec![0xc3]].concat();
        let cases: &[(bool, &[u8])] = &[
            (true, &[0xc3]),
            (true, FILL),
            (true, &[0xf3, 0x0f, 0x1e, 0xfa, 0x90, 0xc3]), // ENDBR64, NOP
            (true, &[0x89, 7, 0x31, 0xc9, 0xc3]),          // read EAX, write ECX
            (true, &[0x75, 1, 0xc3, 0xc3]),                // two returns
            (false, &[0x75, 1, 0xc3, 0xb0, 1, 0xc3]),      // clobber taken
            (false, &[0x75, 2, 0xb0, 1, 0xc3]),            // clobber fallthrough
            (false, &[0x48, 0x89, 0xc8, 0xc3]),            // RAX
            (false, &[0x31, 0xc0, 0xc3]),                  // EAX
            (false, &[0x66, 0x89, 0xc8, 0xc3]),            // AX
            (false, &[0xb4, 1, 0xc3]),                     // AH
            (false, &[0x9f, 0xc3]),                        // LAHF implicitly writes AH
            (false, &[0xf7, 0xe7, 0xc3]),                  // MUL implicitly writes EAX
            (false, &[0x89, 4, 0x24, 0xc3]),               // writes to the return slot
            (false, &[0xc6, 5, 0, 0, 0, 0, 0x90, 0xc3]),   // overwrites the following RET
            (false, &[0xc2, 8, 0]),                        // stack adjustment
            (false, &[0x75, 0xfe, 0xc3]),                  // loop
            (false, &[0x75, 1, 0x89, 0xc1, 0xc3]),         // overlapping instructions
            (false, &[0x75, 2, 0xc3, 0x90, 0xc3]),         // jumps over a gap
            (false, &[0xff, 0xe7, 0xc3]),                  // indirect jump
            (false, &[0xeb, 0, 0xc3]),                     // possible tail jump
            (false, &[0xe8, 1, 0, 0, 0, 0xc3, 0xc3]),      // nested call
            (false, &[0xff, 0xd7, 0xc3]),                  // indirect call
            (false, &[0x0f, 0x05, 0xc3]),                  // syscall
            (false, &[0xf3, 0xa4, 0xc3]),                  // internal p-code branches
            (false, &[0x0f, 0x0b, 0xc3]),                  // UD2
            (false, &too_long),
        ];
        let mut bytes = Vec::new();
        for &(_, leaf) in cases {
            bytes.extend_from_slice(CALL);
            bytes.extend_from_slice(leaf);
        }
        let executable = ranges(bytes.len());
        let mut p = program(bytes);
        let mut call = BASE;
        for &(expected, leaf) in cases {
            let entry = call + CALL.len() as u64;
            let mut left = MAX_LEAF_INSTRUCTIONS + 8;
            assert_eq!(
                preserves_rax(p.architecture(), &executable, call, entry, &mut left),
                expected,
                "leaf bytes {leaf:02x?}",
            );
            call = entry + leaf.len() as u64;
        }
    }
}
