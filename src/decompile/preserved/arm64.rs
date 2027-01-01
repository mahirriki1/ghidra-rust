//! Windows, generic AAPCS64 and Apple reserve x8 for an indirect return.
//! An untyped direct call may also see leftover scratch work there. When
//! the callee overwrites x8 before any possible read, veto only that trial.
//! The engine still owns all other arguments, SSA, print marks and names.
use super::{Architecture, ExecutableRanges, Funcdata, MAX_CALLS, OpCode, VarnodeData};
use ghidra_decompiler::{
    address::Address,
    fspec::FuncCallSpecs,
    space::{SpaceRef, SpaceType},
    translate::PcodeEmit,
    types::TypeClass,
};
use std::sync::Arc;

const MAX_PREFIX: usize = 16;
const MAX_TRIALS: i32 = 64;

pub(super) fn refine(
    data: &mut Funcdata,
    arch: &Architecture,
    executable: &ExecutableRanges,
    budget: &mut usize,
) {
    if data.num_calls() == 0 || data.is_jumptable_recovery_on() {
        return;
    }
    let Some(code) = arch.manager.get_default_code_space() else {
        return;
    };
    let Some(x8) = hidden_register(arch) else {
        return;
    };
    for index in 0..data.num_calls().min(MAX_CALLS) {
        if *budget == 0 {
            break;
        }
        let id = data.get_call_specs(index);
        let spec = data.call_spec(id);
        let op = data.op(spec.get_op());
        let call = op.get_addr();
        let entry = spec.get_entry_address();
        if op.code() != OpCode::Call
            || op.is_dead()
            || op.get_parent().is_none()
            || entry == &data.baseaddr
            || ![entry, call].iter().all(|addr| {
                addr.get_offset().is_multiple_of(4)
                    && addr
                        .get_space()
                        .is_some_and(|space| Arc::ptr_eq(space, &code))
            })
        {
            continue;
        }
        let Some(trial) = candidate(spec, arch, &x8, op.num_input()) else {
            continue;
        };
        // A failed optional decode cannot change even this call's trials.
        let overwritten = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            overwrites(arch, executable, call, entry, &x8, budget).is_some()
        }))
        .unwrap_or(false);
        if overwritten {
            data.call_spec_mut(id)
                .get_active_input()
                .get_trial_mut(trial)
                .mark_no_use();
        }
    }
}

fn hidden_register(arch: &Architecture) -> Option<VarnodeData> {
    let model = arch.proto_models.try_get(arch.defaultfp?)?;
    let x8 = arch.translator().ok()?.get_register("x8").ok()?;
    let slot = model.get_input()?.get_entry().first()?;
    (x8.size == 8
        && !model.is_unknown()
        && !model.is_merged()
        && model.get_inject_upon_entry() < 0
        && model.get_inject_upon_return() < 0
        && slot.is_exclusion()
        && slot.get_join_record().is_none()
        && slot.get_type() == TypeClass::HiddenRet
        && slot.get_min_size() == 8
        && slot.get_size() == 8
        && slot.justified_contain(&x8.get_addr(), 8) == 0)
        .then_some(x8)
}

fn candidate(
    spec: &FuncCallSpecs,
    arch: &Architecture,
    x8: &VarnodeData,
    inputs: i32,
) -> Option<i32> {
    // Input locks do not create recovery trials. Additionally exclude
    // declared, custom, variadic and otherwise non-default prototypes.
    if !spec.is_input_active()
        || spec.get_model() != arch.defaultfp
        || spec.num_params(arch) != 0
        || spec.is_output_locked(arch)
        || spec.is_model_locked()
        || spec.is_override()
        || spec.get_comparable_flags() != 0
        || spec.get_inject_id() >= 0
        || spec.is_no_return()
        || spec.is_inline()
        || spec.has_custom_storage()
        || spec.has_input_errors()
        || spec.has_output_errors()
        || spec.is_paramshift_applied()
        || spec.get_paramshift() != 0
    {
        return None;
    }
    let active = spec.get_active_input_ref();
    if active.get_num_trials() > MAX_TRIALS {
        return None;
    }
    let mut found = None;
    for index in 0..active.get_num_trials() {
        let trial = active.get_trial(index);
        if trial.get_address() != &x8.get_addr() {
            continue;
        }
        if found.is_some()
            || trial.is_checked()
            || trial.get_size() != 8
            || !(1..inputs).contains(&trial.get_slot())
        {
            return None;
        }
        found = Some(index);
    }
    found
}

// Only an actual aligned BL to this exact entry qualifies. Do not transfer
// evidence from a suggested indirect target, a thunk or a branch over data.
fn overwrites(
    arch: &Architecture,
    executable: &ExecutableRanges,
    call: &Address,
    entry: &Address,
    x8: &VarnodeData,
    budget: &mut usize,
) -> Option<()> {
    *budget = budget.checked_sub(1)?;
    let ram = arch.manager.get_default_code_space()?;
    let pc = call.get_offset();
    if ram.get_word_size() != 1 || !executable.contains_span(pc, 4) {
        return None;
    }
    let mut bytes = [0; 4];
    arch.loader.as_ref()?.load_fill(&mut bytes, call).ok()?;
    let ins = u32::from_le_bytes(bytes);
    let delta = ((ins << 6) as i32) >> 4; // sign-extend imm26 and scale by four
    if ins >> 26 != 0b100101
        || matches!(delta, 0 | 4)
        || pc.checked_add_signed(i64::from(delta))? != entry.get_offset()
    {
        return None;
    }

    let translator = arch.translator().ok()?;
    let mut pc = entry.get_offset();
    let mut effects = Prefix {
        ram: &ram,
        x8,
        written_end: x8.offset,
        unknown: false,
        emitted: false,
    };
    for _ in 0..MAX_PREFIX {
        *budget = budget.checked_sub(1)?;
        if !executable.contains_span(pc, 4) {
            return None;
        }
        effects.emitted = false;
        let address = Address::new(ram.clone(), pc);
        if translator.one_instruction(&mut effects, &address).ok()? != 4
            || effects.unknown
            || !effects.emitted
        {
            return None;
        }
        if effects.written_end == x8.offset + 8 {
            return Some(());
        }
        pc = pc.checked_add(4)?;
    }
    None
}

struct Prefix<'a> {
    ram: &'a SpaceRef,
    x8: &'a VarnodeData,
    // A write to w8 may lift as two steps, followed by zero extension
    // from those same four bytes. Only the untouched bytes are live-ins.
    written_end: u64,
    unknown: bool,
    emitted: bool,
}

impl Prefix<'_> {
    fn overlaps_live_input(&self, value: &VarnodeData) -> bool {
        self.written_end < self.x8.offset + 8
            && self
                .x8
                .space
                .as_ref()
                .zip(value.space.as_ref())
                .is_some_and(|(a, b)| Arc::ptr_eq(a, b))
            && value.offset < self.x8.offset + 8
            && value.offset.saturating_add(value.size.into()) > self.written_end
    }
}

impl PcodeEmit for Prefix<'_> {
    fn dump(
        &mut self,
        _: &Address,
        opcode: OpCode,
        output: Option<&VarnodeData>,
        inputs: &[VarnodeData],
    ) -> ghidra_decompiler::error::Result<()> {
        use OpCode::*;
        self.emitted = true;
        // Do not reason across control flow, opaque operations, or
        // memory-mapped register effects.
        let ordinary = match opcode {
            Load | Store => inputs.first().is_some_and(|v| {
                v.space
                    .as_ref()
                    .is_some_and(|s| s.get_type() == SpaceType::Constant)
                    && v.offset == self.ram.get_index() as u64
            }),
            // AArch64 SLEIGH also computes temporary flags on plain ADD.
            IntCarry | IntScarry | IntSborrow | IntSless | IntLess | IntEqual | IntNotequal
            | Copy | IntAdd | IntSub | IntMult | IntZext | IntSext | IntAnd | IntOr | IntXor
            | IntLeft | IntRight | IntSright | Subpiece | Piece => true,
            _ => false,
        };
        if !ordinary || inputs.iter().any(|v| self.overlaps_live_input(v)) {
            self.unknown = true;
        } else if let Some(out) = output {
            if out.space.as_ref().is_some_and(|s| Arc::ptr_eq(s, self.ram)) {
                self.unknown = true;
            } else if self.overlaps_live_input(out) && out.offset <= self.written_end {
                self.written_end = out
                    .offset
                    .saturating_add(out.size.into())
                    .min(self.x8.offset + 8);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{decompile::render, model::SectionInfo, semantic::TokenKind};
    use ghidra_decompiler::program::Program;

    const BASE: u64 = 0x1000;
    const HELPER: u64 = BASE + 28;
    const WINDOWS: &str = "AARCH64:LE:64:v8A:windows";
    const RET: u32 = 0xd65f03c0;

    fn fixture(language: &str, tail: &[u32]) -> (Program, [SectionInfo; 1]) {
        let bytes: Vec<_> = [
            0xf81f0ffe, // str lr, [sp, #-16]!
            0xd28006e8, // mov x8, #55
            0x52800060, // mov w0, #3
            0x528000a1, // mov w1, #5
            0x94000003, // bl helper
            0xf84107fe, // ldr lr, [sp], #16
            RET,
        ]
        .into_iter()
        .chain(tail.iter().copied())
        .flat_map(u32::to_le_bytes)
        .collect();
        let size = bytes.len() as u64;
        let mut p = Program::from_raw_bytes(bytes, language, BASE).unwrap();
        p.set_function_name(BASE, "caller").unwrap();
        p.set_function_name(HELPER, "helper").unwrap();
        (
            p,
            [SectionInfo {
                arm_mode: None,
                name: ".text".into(),
                address: BASE,
                size,
                file_offset: 0,
                file_size: size,
                executable: true,
            }],
        )
    }

    #[test]
    fn discard_scratch_only_for_a_proven_overwrite_and_keep_real_call_marks() {
        for abi in [
            WINDOWS,
            "AARCH64:LE:64:v8A:default",
            "AARCH64:LE:64:AppleSilicon:default",
        ] {
            for (first, expected) in [
                (0x0b010008, "helper(3,5)"),      // add w8, w0, w1
                (0xb9000100, "helper(0x37,3,5)"), // str w0, [x8]
            ] {
                let (mut p, sections) = fixture(abi, &[first, 0x0b010100, RET]);
                let (text, mappings, info) = render(&mut p, BASE, &sections).unwrap();
                assert!(text.contains(expected), "{abi}: {text}");
                let call = info
                    .tokens
                    .iter()
                    .find(|t| t.kind == TokenKind::Call { target: HELPER })
                    .unwrap();
                assert!(mappings.iter().any(|m| m.start <= call.start
                    && m.end >= call.end
                    && m.addresses.contains(&(BASE + 16))));
                info.validate_in_image(&text, BASE, &sections, Some("AArch64"))
                    .unwrap();
                let action = p.architecture().allacts.get_current().unwrap();
                assert_eq!(
                    action
                        .get_sub_action(super::super::BEFORE_ARGUMENTS)
                        .unwrap()
                        .base()
                        .breakpoint,
                    0
                );
            }
        }
    }

    #[test]
    fn the_proof_requires_complete_direct_call_and_callee_instructions() {
        let (mut p, mut sections) = fixture(
            WINDOWS,
            &[
                0xd10083ff, // sub sp, sp, #32
                0xf9000fe1, // str x1, [sp, #24]
                0xf9000be0, // str x0, [sp, #16]
                0xf9400be8, // ldr x8, [sp, #16]
            ],
        );
        let arch = p.architecture();
        let ram = arch.manager.get_default_code_space().unwrap();
        let x8 = hidden_register(arch).unwrap();
        let prove = |call, target, sections: &[SectionInfo], budget: &mut usize| {
            overwrites(
                arch,
                &ExecutableRanges::new(sections).unwrap(),
                &Address::new(ram.clone(), call),
                &Address::new(ram.clone(), target),
                &x8,
                budget,
            )
            .is_some()
        };
        let mut remaining = 9;
        assert!(prove(BASE + 16, HELPER, &sections, &mut remaining));
        assert!(!prove(BASE + 16, HELPER, &sections, &mut remaining));
        assert_eq!(remaining, 0);
        let mut available = 100;
        assert!(!prove(BASE + 12, HELPER, &sections, &mut available));
        assert!(!prove(BASE + 16, HELPER + 4, &sections, &mut available));
        sections[0].file_size -= 1;
        assert!(!prove(BASE + 16, HELPER, &sections, &mut available));
    }

    #[test]
    fn do_not_cross_reads_opaque_transfers_or_the_prefix_budget() {
        for prefix in [
            vec![0xf9000100],             // str x0, [x8]
            vec![0x0b010108],             // add w8, w8, w1
            vec![0x34000040],             // cbz w0, +8
            vec![0xd63f0020],             // blr x1
            vec![0x91000400; MAX_PREFIX], // long sequence of add x0, x0, #1
        ] {
            let tail = [prefix, vec![0xb9400008, RET]].concat();
            let (mut p, sections) = fixture(WINDOWS, &tail);
            let arch = p.architecture();
            let ram = arch.manager.get_default_code_space().unwrap();
            let mut remaining = 64;
            assert!(
                overwrites(
                    arch,
                    &ExecutableRanges::new(&sections).unwrap(),
                    &Address::new(ram.clone(), BASE + 16),
                    &Address::new(ram.clone(), HELPER),
                    &hidden_register(arch).unwrap(),
                    &mut remaining
                )
                .is_none(),
                "{tail:x?}"
            );
        }
    }
}
