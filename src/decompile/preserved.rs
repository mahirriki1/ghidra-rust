//! Per-call evidence for registers preserved or overwritten by a known
//! callee. Refine only the individual call, never a shared ABI or prototype.

mod arm64;
mod effect;
mod leaf;

use crate::selection::ExecutableRanges;
use ghidra_decompiler::{
    action::{Action, BREAK_START, STATUS_BREAKSTARTHIT, TMPBREAK_START},
    architecture::Architecture,
    error::Result,
    funcdata::Funcdata,
    op::OpId,
    opcodes::OpCode,
    pcoderaw::VarnodeData,
};
use std::sync::Arc;

// The engine has linked call specifications here, but has not yet built
// the SSA edges where it would substitute a speculative call result.
const BEFORE_SSA: &str = "fullloop";
// Parameter trials now have storage, but the engine has not chosen inputs.
const BEFORE_ARGUMENTS: &str = "activeparam";
const MAX_CALLS: i32 = 128;
const MAX_PRECEDING_OPS: usize = 64;
const MAX_DECODES: usize = 256;

pub(super) struct Analysis<'a> {
    action: &'a mut dyn Action,
    executable: &'a ExecutableRanges,
    hook: Option<&'static str>,
    capture_stores: bool,
    pub(super) entry_stores: super::entry_stack::EntryStores,
}

impl<'a> Analysis<'a> {
    pub(super) fn new(
        action: &'a mut dyn Action,
        executable: &'a ExecutableRanges,
        language: &str,
        capture_stores: bool,
    ) -> Self {
        Self {
            action,
            executable,
            capture_stores,
            entry_stores: Default::default(),
            hook: match language {
                "x86:LE:64:default:gcc" | "x86:LE:64:default:windows" => Some(BEFORE_SSA),
                "AARCH64:LE:64:v8A:default"
                | "AARCH64:LE:64:v8A:windows"
                | "AARCH64:LE:64:AppleSilicon:default" => Some(BEFORE_ARGUMENTS),
                _ => None,
            },
        }
    }

    pub(super) fn repeat(&mut self, data: &mut Funcdata, arch: &mut Architecture) -> Result<()> {
        self.action.reset(data, arch);
        self.perform(data, arch).map(drop)
    }

    pub(super) fn perform(&mut self, data: &mut Funcdata, arch: &mut Architecture) -> Result<i32> {
        self.entry_stores = Default::default();
        let Some(name) = self.hook else {
            return self.action.perform(data, arch);
        };
        let Some(hook) = self.action.get_sub_action(name) else {
            return self.action.perform(data, arch);
        };
        if hook.base().breakpoint & (BREAK_START | TMPBREAK_START) != 0 {
            return self.action.perform(data, arch);
        }
        hook.base_mut().breakpoint |= BREAK_START;
        let paused = Pause {
            action: self.action,
            name,
        };
        // A restart rebuilds the call specs. Parameter recovery also
        // repeats for delayed inputs. Cap the number of optional pauses
        // and share the callee inspection budget across those iterations.
        let mut budget = MAX_DECODES;
        let limit = if name == BEFORE_SSA { 2 } else { 8 };
        for _ in 0..limit {
            let status = paused.action.perform(data, arch)?;
            if status >= 0
                || paused
                    .action
                    .get_sub_action(name)
                    .is_none_or(|hook| hook.base().status != STATUS_BREAKSTARTHIT)
            {
                return Ok(status);
            }
            if name == BEFORE_ARGUMENTS {
                arm64::refine(data, arch, self.executable, &mut budget);
                if budget == 0 {
                    break;
                }
                continue;
            }
            if self.capture_stores {
                self.entry_stores =
                    super::entry_stack::EntryStores::capture(data, arch, self.executable);
            }
            refine_calls(data, arch, self.executable);
        }
        drop(paused);
        self.action.perform(data, arch)
    }
}

// The original action is shared by successive renderings. Restore its
// breakpoint configuration even if analysis exits through an error or panic.
struct Pause<'a> {
    action: &'a mut dyn Action,
    name: &'static str,
}

impl Drop for Pause<'_> {
    fn drop(&mut self) {
        if let Some(hook) = self.action.get_sub_action(self.name) {
            hook.base_mut().breakpoint &= !BREAK_START;
        }
    }
}

fn refine_calls(data: &mut Funcdata, arch: &mut Architecture, executable: &ExecutableRanges) {
    if data.num_calls() == 0 || data.is_jumptable_recovery_on() {
        return;
    }
    let Some(code) = arch.manager.get_default_code_space() else {
        return;
    };
    let Ok(rax) = arch.translator().and_then(|t| t.get_register("RAX")) else {
        return;
    };
    if rax.size != 8 || code.get_word_size() != 1 {
        return;
    }
    let mut budget = MAX_DECODES;
    for index in 0..data.num_calls().min(MAX_CALLS) {
        if budget == 0 {
            break;
        }
        let id = data.get_call_specs(index);
        let spec = data.call_spec(id);
        let op = data.op(spec.get_op());
        let source = op.get_addr();
        let target = spec.get_entry_address();
        if op.code() != OpCode::Call
            || op.is_dead()
            || op.get_out().is_some()
            || op.get_parent().is_none()
            || !source.get_space().is_some_and(|s| Arc::ptr_eq(s, &code))
            || !target.get_space().is_some_and(|s| Arc::ptr_eq(s, &code))
            || target == &data.baseaddr
            || !has_definition(data, spec.get_op(), &rax, executable)
            || spec.is_output_active()
                && spec.is_auto_killed_by_call(arch)
                && has_wide_outputs(data, arch, &rax)
        {
            continue;
        }
        if leaf::preserves_rax(
            arch,
            executable,
            source.get_offset(),
            target.get_offset(),
            &mut budget,
        ) {
            effect::mark_rax(data.call_spec_mut(id), arch, &rax);
        }
    }
}

// Win64's automatic handling of outputs also covers overlapping register
// ranges. Leave that path alone for callers using wider aliases (YMM/ZMM).
fn has_wide_outputs(data: &Funcdata, arch: &Architecture, rax: &VarnodeData) -> bool {
    let Ok(xmm) = arch.translator().and_then(|t| t.get_register("XMM0")) else {
        return true;
    };
    [rax, &xmm].iter().any(|reg| {
        let address = reg.get_addr();
        data.begin_loc_size(reg.size as i32 + 1, &address)
            .is_some_and(|key| key.addr == address.ordering_key())
    })
}

// Walk the current basic block only. A partial write, intervening call
// or unknown operation prevents an earlier definition from qualifying.
fn has_definition(
    data: &Funcdata,
    call: OpId,
    rax: &VarnodeData,
    executable: &ExecutableRanges,
) -> bool {
    let register = rax.get_addr();
    let call_pc = data.op(call).get_addr().get_offset();
    let mut current = call;
    for _ in 0..MAX_PRECEDING_OPS {
        let Some(prev) = data.op_previous_op(current) else {
            return false;
        };
        let op = data.op(prev);
        if op.is_call_or_branch()
            || op.is_marker()
            || matches!(op.code(), OpCode::Callother | OpCode::Return)
        {
            return false;
        }
        if let Some(out) = op.get_out() {
            let value = data.vn(out);
            if value.intersects_addr(&register, rax.size as i32) {
                // The loader can supply bytes across a section boundary.
                // Require file-backed code from the definition to the call.
                let pc = op.get_addr().get_offset();
                return value.get_addr() == &register
                    && value.get_size() == rax.size as i32
                    && pc < call_pc
                    && executable.contains_span(pc, call_pc - pc);
            }
        }
        current = prev;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{decompile::render, model::SectionInfo, semantic::TokenKind, signatures};
    use ghidra_decompiler::program::Program;

    const ENTRY: u64 = 0x1000;
    const HELPER: u64 = ENTRY + 0x80;

    fn caller(abi: &str, bytes: &[u8], leaf: &[u8]) -> (Program, [SectionInfo; 1]) {
        let mut image = bytes.to_vec();
        image.resize((HELPER - ENTRY) as usize, 0xcc);
        image.extend_from_slice(leaf);
        let size = image.len() as u64;
        let mut p = Program::from_raw_bytes(image, abi, ENTRY).unwrap();
        p.set_function_name(ENTRY, "caller").unwrap();
        p.set_function_name(HELPER, "helper").unwrap();
        (
            p,
            [SectionInfo {
                arm_mode: None,
                name: ".text".into(),
                address: ENTRY,
                size,
                file_offset: 0,
                file_size: size,
                executable: true,
            }],
        )
    }

    #[test]
    fn windows_float_result_and_preserved_integer_are_independent() {
        let (mut p, sections) = caller(
            "x86:LE:64:default:windows",
            &[
                0x48, 0x83, 0xec, 0x38, // sub rsp, 56
                0x89, 0x4c, 0x24, 0x20, // mov [rsp+32], ecx
                0x48, 0x8d, 0x4c, 0x24, 0x20, // lea rcx, [rsp+32]
                0xb8, 9, 0, 0, 0, // mov eax, 9
                0xe8, 0x69, 0, 0, 0, // call helper
                0xf3, 0x0f, 0x2c, 0xc8, // cvttss2si ecx, xmm0
                0x01, 0xc8, // add eax, ecx
                0x48, 0x83, 0xc4, 0x38, 0xc3, // add rsp, 56 and ret
            ],
            &[0xf3, 0x0f, 0x10, 0x01, 0xc3], // movss xmm0, [rcx] and ret
        );
        let (text, mappings, info) = render(&mut p, ENTRY, &sections).unwrap();
        assert!(
            text.contains("float") && text.contains(" + 9;") && !text.contains("extraout_"),
            "{text}"
        );
        assert!(
            info.tokens
                .iter()
                .any(|t| t.kind == TokenKind::Call { target: HELPER })
        );
        // The engine folds the constant into ADD. Its mapping must identify
        // the arithmetic operation even when the original MOV disappears.
        let pos = text.find("9;").unwrap();
        assert!(
            mappings
                .iter()
                .any(|m| (m.start..m.end).contains(&pos) && m.addresses.contains(&(ENTRY + 27))),
            "{text}\n{mappings:?}"
        );
        assert_eq!(render(&mut p, ENTRY, &sections).unwrap().0, text);
    }

    #[test]
    fn windows_vector_aliases_wider_than_the_kill_record_disable_inference() {
        let mut p =
            Program::from_raw_bytes(vec![0xc3], "x86:LE:64:default:windows", ENTRY).unwrap();
        let arch = p.architecture();
        let pc = ghidra_decompiler::address::Address::new(
            arch.manager.get_default_code_space().unwrap(),
            ENTRY,
        );
        let scope = arch.symboltab_ref().unwrap().get_global_scope().unwrap();
        let mut data = Funcdata::new("caller", "caller", Some(scope), &pc, None, 1, arch).unwrap();
        let translator = arch.translator().unwrap();
        let rax = translator.get_register("RAX").unwrap();
        let xmm = translator.get_register("XMM0").unwrap();
        let ymm = translator.get_register("YMM0").unwrap();
        data.new_varnode(xmm.size as i32, &xmm.get_addr(), None, arch)
            .unwrap();
        assert!(!has_wide_outputs(&data, arch, &rax));
        data.new_varnode(ymm.size as i32, &ymm.get_addr(), None, arch)
            .unwrap();
        assert!(has_wide_outputs(&data, arch, &rax));
    }

    #[test]
    fn a_gap_in_the_callers_immediate_prevents_preservation() {
        let (mut p, [code]) = caller(
            "x86:LE:64:default:gcc",
            &[
                0xb8, 9, 0, 0, 0, // mov eax, 9
                0xe8, 0x76, 0, 0, 0,    // call helper
                0xc3, // ret
            ],
            &[0xc3],
        );
        // The loader can supply the entire instruction, but the executable
        // section only covers the opcode. The CALL and helper remain intact.
        let mut opcode = code.clone();
        opcode.file_size = 1;
        opcode.size = 1;
        let mut rest = code.clone();
        rest.address += 5;
        rest.file_offset += 5;
        rest.size -= 5;
        rest.file_size -= 5;
        let partial = render(&mut p, ENTRY, &[opcode, rest]).unwrap().0;
        assert!(!partial.contains("return 9;"), "{partial}");
        let complete = render(&mut p, ENTRY, &[code]).unwrap().0;
        assert!(complete.contains("return 9;"), "{complete}");
    }

    #[test]
    fn a_locked_void_caller_stays_void_and_the_shared_action_is_restored() {
        let abi = "x86:LE:64:default:gcc";
        let (mut p, sections) = caller(
            abi,
            &[
                0xb8, 9, 0, 0, 0, // mov eax, 9
                0xe8, 0x76, 0, 0, 0,    // call helper
                0xc3, // ret
            ],
            &[0xc3],
        );
        let signature = signatures::FunctionSignature {
            convention: Default::default(),
            arguments: Default::default(),
            type_context: String::new(),
            function: ENTRY,
            engine: signatures::SIGNATURE_FINGERPRINT.into(),
            abi: abi.into(),
            return_type: signatures::SignatureType {
                base: signatures::SignatureBase::Void,
                pointer_depth: 0,
            },
            parameters: Vec::new(),
        };
        signatures::apply(&mut p, &[signature], abi).unwrap();
        let (text, _, _) = render(&mut p, ENTRY, &sections).unwrap();
        assert!(
            text.trim_start().starts_with("void caller(") && text.contains("helper("),
            "{text}"
        );
        assert!(!text.contains("return 9"), "{text}");
        let action = p.architecture().allacts.get_current().unwrap();
        assert_eq!(
            action.get_sub_action(BEFORE_SSA).unwrap().base().breakpoint,
            0
        );
    }
}
