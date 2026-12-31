//! Match the engine's printed integer to the same live varnode captured
//! before printing. Rewritten operands and synthetic printer literals can
//! have no exact correspondence and are deliberately left alone.
use crate::semantic::{IntegerToken, MAX_INTEGERS, MAX_TOKENS};
use ghidra_decompiler::{
    funcdata::Funcdata, op::PcodeOp, prettyprint::VarnodeMark, varnode::VarnodeId,
};
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct Integers {
    inputs: BTreeMap<VarnodeId, (u32, u64, u8)>,
    printed: Vec<IntegerToken>,
    examined: usize,
}

impl Integers {
    pub(super) fn observe(&mut self, data: &Funcdata, op: &PcodeOp) {
        for slot in 0..op.num_input() {
            if self.examined >= super::MAX_CAPTURED_OPS || self.inputs.len() >= MAX_TOKENS {
                break;
            }
            self.examined += 1;
            let Some(id) = op.get_in_option(slot) else {
                continue;
            };
            let vn = data.vn(id);
            if vn.is_constant() && !vn.is_annotation() && matches!(vn.get_size(), 1 | 2 | 4 | 8) {
                self.inputs.insert(
                    id,
                    (vn.get_create_index(), vn.get_offset(), vn.get_size() as u8),
                );
            }
        }
    }

    pub(super) fn emit(&mut self, start: usize, text: &str, mark: VarnodeMark) {
        if self.printed.len() >= MAX_INTEGERS {
            return;
        }
        let Some(&(creation, value, bytes)) = self.inputs.get(&mark.id) else {
            return;
        };
        let token = IntegerToken {
            start,
            end: start + text.len(),
            value,
            bytes,
        };
        if creation == mark.create_index && token.matches(text) {
            self.printed.push(token);
        }
    }

    pub(super) fn finish(&mut self, text: &str, used: usize) -> Vec<IntegerToken> {
        let mut tokens = std::mem::take(&mut self.printed);
        tokens.retain(|token| token.valid_span(text));
        tokens.truncate(MAX_TOKENS.saturating_sub(used));
        tokens
    }
}
