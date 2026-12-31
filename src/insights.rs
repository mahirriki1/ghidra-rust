//! Supplemental x86-64 evidence. Derive from complete instruction encodings
//! in one graph, never from displayed operands or unverified pseudocode.
use crate::model::FunctionView;
use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use std::fmt;

const MAX_INSNS: usize = 2048;
pub(crate) const MAX_ROWS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Insight {
    pub first: u64,
    pub last: u64,
    pub kind: Kind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Separate definitions of the same storage have separate rows.
    Stack { offset: i32, bytes: u8, reads: u16 },
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stack {
                offset,
                bytes,
                reads,
            } => write!(f, "Stack [rsp{offset:+}] · {bytes} bytes · {reads} reads"),
        }
    }
}

impl FunctionView {
    /// Recompute candidate evidence from this graph, including on project replay.
    pub fn insights(&self, architecture: &str) -> Vec<Insight> {
        if architecture != "x86-64" {
            return Vec::new();
        }
        scan(self)
    }
}

fn decode(pc: u64, bytes: &[u8]) -> Option<Instruction> {
    let mut decoder = Decoder::with_ip(64, bytes, pc, DecoderOptions::NONE);
    let i = decoder.decode();
    (!i.is_invalid()
        && i.len() == bytes.len()
        && i.next_ip() > pc
        && i.segment_prefix() == Register::None
        && !i.has_lock_prefix()
        && !i.has_rep_prefix()
        && !i.has_repne_prefix())
    .then_some(i)
}

pub(crate) fn scan(view: &FunctionView) -> Vec<Insight> {
    let mut out = Vec::new();
    let mut remaining = MAX_INSNS;
    for block in &view.blocks {
        if block.instructions.len() > remaining {
            break;
        }
        remaining -= block.instructions.len();
        let mut run = Vec::new();
        let mut next = block.address;
        for row in &block.instructions {
            let decoded = decode(row.address, &row.bytes);
            if decoded.is_none() || row.address != next {
                collect(&run, &mut out);
                run.clear();
            }
            if let Some(i) = decoded {
                next = i.next_ip();
                run.push(i);
            }
        }
        collect(&run, &mut out);
        if out.len() >= MAX_ROWS {
            break;
        }
    }
    out.truncate(MAX_ROWS);
    out
}

fn collect(run: &[Instruction], out: &mut Vec<Insight>) {
    stack_ranges(run, out);
}

// A stack range starts at an exact full store and extends to the last
// matching load. Keep only straight-line runs with a stable stack base.
// A different memory operand, address escape or implicit write ends the run.
fn stack_ranges(run: &[Instruction], out: &mut Vec<Insight>) {
    let mut current: Option<Insight> = None;
    for i in run {
        if i.mnemonic() == Mnemonic::Mov
            && i.op0_kind() == OpKind::Register
            && i.op0_register().is_gpr()
            && i.op0_register().full_register() != Register::RSP
            && i.op1_kind() != OpKind::Memory
            && i.op1_register().full_register() != Register::RSP
        {
            continue;
        }
        let store = i.op0_kind() == OpKind::Memory;
        let load = i.op1_kind() == OpKind::Memory
            && i.op0_register().is_gpr()
            && i.op0_register().full_register() != Register::RSP;
        if i.mnemonic() != Mnemonic::Mov
            || !(store || load)
            || i.memory_base() != Register::RSP
            || i.memory_index() != Register::None
        {
            current = None;
            continue;
        }
        let offset = i.memory_displacement64() as i32;
        let bytes = i.memory_size().size() as u8;
        if store {
            current = Some(Insight {
                first: i.ip(),
                last: i.ip(),
                kind: Kind::Stack {
                    offset,
                    bytes,
                    reads: 0,
                },
            });
        } else if let Some(Insight {
            first,
            kind:
                Kind::Stack {
                    offset: start,
                    bytes: width,
                    reads,
                },
            ..
        }) = &mut current
            && (*start, *width) == (offset, bytes)
        {
            *reads += 1;
            let row = Insight {
                first: *first,
                last: i.ip(),
                kind: Kind::Stack {
                    offset,
                    bytes,
                    reads: *reads,
                },
            };
            if *reads == 1 {
                out.push(row);
            } else {
                *out.last_mut().unwrap() = row;
            }
        } else {
            current = None;
        }
    }
}
