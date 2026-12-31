//! Supplemental x86-64 evidence. Derive from complete instruction encodings
//! in one graph, never from displayed operands or unverified pseudocode.
use crate::model::{FunctionView, MAX_GRAPH_INSTRUCTIONS};
use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use std::fmt;

pub(crate) const MAX_ROWS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Insight {
    pub first: u64,
    pub last: u64,
    pub kind: Kind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Library {
        name: &'static str,
        abi: &'static str,
    },
    Extremum {
        left: Register,
        right: Register,
        dest: Register,
        minimum: bool,
        signed: bool,
    },
    Compare {
        left: Register,
        right: Register,
        op: &'static str,
        dest: Register,
        on_true: Option<Register>,
    },
    Array {
        base: Register,
        stride: u8,
        count: u16,
    },
    Record {
        base: Register,
        fields: u16,
        extent: u32,
    },
    Pointer {
        base: Register,
        offset: u32,
        inner: u32,
        bytes: u8,
    },
    /// Separate definitions of the same storage have separate rows.
    Stack { offset: i32, bytes: u8, reads: u16 },
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Library { name, abi } => write!(f, "Possible {name} implementation · {abi}"),
            Self::Extremum {
                left,
                right,
                dest,
                minimum,
                signed,
            } => write!(
                f,
                "{dest:?} = {}_{}({left:?}, {right:?})",
                if *signed { "signed" } else { "unsigned" },
                if *minimum { "min" } else { "max" }
            ),
            Self::Compare {
                left,
                right,
                op,
                dest,
                on_true,
            } => {
                if let Some((symbol, cast)) = op.split_once(' ') {
                    write!(
                        f,
                        "{dest:?} = ({cast}({left:?}) {symbol} {cast}({right:?}))"
                    )?;
                } else {
                    write!(f, "{dest:?} = ({left:?} {op} {right:?})")?;
                }
                if let Some(value) = on_true {
                    write!(f, " ? {value:?} : {dest:?}")?;
                }
                Ok(())
            }
            Self::Array {
                base,
                stride,
                count,
            } => write!(f, "{base:?} · array? {count} × {stride} bytes"),
            Self::Record {
                base,
                fields,
                extent,
            } => write!(f, "{base:?} · record? {fields} fields · ≥ {extent} bytes"),
            Self::Pointer {
                base,
                offset,
                inner,
                bytes,
            } => write!(
                f,
                "[{base:?}+{offset:#x}] · pointer? read {bytes} bytes at +{inner:#x}"
            ),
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
    out.extend(library(view));
    let mut remaining = MAX_GRAPH_INSTRUCTIONS;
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
                if out.len() >= MAX_ROWS {
                    return out;
                }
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
    out
}

fn collect(run: &[Instruction], out: &mut Vec<Insight>) {
    stack_ranges(run, out);
    layouts(run, out);
    comparisons(run, out);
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
                // A full page can still extend the last range on later reads.
                if out.len() >= MAX_ROWS {
                    return;
                }
                out.push(row);
            } else {
                *out.last_mut().unwrap() = row;
            }
        } else {
            current = None;
        }
    }
}

// Only classify complete consecutive runs. A conflicting load must not
// leave a plausible prefix of the same base classified as an array.
fn load(i: &Instruction) -> Option<(Register, u32, u8)> {
    let base = i.memory_base();
    let offset = i.memory_displacement64();
    let width = i.memory_size().size() as u8;
    (matches!(
        i.mnemonic(),
        Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd
    ) && i.op0_kind() == OpKind::Register
        && i.op0_register().is_gpr()
        && i.op1_kind() == OpKind::Memory
        && base.is_gpr64()
        && !matches!(base, Register::RSP | Register::RBP)
        && i.memory_index() == Register::None
        && offset <= 65536 - u64::from(width))
    .then_some((base, offset as u32, width))
}

fn layouts(mut run: &[Instruction], out: &mut Vec<Insight>) {
    // An indexed access through the same base could explain mixed-width
    // reads as an array viewed through a byte pointer. Suppress the layout
    // for that register throughout this run, even if the index came first.
    let mut indexed = [false; 16];
    for i in run {
        let base = i.memory_base();
        if base.is_gpr64() && i.memory_index() != Register::None {
            indexed[base.number()] = true;
        }
    }
    for pair in run.windows(2) {
        if out.len() >= MAX_ROWS {
            return;
        }
        if let Some((base, offset, 8)) = load(&pair[0])
            && let Some((via, inner, bytes)) = load(&pair[1])
            && pair[0].op0_register() == via
        {
            out.push(Insight {
                first: pair[0].ip(),
                last: pair[1].ip(),
                kind: Kind::Pointer {
                    base,
                    offset,
                    inner,
                    bytes,
                },
            });
        }
    }
    while let Some((first, rest)) = run.split_first() {
        if out.len() >= MAX_ROWS {
            return;
        }
        run = rest;
        let Some((base, 0, stride)) = load(first) else {
            continue;
        };
        if indexed[base.number()] || first.op0_register().full_register() == base {
            continue;
        }
        let mut end = u32::from(stride);
        let mut count = 1;
        let mut mixed = false;
        let mut dense = true;
        let mut valid = true;
        let mut last = first.ip();
        while let Some((next, rest)) = run.split_first() {
            let Some((reg, offset, width)) = load(next) else {
                break;
            };
            if reg != base {
                break;
            }
            valid &= offset >= end;
            dense &= offset == end;
            mixed |= width != stride;
            end = offset + u32::from(width);
            last = next.ip();
            count += 1;
            run = rest;
            if next.op0_register().full_register() == base {
                break;
            }
        }
        if !valid {
            continue;
        }
        let kind = if mixed {
            Kind::Record {
                base,
                fields: count,
                extent: end,
            }
        } else if dense && count >= 3 {
            Kind::Array {
                base,
                stride,
                count,
            }
        } else {
            continue;
        };
        out.push(Insight {
            first: first.ip(),
            last,
            kind,
        });
    }
}

// A single flag-preserving register copy may initialize the false arm
// of a min/max idiom, either before or after the compare. Reject aliases.
fn extremum(ops: &[Instruction]) -> Option<Insight> {
    use Mnemonic::*;
    let [first, second, select] = ops else {
        return None;
    };
    let (cmp, copy) = if first.mnemonic() == Cmp {
        (first, second)
    } else {
        (second, first)
    };
    if cmp.mnemonic() != Cmp
        || copy.mnemonic() != Mov
        || ops
            .iter()
            .any(|i| i.op0_kind() != OpKind::Register || i.op1_kind() != OpKind::Register)
    {
        return None;
    }
    let (left, right) = (cmp.op0_register(), cmp.op1_register());
    let dest = select.op0_register();
    if dest != copy.op0_register()
        || left == right
        || [left.full_register(), right.full_register()].contains(&dest.full_register())
    {
        return None;
    }
    let takes_left = match (select.op1_register(), copy.op1_register()) {
        (a, b) if a == left && b == right => true,
        (a, b) if a == right && b == left => false,
        _ => return None,
    };
    let (less, signed) = match select.mnemonic() {
        Cmovl | Cmovle => (true, true),
        Cmovg | Cmovge => (false, true),
        Cmovb | Cmovbe => (true, false),
        Cmova | Cmovae => (false, false),
        _ => return None,
    };
    Some(Insight {
        first: first.ip(),
        last: select.ip(),
        kind: Kind::Extremum {
            left,
            right,
            dest,
            minimum: takes_left == less,
            signed,
        },
    })
}

fn comparisons(run: &[Instruction], out: &mut Vec<Insight>) {
    use Mnemonic::*;
    for (index, pair) in run.windows(2).enumerate() {
        if out.len() >= MAX_ROWS {
            return;
        }
        if index > 0
            && let Some(row) = extremum(&run[index - 1..=index + 1])
        {
            out.push(row);
            continue;
        }
        let (cmp, consume) = (&pair[0], &pair[1]);
        if cmp.mnemonic() != Cmp
            || cmp.op0_kind() != OpKind::Register
            || cmp.op1_kind() != OpKind::Register
            || consume.op0_kind() != OpKind::Register
        {
            continue;
        }
        let op = match consume.mnemonic() {
            Sete | Cmove => "==",
            Setne | Cmovne => "!=",
            Setl | Cmovl => "< signed",
            Setle | Cmovle => "<= signed",
            Setg | Cmovg => "> signed",
            Setge | Cmovge => ">= signed",
            Setb | Cmovb => "< unsigned",
            Setbe | Cmovbe => "<= unsigned",
            Seta | Cmova => "> unsigned",
            Setae | Cmovae => ">= unsigned",
            _ => continue,
        };
        let dest = consume.op0_register();
        let on_true = if consume.op_count() == 2 {
            if consume.op1_kind() != OpKind::Register || consume.op1_register() == dest {
                continue;
            }
            Some(consume.op1_register())
        } else {
            None
        };
        out.push(Insight {
            first: cmp.ip(),
            last: consume.ip(),
            kind: Kind::Compare {
                left: cmp.op0_register(),
                right: cmp.op1_register(),
                op,
                dest,
                on_true,
            },
        });
    }
}

// Full leaf bodies only. REP is intentional here, unlike ordinary scalar
// evidence. Match each instruction boundary and the pointer return, not
// just a byte search for the string instruction.
fn library(view: &FunctionView) -> Option<Insight> {
    let [block] = view.blocks.as_slice() else {
        return None;
    };
    if block.address != view.address
        || !view.edges.is_empty()
        || !view.calls.is_empty()
        || !view.warnings.is_empty()
        || block.instructions.len() > 10
    {
        return None;
    }
    let mut pc = view.address;
    let mut ops = Vec::new();
    for row in &block.instructions {
        if row.address != pc {
            return None;
        }
        pc = pc.checked_add(row.bytes.len() as u64)?;
        ops.push(row.bytes.as_slice());
    }
    let body = ops
        .strip_prefix(&[&[0xf3, 0x0f, 0x1e, 0xfa][..]])
        .unwrap_or(&ops);
    let (name, abi) = match body {
        // Save destination, move byte count to RCX, copy and return.
        [[0x48, 0x89, 0xf8], [0x48, 0x89, 0xd1], [0xf3, 0xa4], [0xc3]]
        | [[0x48, 0x89, 0xd1], [0x48, 0x89, 0xf8], [0xf3, 0xa4], [0xc3]] => ("memcpy", "System V"),
        // Preserve destination in R8 while AL holds the fill byte.
        [
            [0x49, 0x89, 0xf8],
            [0x48, 0x89, 0xd1],
            [0x89, 0xf0],
            [0xf3, 0xaa],
            [0x4c, 0x89, 0xc0],
            [0xc3],
        ] => ("memset", "System V"),
        // Windows also preserves the two nonvolatile index registers.
        [
            [0x57],
            [0x56],
            [0x48, 0x89, 0xc8],
            [0x48, 0x89, 0xcf],
            [0x48, 0x89, 0xd6],
            [0x4c, 0x89, 0xc1],
            [0xf3, 0xa4],
            [0x5e],
            [0x5f],
            [0xc3],
        ] => ("memcpy", "Microsoft x64"),
        _ => return None,
    };
    Some(Insight {
        first: view.address,
        last: block.instructions.last()?.address,
        kind: Kind::Library { name, abi },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_stack_range_can_grow_without_admitting_more_rows() {
        let mut bytes = [0x89, 0x04, 0x24, 0x8b, 0x14, 0x24].repeat(MAX_ROWS);
        bytes.extend_from_slice(&[
            0x8b, 0x0c, 0x24, // another read of the final slot
            0x89, 0x04, 0x24, 0x8b, 0x14, 0x24, // new lifetime
            0x39, 0xf8, 0x0f, 0x94, 0xc0, // cmp and sete
        ]);
        let run: Vec<_> = Decoder::new(64, &bytes, DecoderOptions::NONE)
            .into_iter()
            .collect();
        let mut rows = Vec::new();
        collect(&run, &mut rows);
        assert_eq!(rows.len(), MAX_ROWS);
        let last = rows.last().unwrap();
        assert_eq!(last.last, (MAX_ROWS * 6) as u64);
        assert!(matches!(last.kind, Kind::Stack { reads: 2, .. }));
    }
}
