//! SSA construction can fold an initial stack store into a synthetic COPY
//! at a call site. Observe the original x64 entry block at the existing
//! pre-SSA pause. These observations alone never identify a variable.
use super::{Architecture, BTreeMap, ExecutableRanges, Funcdata, OpCode, PcodeOp};
use ghidra_decompiler::{block::BlockType, varnode::Varnode};
use std::sync::Arc;

const MAX_OPS: usize = 384;
const MAX_ALIASES: usize = 32;
const MAX_STORES: usize = 64;
const WIDTH: u64 = 8;

#[derive(Clone, Copy)]
struct Store {
    pc: u64,
    offset: i64,
    bytes: u32,
}

impl Store {
    fn overlaps(&self, start: i64, end: i64) -> bool {
        self.offset < end && self.offset + i64::from(self.bytes) > start
    }
}

#[derive(Default)]
pub(super) struct EntryStores(Vec<Store>);

impl EntryStores {
    pub(super) fn capture(
        data: &Funcdata,
        arch: &Architecture,
        executable: &ExecutableRanges,
    ) -> Self {
        let mut result = Self::default();
        if data.num_calls() == 0 || data.is_jumptable_recovery_on() {
            return result;
        }
        let (Ok(entry), Some(code), Some(memory), Some(sp)) = (
            data.block_get_start_block(data.get_basic_blocks()),
            arch.manager.get_default_code_space(),
            arch.manager.get_default_data_space(),
            arch.manager
                .get_stack_space()
                .and_then(|s| s.get_spacebase(0).ok()),
        ) else {
            return result;
        };
        let block = data.block(entry);
        if block.get_type() != BlockType::Basic
            || block.get_start() != data.baseaddr
            || block.size_in() != 0
            || memory.get_word_size() != 1
            || u64::from(sp.size) != WIDTH
            || sp.space.as_ref().is_none_or(|s| s.get_name() != "register")
        {
            return result;
        }
        let mut frame = Frame(BTreeMap::from([((false, sp.offset), 0)]));
        let mut current = block.get_op_list().front();
        let mut pc = data.baseaddr.get_offset();
        let mut pending: Option<Store> = None;
        let mut skip = false;
        for _ in 0..MAX_OPS {
            let Some(id) = current else { return result };
            current = data.obank.next_in_list(id, PcodeOp::BASIC_LIST);
            let op = data.op(id);
            let address = op.get_addr();
            let next_pc = address.get_offset();
            if op.is_dead()
                || op.get_parent() != Some(entry)
                || !address.get_space().is_some_and(|s| Arc::ptr_eq(s, &code))
                || next_pc < pc
                || !executable.contains(next_pc)
            {
                return Self::default();
            }
            if pc != next_pc {
                // Commit a whole, non-branching instruction only. Exclude
                // pushes, return-address saves and partial instructions.
                if let Some(store) = pending.take() {
                    if skip {
                        // PUSH can overwrite a value prepared below SP even
                        // though the push itself is not a definition witness.
                        let end = store.offset + i64::from(store.bytes);
                        result.0.retain(|old| !old.overlaps(store.offset, end));
                    } else {
                        result.0.push(store);
                        if result.0.len() == MAX_STORES {
                            return Self::default();
                        }
                    }
                }
                frame.0.retain(|&(temporary, _), _| !temporary);
                pc = next_pc;
                skip = false;
            }
            if op.is_call_or_branch()
                || op.is_flow_break()
                || matches!(
                    op.code(),
                    OpCode::Callother | OpCode::Indirect | OpCode::Multiequal
                )
            {
                return result;
            }
            if op.code() == OpCode::Store && op.num_input() == 3 {
                if pending.is_some() {
                    // One instruction has several effects on memory.
                    return Self::default();
                }
                let bytes = data.vn(op.get_in(2)).get_size();
                if (1..=256).contains(&bytes)
                    && data
                        .vn(op.get_in(0))
                        .get_space_from_const(&arch.manager)
                        .is_some_and(|s| Arc::ptr_eq(&s, &memory))
                    && let Some(offset) = frame.read(data.vn(op.get_in(1)))
                {
                    pending = Some(Store {
                        pc,
                        offset,
                        bytes: bytes as u32,
                    });
                } else {
                    // An unknown write might overlap an earlier observation.
                    // Keep only subsequent, independently witnessed stores.
                    result.0.clear();
                    skip = true;
                }
            }
            if let Some(output) = op.get_out() {
                let value = frame.evaluate(data, op);
                skip |= frame.write(data.vn(output), value, sp.offset);
            }
        }
        // A truncated entry may hide another write to the same bytes.
        Self::default()
    }

    /// Require a single unambiguous prefix store before the address was
    /// taken. Incoming SP offsets use the x64 stack space's signed encoding.
    pub(super) fn definition(&self, offset: u64, bytes: u32, before: u64) -> Option<u64> {
        let start = offset as i64;
        let end = start.checked_add(i64::from(bytes))?;
        let mut witness = None;
        for store in &self.0 {
            if store.pc >= before || !store.overlaps(start, end) {
                continue;
            }
            if witness.is_some() || store.offset != start || store.bytes != bytes {
                return None;
            }
            witness = Some(store.pc);
        }
        witness
    }
}

// Only full-width SP aliases and constant displacements. Unique storage
// expires at the next instruction and partial writes kill register aliases.
struct Frame(BTreeMap<(bool, u64), i64>);

impl Frame {
    fn location(vn: &Varnode) -> Option<(bool, u64)> {
        let temporary = match vn.get_space()?.get_name() {
            "unique" => true,
            "register" => false,
            _ => return None,
        };
        Some((temporary, vn.get_offset()))
    }

    fn read(&self, vn: &Varnode) -> Option<i64> {
        if vn.get_size() != WIDTH as i32 {
            return None;
        }
        self.0.get(&Self::location(vn)?).copied()
    }

    fn evaluate(&self, data: &Funcdata, op: &PcodeOp) -> Option<i64> {
        let a = data.vn(op.get_in_option(0)?);
        if op.code() == OpCode::Copy {
            return self.read(a);
        }
        let b = data.vn(op.get_in_option(1)?);
        let (base, amount) = if op.code() == OpCode::IntAdd && a.is_constant() {
            (b, a)
        } else {
            (a, b)
        };
        if !amount.is_constant() || amount.get_size() != WIDTH as i32 {
            return None;
        }
        let delta = amount.get_offset() as i64;
        let offset = match op.code() {
            OpCode::IntAdd => self.read(base)?.checked_add(delta)?,
            OpCode::IntSub => self.read(base)?.checked_sub(delta)?,
            _ => return None,
        };
        (offset.unsigned_abs() < 65_536).then_some(offset)
    }

    fn write(&mut self, out: &Varnode, value: Option<i64>, sp: u64) -> bool {
        let Some((temporary, start)) = Self::location(out) else {
            return false;
        };
        let Some(end) = u64::try_from(out.get_size())
            .ok()
            .and_then(|size| start.checked_add(size))
        else {
            self.0.clear();
            return true;
        };
        let overlaps = |at: u64| start < at.saturating_add(WIDTH) && at < end;
        self.0
            .retain(|&(space, address), _| space != temporary || !overlaps(address));
        if out.get_size() == WIDTH as i32
            && self.0.len() < MAX_ALIASES
            && let Some(offset) = value
        {
            self.0.insert((temporary, start), offset);
        }
        !temporary && overlaps(sp)
    }
}
