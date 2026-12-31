//! Must-constant propagation over the completed instruction walk. No evidence
//! is emitted here: a later predecessor (especially a back edge) can invalidate
//! a provisional constant. Replay the final states once in display order.
use super::{Retained, Values};
use crate::model::{BasicBlock, Edge, EdgeKind};
use std::collections::{BTreeMap, VecDeque};

/// Limit the extra work to four passes over this function's retained p-code,
/// instructions and edges. Even empty blocks and empty p-code cost work.
const PASSES: usize = 4;

impl Values {
    /// Meet at a join. Only identical complete register ranges can survive.
    /// At a block boundary all entries are carried, never fresh or unique.
    fn intersect(&mut self, other: &Self) -> bool {
        let before = self.entries.len();
        self.entries.retain(|key, (width, known)| {
            other
                .entries
                .get(key)
                .is_some_and(|(size, incoming)| *width == *size && known.value == incoming.value)
        });
        before != self.entries.len()
    }
}

/// An empty map means use block-local evaluation. Return None on exhaustion
/// so the caller can mark partial coverage and discard all provisional facts.
pub(super) fn incoming(
    entry: u64,
    blocks: &[BasicBlock],
    edges: &[Edge],
    retained: &BTreeMap<u64, Retained>,
    operations: usize,
    big_endian: bool,
) -> Option<BTreeMap<u64, Values>> {
    solve(
        entry,
        blocks,
        edges,
        retained.len() + operations,
        Values::intersect,
        |block, values, remaining| {
            values.big_endian = big_endian;
            for instruction in &block.instructions {
                let Some(code) = retained.get(&instruction.address) else {
                    *values = Values::new(big_endian);
                    continue;
                };
                *remaining = remaining.checked_sub(code.operations.len())?;
                for op in &code.operations {
                    values.apply(op);
                    if values.exhausted {
                        return None;
                    }
                }
                values.end_instruction(code);
            }
            Some(())
        },
    )
}

/// Shared by discovery data references and displayed indirect calls. Callers
/// supply complete edges only, charge retained operations before evaluation,
/// and return true from the intersection only when facts were lost.
pub(crate) fn solve<V: Clone + Default>(
    entry: u64,
    blocks: &[BasicBlock],
    edges: &[Edge],
    retained_work: usize,
    intersect: impl Fn(&mut V, &V) -> bool,
    transfer: impl Fn(&BasicBlock, &mut V, &mut usize) -> Option<()>,
) -> Option<BTreeMap<u64, V>> {
    if blocks.len() < 2 || edges.is_empty() {
        return Some(BTreeMap::new());
    }
    let mut remaining = PASSES * (blocks.len() + edges.len() + retained_work);
    let mut successors = vec![Vec::new(); blocks.len()];
    let index = |address| blocks.binary_search_by_key(&address, |b| b.address).ok();
    let Some(start) = index(entry) else {
        return Some(BTreeMap::new());
    };
    for edge in edges {
        let (Some(from), Some(to)) = (index(edge.source), edge.target.and_then(index)) else {
            return Some(BTreeMap::new());
        };
        if edge.kind == EdgeKind::Unknown {
            return Some(BTreeMap::new());
        }
        successors[from].push(to);
    }
    // Absence means not reached yet. Entry has an implicit caller with no
    // known registers, even when a back edge points directly to it.
    let mut inputs = BTreeMap::from([(entry, V::default())]);
    let mut pending = VecDeque::from([start]);
    let mut queued = vec![false; blocks.len()];
    while let Some(i) = pending.pop_front() {
        queued[i] = false;
        remaining = remaining.checked_sub(1 + successors[i].len())?;
        if successors[i].is_empty() {
            continue;
        }
        let block = &blocks[i];
        remaining = remaining.checked_sub(block.instructions.len())?;
        let mut values = inputs[&block.address].clone();
        transfer(block, &mut values, &mut remaining)?;
        for &next in &successors[i] {
            let address = blocks[next].address;
            let changed = if let Some(previous) = inputs.get_mut(&address) {
                intersect(previous, &values)
            } else {
                inputs.insert(address, values.clone());
                true
            };
            if changed && !queued[next] {
                pending.push_back(next);
                queued[next] = true;
            }
        }
    }
    Some(inputs)
}
