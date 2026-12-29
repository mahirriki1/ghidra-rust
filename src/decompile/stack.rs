//! Address-of stack locals have no varnode print mark. The spacebase PTRSUB
//! printer uses input 1's actual high symbol and marks the expression with
//! its op. Capture only exact, exclusive locals from the final analysis.
use super::{Architecture, BTreeMap, BTreeSet, Funcdata, OpCode, OpId, OpMark, globals};
use crate::{local_symbols::Locals, semantic::LocalStorage};

#[derive(Default)]
pub(super) struct Stack {
    // A restricted-lifetime or overlapping slot can still be shown using
    // its ordinary SSA marks. Never use that slot to infer an extra link.
    pub(super) exclusive: BTreeSet<usize>,
    pub(super) marks: BTreeMap<(OpId, u32), usize>,
}

impl Stack {
    pub(super) fn capture(data: &Funcdata, arch: &Architecture, locals: &Locals) -> Self {
        let mut result = Self::default();
        let (Some(scope), Some(space), Ok(db)) = (
            data.localmap,
            arch.manager.get_stack_space(),
            arch.symboltab_ref(),
        ) else {
            return result;
        };
        for (&symbol, &local) in &locals.symbols {
            let id = &locals.variables[local].identity;
            if id.storage == LocalStorage::Stack
                && db.symbol(symbol).scope == scope
                && globals::exclusive_span(db, &space, symbol)
                    == Some((id.offset, u64::from(id.size)))
            {
                result.exclusive.insert(local);
            }
        }
        if result.exclusive.is_empty() {
            return result;
        }
        for (&node, &local) in &locals.nodes {
            let vn = data.vn(node);
            if !vn.is_constant()
                || vn.is_annotation()
                || !result.exclusive.contains(&local)
                || vn.get_offset() != locals.variables[local].identity.offset
            {
                continue;
            }
            let Some(high) = vn.get_high_option().map(|id| data.high(id)) else {
                continue;
            };
            if high.is_unmerged() || high.get_symbol_offset() != 0 {
                continue;
            }
            let Some(id) = vn.lone_descend() else {
                continue;
            };
            let op = data.op(id);
            if !op.is_dead()
                && op.code() == OpCode::Ptrsub
                && op.get_in_option(1) == Some(node)
                && op
                    .get_in_option(0)
                    .is_some_and(|base| data.vn(base).is_spacebase())
            {
                result.marks.insert((id, op.get_time()), local);
            }
        }
        result
    }

    pub(super) fn address(&self, mark: OpMark) -> Option<usize> {
        self.marks.get(&(mark.id, mark.time)).copied()
    }
}
