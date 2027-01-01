//! Associate variable print marks with the base of an unambiguous data
//! symbol. A field access can have a different address from its base name.
use crate::{
    model::SectionInfo,
    semantic::{
        GlobalToken, MAX_GLOBAL_NAME_BYTES, MAX_GLOBAL_TOKENS, MAX_TOKENS, mapped_data_span,
        validate_data_sections,
    },
};
use ghidra_decompiler::{
    architecture::Architecture,
    database::{Database, SymbolEntryKind, SymbolId, SymbolKind},
    funcdata::Funcdata,
    op::OpId,
    opcodes::OpCode,
    prettyprint::{OpMark, VarnodeMark},
    space::{SpaceRef, SpaceType},
    varnode::{Varnode, VarnodeId},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

/// Both retyping and selection require the whole symbol to occupy a
/// single, exclusive range in the default byte-addressed data space.
pub(super) fn unique_span(db: &Database, space: &SpaceRef, id: SymbolId) -> Option<(u64, u64)> {
    if db.symbol(id).scope != db.get_global_scope()? {
        return None;
    }
    exclusive_span(db, space, id)
}

/// One exact, unaliased map entry in this space. The caller must separately
/// verify the symbol's scope (global data or the current function's frame).
pub(super) fn exclusive_span(db: &Database, space: &SpaceRef, id: SymbolId) -> Option<(u64, u64)> {
    let sym = db.symbol(id);
    let [mapping] = sym.mapentry.as_slice() else {
        return None;
    };
    let entry = db.entry(*mapping);
    let SymbolEntryKind::Map { addr, .. } = &entry.kind else {
        return None;
    };
    if !matches!(sym.kind, SymbolKind::Base)
        || sym.has_merge_problems()
        || entry.is_piece
        || entry.offset != 0
        || entry.size <= 0
        || entry.uselimit.num_ranges() != 0
        || space.get_word_size() != 1
        || !Arc::ptr_eq(addr.get_space()?, space)
    {
        return None;
    }
    // scope_find_overlap returns only one entry. The engine splits the
    // range map wherever another symbol starts or ends, including aliases.
    let base = addr.get_offset();
    let size = entry.size as u64;
    let last = base.checked_add(size - 1)?;
    let map = db
        .scope(sym.scope)
        .maptable
        .get(space.get_index() as usize)?
        .as_deref()?;
    let (first, end) = map.find(&base);
    (last <= space.get_highest()
        && end == first + 1
        && map.part(first).entry == *mapping
        && map.part_range(first).last == last)
        .then_some((base, size))
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Mark {
    Variable(VarnodeId, u32),
    Address(OpId, u32),
}

struct Symbol {
    name: String,
    base: u64,
    size: u64,
}

impl Symbol {
    fn contains(&self, vn: &Varnode, space: &SpaceRef) -> bool {
        vn.get_space().is_some_and(|s| Arc::ptr_eq(s, space))
            && vn.get_size() > 0
            && vn
                .get_offset()
                .checked_sub(self.base)
                .and_then(|off| off.checked_add(vn.get_size() as u64))
                .is_some_and(|end| end <= self.size)
    }
}

#[derive(Default)]
pub(super) struct Globals {
    symbols: Vec<Symbol>,
    marks: BTreeMap<Mark, Option<usize>>,
    spans: Vec<(usize, usize)>,
}

impl Globals {
    /// Only the final analysis supplies marks. The caller has already
    /// bounded the number of members across all high variables.
    pub(super) fn capture(
        data: &Funcdata,
        arch: &Architecture,
        members: BTreeMap<SymbolId, BTreeSet<VarnodeId>>,
    ) -> Self {
        let mut result = Self::default();
        if members.is_empty() {
            return result;
        }
        let (Ok(db), Some(space)) = (arch.symboltab_ref(), arch.manager.get_default_data_space())
        else {
            return result;
        };
        for (id, nodes) in members {
            if result.symbols.len() == MAX_GLOBAL_TOKENS {
                break;
            }
            let Some((base, size)) = unique_span(db, &space, id) else {
                continue;
            };
            let sym = db.symbol(id);
            let name = sym.get_display_name();
            if name.is_empty()
                || name.len() > MAX_GLOBAL_NAME_BYTES
                || name.chars().any(char::is_control)
            {
                continue;
            }
            let index = result.symbols.len();
            result.symbols.push(Symbol {
                name: name.to_owned(),
                base,
                size,
            });
            let symbol = &result.symbols[index];
            let mut backed = BTreeMap::new();
            for node in nodes {
                let vn = data.vn(node);
                let Some(high_id) = vn.get_high_option() else {
                    continue;
                };
                let high = data.high(high_id);
                if high.is_unmerged() || vn.is_annotation() {
                    continue;
                }
                let mark = if vn.is_constant() {
                    // The spacebase PTRSUB printer emits no varnode mark.
                    // It gets the symbol from the high on input 1, attached
                    // by link_symbol_reference, never from the op's PC.
                    let Some(op) = vn.lone_descend() else {
                        continue;
                    };
                    let operation = data.op(op);
                    if operation.code() != OpCode::Ptrsub
                        || operation.get_in_option(1) != Some(node)
                        || !(0..size as i32).contains(&high.get_symbol_offset())
                    {
                        continue;
                    }
                    Mark::Address(op, operation.get_time())
                } else {
                    // Special SUBPIECE printing can mark the result while
                    // displaying the source symbol. Skip uncertain results.
                    if vn.get_def().is_some_and(|op| {
                        data.op(op).code() == OpCode::Subpiece
                            && data.op(op).does_special_printing()
                    }) || vn.get_symbol_entry().is_some_and(|e| e != sym.mapentry[0])
                    {
                        continue;
                    }
                    if !symbol.contains(vn, &space) {
                        // The result of a write and a later read can share
                        // the global's high variable via a register or SSA
                        // temporary. Require a genuine storage member of
                        // that same high, checking its mapping only once.
                        if !vn.get_space().is_some_and(|s| {
                            s.get_type() == SpaceType::Internal
                                || (s.get_type() == SpaceType::Processor
                                    && s.get_name() == "register")
                        }) || vn.get_size() <= 0
                            || i64::from(high.get_symbol_offset().max(0)) + i64::from(vn.get_size())
                                > size as i64
                        {
                            continue;
                        }
                        let verified = backed.entry(high_id).or_insert_with(|| {
                            let mut found = false;
                            for i in 0..high.num_instances() {
                                let member = data.vn(high.get_instance(i));
                                if let Some(entry) = member.get_symbol_entry() {
                                    if entry != sym.mapentry[0] {
                                        return false;
                                    }
                                    found |= symbol.contains(member, &space);
                                }
                            }
                            found
                        });
                        if !*verified {
                            continue;
                        }
                    }
                    Mark::Variable(node, vn.get_create_index())
                };
                result
                    .marks
                    .entry(mark)
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(index));
            }
        }
        result
    }

    pub(super) fn emit(
        &mut self,
        start: usize,
        text: &str,
        node: Option<VarnodeMark>,
        op: Option<OpMark>,
    ) {
        if self.spans.len() == MAX_GLOBAL_TOKENS {
            return;
        }
        let mark = match (node, op) {
            (Some(vn), _) => Mark::Variable(vn.id, vn.create_index),
            (None, Some(op)) => Mark::Address(op.id, op.time),
            _ => return,
        };
        if let Some(&Some(index)) = self.marks.get(&mark)
            && self.symbols[index].name == text
        {
            self.spans.push((start, index));
        }
    }

    pub(super) fn finish(
        &self,
        text: &str,
        sections: &[SectionInfo],
        token_count: usize,
    ) -> Vec<GlobalToken> {
        if self.spans.is_empty() || validate_data_sections(sections).is_err() {
            return Vec::new();
        }
        self.spans
            .iter()
            .filter_map(|&(start, index)| {
                let symbol = &self.symbols[index];
                let end = start + symbol.name.len();
                (text.get(start..end) == Some(symbol.name.as_str())
                    && mapped_data_span(sections, symbol.base, symbol.size))
                .then_some(GlobalToken {
                    start,
                    end,
                    address: symbol.base,
                })
            })
            .take(MAX_TOKENS.saturating_sub(token_count))
            .collect()
    }
}

#[cfg(test)]
#[test]
fn address_reference_requires_a_complete_name_its_exact_mark_and_available_token_budget() {
    let sections = [SectionInfo {
        arm_mode: None,
        name: ".bss".into(),
        address: 0x2000,
        file_offset: 0,
        file_size: 0,
        size: 4,
        executable: false,
    }];
    let name = "DAT_00002000";
    let mut globals = Globals::default();
    globals.symbols.push(Symbol {
        name: name.into(),
        base: 0x2000,
        size: 4,
    });
    let op = OpMark {
        id: OpId(1),
        time: 2,
    };
    globals.marks.insert(Mark::Address(op.id, op.time), Some(0));
    globals.emit(0, name, None, None);
    globals.emit(0, name, None, Some(OpMark { time: 1, ..op }));
    globals.emit(0, "other", None, Some(op));
    assert!(globals.spans.is_empty());
    globals.emit(0, name, None, Some(op));
    assert!(globals.finish("DAT_", &sections, 0).is_empty());
    assert!(globals.finish(name, &sections, MAX_TOKENS).is_empty());
    assert_eq!(globals.finish(name, &sections, MAX_TOKENS - 1).len(), 1);
}
