//! Determine work from exact instruction spans, declared bodies and validated
//! reference endpoints. An edit range is never used as a synthetic function.
use super::{Change, Definitions, Instruction, Span};
use crate::function_presentation::PreparedDecompilation;
use crate::model::{
    BinaryInfo, CallAnalysis, FunctionInfo, FunctionView, MAX_ANALYSIS_FUNCTIONS,
    MAX_INSTRUCTION_BYTES, function_at,
};
use std::collections::BTreeSet;
use std::sync::Arc;

#[derive(Clone, Debug)]
pub(crate) struct Scope {
    spans: Arc<[Span]>,
    changed_entry: Option<u64>,
}

impl Scope {
    pub(super) fn changed(
        before: &Definitions,
        change: &Change,
        decoded: &[Instruction],
    ) -> Result<Self, String> {
        let mut pieces = Vec::new();
        match change {
            Change::Function { entry, .. } | Change::Remove(entry) => {
                pieces.push(Span::new(*entry, 1)?);
                pieces.extend_from_slice(before.body(*entry).unwrap_or_default());
            }
            Change::Disassemble(_) => {}
            Change::Data { span, .. }
            | Change::Array { span, .. }
            | Change::Formatted(super::data::Formatted { span, .. })
            | Change::Clear(span)
            | Change::AllowAnalysis(span) => pieces.push(*span),
        }
        for instruction in decoded {
            pieces.push(Span::new(
                instruction.address,
                instruction.bytes.len() as u64,
            )?);
        }
        pieces.sort_unstable_by_key(|piece| piece.start);
        let mut joined: Vec<Span> = Vec::new();
        for piece in pieces {
            if let Some(last) = joined.last_mut()
                && piece.start <= last.end
            {
                last.end = last.end.max(piece.end);
            } else {
                joined.push(piece);
            }
        }
        let changed_entry = match change {
            Change::Remove(entry)
            | Change::Function {
                entry,
                create: true,
                ..
            } => Some(*entry),
            _ => None,
        };
        Ok(Self {
            spans: joined.into(),
            changed_entry,
        })
    }

    pub(super) fn bytes(&self) -> usize {
        std::mem::size_of_val(self.spans.as_ref())
    }

    pub(crate) fn contains(&self, pc: u64) -> bool {
        self.spans
            .get(self.spans.partition_point(|s| s.end <= pc))
            .is_some_and(|s| s.contains(pc))
    }

    fn overlaps(&self, pc: u64, size: u64) -> bool {
        self.spans
            .get(self.spans.partition_point(|s| s.end <= pc))
            .is_some_and(|s| s.start < pc.saturating_add(size))
    }

    pub(crate) fn impact<'a>(
        &self,
        info: &BinaryInfo,
        functions: &[FunctionInfo],
        views: impl Iterator<Item = &'a FunctionView> + Clone,
        code: impl Iterator<Item = &'a PreparedDecompilation>,
        prior: Option<&CallAnalysis>,
    ) -> Impact {
        let mut result = Impact::default();
        for function in functions {
            if self.contains(function.address) {
                result.graphs.insert(function.address);
            }
        }
        // Discovery can outlive a graph, and a partial graph can list
        // calls outside its displayed blocks. Without complete boundaries,
        // an edit between the entry and the observed instruction can cut
        // the path to it. This is only an invalidation range, never a seed.
        let edits_code = self.spans.iter().any(|s| {
            let n = info
                .sections
                .partition_point(|section| section.address <= s.start);
            n > 0 && info.sections[n - 1].executable
        });
        let may_be_cut = |owner: u64, pc: u64| {
            edits_code
                && self.overlaps(
                    owner.min(pc),
                    owner
                        .abs_diff(pc)
                        .saturating_add(MAX_INSTRUCTION_BYTES as u64),
                )
        };
        let pointer_bytes =
            crate::architecture::properties(&info.architecture).map(|(bytes, _)| bytes);
        let mut complete = BTreeSet::new();
        let added_entry = self
            .changed_entry
            .is_some_and(|pc| function_at(functions, pc).is_some());
        for view in views.clone() {
            // A newly created or restored entry can qualify a previously
            // unknown call. No destination was stored to invalidate by PC.
            if added_entry
                && view
                    .calls
                    .iter()
                    .any(|c| c.target.is_none() && c.inferred.is_none() && c.no_return.is_none())
            {
                result.recheck_hints.insert(view.address);
            }
            let partial = !view.warnings.is_empty();
            if edits_code && prior.is_some() && !partial {
                complete.insert(view.address);
            }
            if self.contains(view.address)
                || view.blocks.iter().flat_map(|b| &b.instructions).any(|i| {
                    // A suppressed fallthrough may now become decodable.
                    self.overlaps(i.address, i.bytes.len() as u64 + 1)
                })
                || view
                    .edges
                    .iter()
                    .filter_map(|e| e.target)
                    .any(|pc| self.contains(pc))
                || view.calls.iter().any(|call| {
                    self.contains(call.address)
                        || partial && may_be_cut(view.address, call.address)
                        || call.inferred.is_some_and(|hint| {
                            self.contains(hint.target)
                                || hint.pointer_slot.is_some_and(|slot| {
                                    pointer_bytes.is_none_or(|n| self.overlaps(slot, n))
                                })
                        })
                })
            {
                result.graphs.insert(view.address);
            }
        }
        for body in code {
            if self.contains(body.address())
                || body
                    .mappings()
                    .iter()
                    .flat_map(|m| &m.addresses)
                    .any(|&pc| self.contains(pc))
                || body
                    .semantics()
                    .globals
                    .iter()
                    .any(|g| self.contains(g.address))
            {
                result.consumers.insert(body.address());
            }
        }
        if let Some(report) = prior {
            let invalid_source = |owner: u64, pc: u64| {
                self.contains(pc)
                    || self.contains(owner)
                    || !complete.contains(&owner) && may_be_cut(owner, pc)
            };
            for r in &report.references {
                if invalid_source(r.caller, r.address) {
                    result.graphs.insert(r.caller);
                }
            }
            for r in report.data.iter().flat_map(|d| &d.references) {
                if invalid_source(r.function, r.address) {
                    result.graphs.insert(r.function);
                } else if self.overlaps(r.target, u64::from(r.size)) {
                    result.consumers.insert(r.function);
                }
            }
            for r in report.addresses.iter().flat_map(|a| &a.references) {
                if invalid_source(r.function, r.address) {
                    result.graphs.insert(r.function);
                } else if self.contains(r.target) {
                    result.consumers.insert(r.function);
                }
            }
        }
        // Traverse the borrowed call lists again after discovering the
        // complete owner set. Do not allocate a second program-wide index.
        let calls = views.flat_map(|view| {
            view.calls
                .iter()
                .filter_map(move |c| c.target.map(|to| (view.address, to)))
        });
        let evidence = prior
            .into_iter()
            .flat_map(|report| report.references.iter().map(|r| (r.caller, r.target)));
        for (caller, target) in calls.chain(evidence) {
            if self.contains(target) || result.graphs.contains(&target) {
                result.consumers.insert(caller);
            }
        }
        result
    }
}

#[derive(Default)]
pub(crate) struct Impact {
    pub(crate) graphs: BTreeSet<u64>,
    pub(crate) consumers: BTreeSet<u64>,
    // Display only. These calls remain unresolved in discovery.
    recheck_hints: BTreeSet<u64>,
}

impl Impact {
    pub(crate) fn invalidates_graph(&self, entry: u64) -> bool {
        self.graphs.contains(&entry) || self.recheck_hints.contains(&entry)
    }

    pub(crate) fn affects(&self, entry: u64) -> bool {
        self.graphs.contains(&entry) || self.consumers.contains(&entry)
    }

    /// Refresh a bounded set of owners. All affected records, even beyond
    /// this cap, are invalidated. A full analysis can cover the remainder.
    pub(crate) fn seeds(&self, functions: &[FunctionInfo], definitions: &Definitions) -> Vec<u64> {
        self.graphs
            .iter()
            .chain(self.consumers.difference(&self.graphs))
            .copied()
            .filter(|&entry| {
                definitions.allows_entry(entry) && function_at(functions, entry).is_some()
            })
            .take(MAX_ANALYSIS_FUNCTIONS)
            .collect()
    }
}
