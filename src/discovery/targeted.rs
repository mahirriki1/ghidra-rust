//! A bounded edit pass reuses the normal worker batch protocol. Old evidence
//! is display-only. It is never a source of executable seeds or a substitute
//! for an explicit full analysis.
use super::{Discovery, DiscoverySnapshot, Entry, Status};
use crate::call_analysis::CallIndex;
use crate::listing_edits::{Impact, Prepared};
use crate::model::{AddressAnalysis, BinaryInfo, CallAnalysis, DataAnalysis, MAX_FUNCTIONS};
use std::sync::Arc;

pub(crate) struct Refresh {
    pub(crate) state: Discovery,
    pub(crate) index: Arc<CallIndex>,
    pub(crate) retained: bool,
}

/// Only the last live pass needs a checkpoint. Replacing all of its
/// owners (for example, Undo followed by Redo) can retire its *exact*
/// aggregate charge. This does not copy references or trust saved costs
/// for individual functions. No continuation state goes into a project.
pub(crate) struct Pass {
    pub(super) owners: Box<[u64]>,
    batches: usize,
    costs: CallAnalysis,
}

fn costs(report: &CallAnalysis) -> CallAnalysis {
    CallAnalysis {
        references: Vec::new(),
        data: report.data.as_ref().map(|d| DataAnalysis {
            references: Vec::new(),
            ..*d
        }),
        addresses: report.addresses.as_deref().map(|a| {
            Box::new(AddressAnalysis {
                references: Vec::new(),
                ..*a
            })
        }),
        ..*report
    }
}

impl Prepared {
    /// Run on the preparation thread. The initial publication contains no
    /// references from affected owners, even if the worker is later cancelled.
    pub(crate) fn prepare_refresh(
        &mut self,
        info: &BinaryInfo,
        prior: Option<&DiscoverySnapshot>,
        pass: Option<&Pass>,
        impact: Impact,
    ) -> Result<(), String> {
        let seeds = impact.seeds(&self.functions, &self.definitions);
        self.impact = impact;
        if seeds.is_empty()
            && prior.is_none_or(|snapshot| {
                self.definitions.validate_discovery(snapshot).is_ok()
                    && snapshot
                        .done
                        .iter()
                        .chain(&snapshot.pending)
                        .chain(&snapshot.limited)
                        .chain(&snapshot.failed)
                        .all(|&pc| !self.impact.affects(pc) && !self.scope.contains(pc))
            })
        {
            return Ok(());
        }
        let fresh = || {
            Discovery::with_definitions(self.definitions.clone(), None, seeds.iter().copied(), true)
        };
        let mut state = fresh();
        let mut retained = false;
        if let Some(prior) = prior {
            state.retain_independent(prior, pass, |pc| {
                self.impact.affects(pc) || self.scope.contains(pc)
            });
            let subset = state.save();
            // Old project snapshots record work for entire batches. If an
            // aggregate no longer fits the surviving owners, do not invent
            // per-function costs or relax project validation to keep it.
            if subset.validate(info).is_err()
                || self.definitions.validate_discovery(&subset).is_err()
            {
                state = fresh();
            } else {
                retained = state.entries.len() > seeds.len();
            }
        }
        state.pass = Some(Arc::new(Pass {
            owners: seeds.into_boxed_slice(),
            batches: state.batches,
            costs: costs(&state.report),
        }));
        let saved = Arc::new(state.save());
        saved.validate(info)?;
        self.definitions.validate_discovery(&saved)?;
        let index = Arc::new(CallIndex::from_snapshot(saved));
        self.refresh = Some(Box::new(Refresh {
            state,
            index,
            retained,
        }));
        Ok(())
    }
}

impl Discovery {
    /// One persisted page walks a known prefix only. Its targets are
    /// evidence, never permission to grow the saved inventory.
    pub(crate) fn index_page(
        definitions: crate::listing_edits::Definitions,
        owners: &[crate::model::FunctionInfo],
    ) -> Self {
        let mut state =
            Self::with_definitions(definitions, None, owners.iter().map(|f| f.address), false);
        state.pass = Some(Arc::new(Pass {
            owners: owners.iter().map(|f| f.address).collect(),
            batches: 0,
            costs: Default::default(),
        }));
        state
    }

    pub(crate) fn targeted(&self) -> bool {
        self.pass.is_some()
    }

    pub(crate) fn previous_pass(&self) -> Option<Arc<Pass>> {
        self.pass.clone()
    }

    /// A call can name another address without authorizing another walk.
    pub(super) fn note_target(&mut self, pc: u64) {
        if self.entries.contains_key(&pc) {
            return;
        }
        if self.entries.len() == MAX_FUNCTIONS {
            self.capped = true;
            return;
        }
        let status = if self.definitions.allows_entry(pc) {
            Status::Pending
        } else {
            self.report.failed_functions += 1;
            Status::Failed
        };
        self.entries.insert(
            pc,
            Entry {
                status,
                interruptions: 0,
            },
        );
    }

    fn retain_independent(
        &mut self,
        prior: &DiscoverySnapshot,
        pass: Option<&Pass>,
        affected: impl Fn(u64) -> bool,
    ) {
        let mut terminal = 0usize;
        let mut failed = 0usize;
        for (entries, status) in [
            (&prior.done, Status::Done),
            (&prior.limited, Status::PartialByOwnLimit),
            (&prior.failed, Status::Failed),
            (&prior.pending, Status::Pending),
        ] {
            for &entry in entries {
                if affected(entry) || !self.definitions.allows_entry(entry) {
                    continue;
                }
                if self.entries.len() == MAX_FUNCTIONS {
                    self.capped = true;
                    break;
                }
                self.entries.insert(
                    entry,
                    Entry {
                        status,
                        interruptions: 0,
                    },
                );
                match status {
                    Status::Done | Status::PartialByOwnLimit => terminal += 1,
                    Status::Failed => failed += 1,
                    Status::Pending => {}
                }
            }
        }
        if terminal + failed == 0 {
            return;
        }
        let keep = |pc| {
            self.entries
                .get(&pc)
                .is_some_and(|e| e.status != Status::Pending)
        };
        let replaced = pass.filter(|p| p.owners.iter().all(|&pc| !keep(pc)));
        let mut report = costs(replaced.map_or(&prior.report, |p| &p.costs));
        report.references.extend(
            prior
                .report
                .references
                .iter()
                .filter(|r| keep(r.caller))
                .cloned(),
        );
        if let (Some(data), Some(previous)) = (&mut report.data, &prior.report.data) {
            data.references.extend(
                previous
                    .references
                    .iter()
                    .filter(|r| keep(r.function))
                    .cloned(),
            );
            data.partial = true;
        }
        if let (Some(addresses), Some(previous)) = (&mut report.addresses, &prior.report.addresses)
        {
            addresses.references.extend(
                previous
                    .references
                    .iter()
                    .filter(|r| keep(r.function))
                    .cloned(),
            );
            addresses.partial = true;
        }
        // Budgets count actual work charged to the original worker batches,
        // including instructions whose evidence has since been superseded.
        report.partial = true;
        report.functions_examined = terminal
            + failed.min(
                prior
                    .report
                    .functions_examined
                    .saturating_sub(prior.done.len() + prior.limited.len()),
            );
        report.failed_functions = failed;
        self.batches = replaced.map_or(prior.batches, |p| p.batches);
        self.capped |= prior.capped;
        self.report = report;
        for i in 0..self.report.references.len() {
            self.note_target(self.report.references[i].target);
        }
    }
}
