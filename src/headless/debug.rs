//! Debug queries never accept paths. A host can separately opt in to copying
//! reviewed declarations. The last page issues a single-use session ticket
//! for the exact plan retained by this controller.
use super::{Analyzer, Error, ErrorCode, Output, queries};
use crate::{
    debug_info::{
        DebugFormat, DebugName, DebugStatus,
        recovery::{Binding, MAX_RECORDS, Source},
    },
    model::{Request, Response},
    result_store::TransientReservation,
    type_library::{Catalog, Decision, ImportPlan},
    type_store::{CategoryId, Kind, TypeId, sources},
};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct Companion {
    pub uuid: String,
    pub pdb_age: Option<u32>,
    pub sha256: String,
}

#[derive(Debug, Serialize)]
pub struct InfoPage {
    pub format: Option<DebugFormat>,
    pub status: Option<DebugStatus>,
    pub prototypes: usize,
    pub companion: Option<Companion>,
    pub names: Vec<DebugName>,
    pub next: Option<u64>,
    pub allow_import: bool,
}

#[derive(Debug, Serialize)]
pub struct ReviewRow {
    pub incoming: TypeId,
    pub name: String,
    pub comment: String,
    pub definition: Kind,
    pub source: sources::Source,
    pub local: TypeId,
    pub local_name: String,
    pub existing: Option<TypeId>,
    pub decision: Decision,
    pub dependency: bool,
}

#[derive(Debug, Serialize)]
pub struct TypesPage {
    pub binding: Binding,
    pub total: usize,
    pub changes: usize,
    pub diagnostics: Vec<String>,
    pub rows: Vec<ReviewRow>,
    pub next: Option<String>,
    pub token: Option<String>,
}

pub(super) struct Review {
    binding: Binding,
    allow_import: bool,
    catalog: Catalog,
    selected: Vec<TypeId>,
    plan: ImportPlan,
    offset: usize,
    _reservation: TransientReservation,
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message)
}
fn failed(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::CommandFailed, message)
}

impl Analyzer {
    pub(super) fn debug_info_page(
        &self,
        start: u64,
        limit: Option<usize>,
        allow_import: bool,
    ) -> Result<Output, Error> {
        let limit = queries::page_limit(limit)?;
        let debug = self.debug_summary.as_ref();
        let names = debug.map_or(&[][..], |d| d.names.as_slice());
        let at = names.partition_point(|n| n.entry < start);
        let end = (at + limit).min(names.len());
        let companion = self.data.debug_source.as_ref().map(|s| Companion {
            uuid: s.uuid.clone(),
            pdb_age: s.pdb_age,
            sha256: s.sha256.clone(),
        });
        Ok(Output::DebugInfo(Box::new(InfoPage {
            format: debug.map(|d| d.format),
            status: debug.map(|d| d.status),
            prototypes: debug.map_or(0, |d| d.functions),
            companion,
            names: names[at..end].to_vec(),
            next: names.get(end).map(|n| n.entry),
            allow_import,
        })))
    }

    fn source_binding(&self, source: Source) -> Result<Binding, Error> {
        Binding::new(
            &self.data.info.sha256,
            &self.data.debug_state,
            self.data.debug_source.as_ref(),
            source,
        )
        .map_err(failed)
    }

    fn begin_debug_review(
        &mut self,
        binding: Binding,
        selected: Vec<TypeId>,
        allow_import: bool,
    ) -> Result<(), Error> {
        self.debug_review = None;
        self.debug_review_id = self.debug_review_id.wrapping_add(1);
        if selected.len() > MAX_RECORDS
            || !selected.is_sorted_by(|a, b| a < b)
            || selected.first().is_some_and(|id| id.0 == 0)
        {
            return Err(invalid(
                "Select distinct debug record IDs in increasing order",
            ));
        }
        // One reviewed catalog and its staged store share the result budget.
        // The worker reply itself remains under the separate IPC frame cap.
        let reservation = self
            .results
            .reserve_transient(4 * crate::type_store::MAX_STORE_BYTES, &[])
            .ok_or_else(|| failed("Insufficient space for a debug import review"))?;
        let abi = crate::project::type_abi(&self.data.info).map_err(failed)?;
        let Response::DebugTypes { recovered } = self.request(Request::DebugTypes {
            binding: binding.clone(),
        })?
        else {
            return self.unexpected();
        };
        let catalog = Catalog::from_debug(recovered, &binding, abi)
            .map_err(|e| Error::new(ErrorCode::WorkerFailed, e))?;
        let mut options = catalog.all(CategoryId::ROOT);
        if !selected.is_empty() {
            if selected.iter().any(|id| !options.selected.contains(id)) {
                return Err(invalid("Unknown debug record ID"));
            }
            options.selected = selected.iter().copied().collect();
        }
        let plan = catalog
            .preview(&self.data.types, abi, &options)
            .map_err(failed)?;
        crate::signatures::check_type_edit(&self.data.session.signatures, plan.result(), abi)
            .map_err(failed)?;
        self.active()?;
        self.debug_review = Some(Review {
            binding,
            allow_import,
            catalog,
            selected,
            plan,
            offset: 0,
            _reservation: reservation,
        });
        Ok(())
    }

    pub(super) fn debug_types_page(
        &mut self,
        source: Source,
        selected: Vec<TypeId>,
        cursor: Option<queries::Continuation>,
        limit: Option<usize>,
        allow_import: bool,
    ) -> Result<Output, Error> {
        let limit = queries::page_limit(limit)?;
        let binding = self.source_binding(source)?;
        if let Some(cursor) = cursor {
            let stale = || invalid("Start a new debug preview without a cursor");
            let r = self.debug_review.as_ref().ok_or_else(stale)?;
            if r.binding != binding
                || r.allow_import != allow_import
                || r.selected != selected
                || r.offset >= r.plan.rows.len()
                || cursor.0
                    != self
                        .queries
                        .debug_ticket(self.debug_review_id, r.offset, false)
            {
                return Err(stale());
            }
        } else {
            self.begin_debug_review(binding, selected, allow_import)?;
        }
        let r = self.debug_review.as_mut().expect("active preview");
        let total = r.plan.rows.len();
        let end = (r.offset + limit).min(total);
        let mut rows = Vec::with_capacity(end - r.offset);
        for item in &r.plan.rows[r.offset..end] {
            let incoming = r
                .catalog
                .store()
                .get(item.incoming)
                .ok_or_else(|| failed("Missing source declaration"))?;
            let source = r
                .catalog
                .provenance(item.incoming)
                .and_then(|p| p.sources.first())
                .ok_or_else(|| failed("Missing debug provenance"))?;
            let local = r
                .plan
                .result()
                .store()
                .get(item.local)
                .ok_or_else(|| failed("Missing staged definition"))?;
            rows.push(ReviewRow {
                incoming: incoming.id,
                name: incoming.name.clone(),
                comment: incoming.comment.clone(),
                definition: incoming.kind.clone(),
                source: source.clone(),
                local: item.local,
                local_name: local.name.clone(),
                existing: item.existing,
                decision: item.decision,
                dependency: item.dependency,
            });
        }
        let changes = r.plan.changes();
        let diagnostics = if r.offset == 0 {
            r.catalog.diagnostics().to_vec()
        } else {
            Vec::new()
        };
        r.offset = end;
        let next =
            (end < total).then(|| self.queries.debug_ticket(self.debug_review_id, end, false));
        let token = (end == total && changes != 0 && r.allow_import)
            .then(|| self.queries.debug_ticket(self.debug_review_id, end, true));
        Ok(Output::DebugTypes(Box::new(TypesPage {
            binding: r.binding.clone(),
            total,
            changes,
            diagnostics,
            rows,
            next,
            token,
        })))
    }

    pub(super) fn import_debug_types(&mut self, token: String) -> Result<Output, Error> {
        if !self.options.allow_debug_type_imports {
            return Err(invalid(
                "The host has not enabled --allow-debug-type-imports",
            ));
        }
        let stale = || invalid("Finish a fresh debug type preview and use its final import token");
        let r = self.debug_review.as_ref().ok_or_else(stale)?;
        let changes = r.plan.changes();
        if !r.allow_import
            || r.offset != r.plan.rows.len()
            || changes == 0
            || self.source_binding(r.binding.source)? != r.binding
            || self
                .queries
                .debug_ticket(self.debug_review_id, r.offset, true)
                != token
        {
            return Err(stale());
        }
        self.wait_context()?;
        let Review { plan, binding, .. } = self.debug_review.take().expect("checked preview");
        let definitions = self
            .data
            .session
            .signatures
            .iter()
            .any(crate::signatures::FunctionSignature::uses_project_types);
        let digest = |types: &crate::type_store::history::ProjectTypes| {
            types.replay(definitions).map(|(_, digest)| digest)
        };
        let replay = digest(plan.result()) != digest(&self.data.types);
        if replay {
            // A worker using assignments or project-typed prototypes cannot
            // accept a new store in place. Replay on a clean worker,
            // checking the companion again before committing this controller.
            let mut staged = self.data.clone();
            plan.apply(&mut staged).map_err(failed)?;
            self.stop();
            let previous = std::mem::replace(&mut self.data, staged);
            let result = self.restart_worker(false).and_then(|()| {
                if self.source_binding(binding.source)? == binding {
                    Ok(())
                } else {
                    Err(failed("Debug source changed during type replay"))
                }
            });
            if let Err(error) = result {
                self.stop();
                self.data = previous;
                self.results.set_debug_state(&self.data.debug_state);
                return Err(error);
            }
        } else {
            plan.apply(&mut self.data).map_err(failed)?;
        }
        self.code = None;
        self.results.types_changed();
        self.peer_context = None;
        self.decision_book = Default::default();
        Ok(Output::DebugTypesImported { changes })
    }
}
