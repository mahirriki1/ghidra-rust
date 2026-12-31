//! Explicit in-memory edits. Only the separate host-authorized SaveProject
//! command can publish a project. No listing operation accepts a path.
use super::{
    Analyzer, Error, ErrorCode, Output, exchange, fatal, replay_with_listing, start_open_worker,
};
use crate::listing_edits::{
    self, Change, Edit, Prepared, Selection, Span,
    data::{Formatted, MAX_DIMENSIONS, Value},
};
use crate::model::{Instruction, Request, Response};
use crate::type_store::{
    BuiltinId, TypeRef,
    history::{ProjectTypes, Step},
};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Arc;

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum ListingEdit {
    Define {
        item: Formatted,
    },
    Data {
        span: Span,
        element: BuiltinId,
    },
    Array {
        span: Span,
        element: TypeRef,
        #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_DIMENSIONS>")]
        dimensions: Vec<u32>,
    },
    Clear {
        span: Span,
    },
    AllowAnalysis {
        span: Span,
    },
    Disassemble {
        selection: Selection,
    },
    Function {
        entry: u64,
        create: bool,
        selection: Selection,
    },
    Remove {
        entry: u64,
    },
    Undo {},
    Redo {},
}

enum Entry {
    Listing(Edit),
    Import(Step),
}

impl Entry {
    fn listing(&self) -> Option<&Edit> {
        match self {
            Self::Listing(edit) => Some(edit),
            Self::Import(_) => None,
        }
    }
    fn bytes(&self) -> usize {
        self.listing()
            .map_or(std::mem::size_of::<Self>(), Edit::bytes)
    }
}

#[derive(Default)]
pub(super) struct History {
    undo: VecDeque<Entry>,
    redo: VecDeque<Entry>,
    pub(super) pass: Option<Arc<crate::discovery::Pass>>,
}

impl History {
    fn stack(&self, redo: bool) -> &VecDeque<Entry> {
        if redo { &self.redo } else { &self.undo }
    }

    fn publish(&mut self, inverse: Entry, direction: Option<bool>, types: &mut ProjectTypes) {
        match direction {
            Some(false) => {
                self.undo.pop_back();
                self.redo.push_back(inverse);
            }
            Some(true) => {
                self.redo.pop_back();
                self.undo.push_back(inverse);
            }
            None => {
                types.discard_redo();
                self.redo.clear();
                self.undo.push_back(inverse);
            }
        }
        listing_edits::trim_history(
            &mut self.undo,
            &mut self.redo,
            direction == Some(false),
            Entry::bytes,
        );
        for (stack, depth) in [
            (&mut self.undo, types.undo_depth()),
            (&mut self.redo, types.redo_depth()),
        ] {
            if let Some((last, _)) = stack
                .iter()
                .enumerate()
                .rev()
                .filter(|(_, entry)| entry.listing().is_none_or(Edit::changes_types))
                .nth(depth)
            {
                stack.drain(..=last);
            }
        }
    }
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message)
}

impl Analyzer {
    pub(super) fn preview_data(&mut self, item: Formatted) -> Result<(Formatted, Value), Error> {
        item.validate(&self.data.info).map_err(invalid)?;
        let Response::DataPreview {
            binary_sha256,
            context,
            item: echoed,
            value,
        } = self.request(Request::PreviewData { item })?
        else {
            return self.unexpected();
        };
        if echoed != item
            || binary_sha256 != self.data.info.sha256
            || context != self.data.definitions.digest()
        {
            return self.unexpected();
        }
        let resolved = item
            .resolved(&self.data.info, &value)
            .map_err(|e| Error::new(ErrorCode::WorkerFailed, e))?;
        Ok((resolved, value))
    }

    fn decode_selection(&mut self, selection: &Selection) -> Result<Vec<Instruction>, Error> {
        selection.validate(&self.data.info).map_err(invalid)?;
        let Response::Disassembled {
            binary_sha256,
            context,
            instructions,
        } = self.request(Request::Disassemble {
            selection: selection.clone(),
        })?
        else {
            return self.unexpected();
        };
        if binary_sha256 != self.data.info.sha256 || context != self.data.definitions.digest() {
            return self.unexpected();
        }
        selection
            .check(&self.data.info, &instructions)
            .map_err(|e| Error::new(ErrorCode::WorkerFailed, e))?;
        Ok(instructions)
    }

    fn listing_proposal(&mut self, edit: ListingEdit) -> Result<Prepared, Error> {
        let change = match edit {
            ListingEdit::Define { item } => Change::Formatted(self.preview_data(item)?.0),
            ListingEdit::Data { span, element } => Change::Data { span, element },
            ListingEdit::Array {
                span,
                element,
                dimensions,
            } => Change::Array {
                span,
                element,
                dimensions,
            },
            ListingEdit::Clear { span } => Change::Clear(span),
            ListingEdit::AllowAnalysis { span } => Change::AllowAnalysis(span),
            ListingEdit::Disassemble { selection } => Change::Disassemble(selection),
            ListingEdit::Function {
                entry,
                create,
                selection,
            } => Change::Function {
                entry,
                create,
                selection,
            },
            ListingEdit::Remove { entry } => Change::Remove(entry),
            ListingEdit::Undo {} | ListingEdit::Redo {} => {
                let redo = matches!(edit, ListingEdit::Redo {});
                let source = self
                    .history
                    .stack(redo)
                    .back()
                    .and_then(Entry::listing)
                    .filter(|e| e.applies_to(&self.data.definitions, &self.data.types, redo))
                    .ok_or_else(|| invalid("Listing history is not available"))?;
                return source
                    .restore(self.data.info.clone(), self.data.types.clone(), redo)
                    .map_err(invalid);
            }
        };
        let decoded = match change.selection() {
            Some(s) => self.decode_selection(s)?,
            None => Vec::new(),
        };
        let label = match &change {
            Change::Function { entry, .. } => self
                .data
                .session
                .annotations
                .get(entry)
                .map(|a| a.label.clone()),
            _ => None,
        };
        let stored = self.results.resident_graphs();
        let known = self.graph.iter().chain(&stored).map(|g| g.view());
        self.data
            .definitions
            .prepare(
                self.data.info.clone(),
                self.data.types.clone(),
                change,
                &decoded,
                known,
                label,
            )
            .map_err(invalid)
    }

    pub(super) fn edit_listing(&mut self, edit: ListingEdit) -> Result<Output, Error> {
        self.wait_context()?;
        if matches!(edit, ListingEdit::Undo {} | ListingEdit::Redo {}) {
            let redo = matches!(edit, ListingEdit::Redo {});
            if let Some(Entry::Import(step)) = self.history.stack(redo).back() {
                return self.move_import(step.clone(), redo);
            }
        }
        let mut proposed = self.listing_proposal(edit)?;
        let impact = proposed.scope.impact(
            &self.data.info,
            &proposed.functions,
            self.graph
                .iter()
                .chain(&self.results.resident_graphs())
                .map(|g| g.view()),
            self.code
                .iter()
                .chain(&self.results.resident_decompilations())
                .map(|c| &***c),
            self.data
                .discovery
                .as_ref()
                .map(|snapshot| &snapshot.report),
        );
        proposed
            .prepare_refresh(
                &self.data.info,
                self.data.discovery.as_deref(),
                self.history.pass.as_deref(),
                impact,
            )
            .map_err(invalid)?;
        let direction = proposed.undo.is_none().then_some(proposed.redo);
        let inverse = proposed.undo.take().unwrap_or_else(|| {
            self.history
                .stack(proposed.redo)
                .back()
                .and_then(Entry::listing)
                .expect("checked history")
                .inverse(&self.data.definitions, &self.data.info)
        });
        let mut checked = self.check_edit_worker(&self.data, Some(&proposed))?;
        let epoch = self.worker_epoch.wrapping_add(1);
        let mut refreshed_functions = 0;
        let mut retained = true;
        let mut discovery = self.data.discovery.clone();
        let mut pass = self.history.pass.clone();
        if let Some(refresh) = proposed.refresh.take() {
            let mut state = refresh.state;
            pass = state.previous_pass();
            retained = refresh.retained;
            if !crate::packing::has_upx_warning(&self.data.info) {
                let mut base = None;
                while let Some(mut request) = state.begin(1, epoch, 0) {
                    let revision = base
                        .as_ref()
                        .map(crate::discovery::WorkerInventory::revision);
                    if let Request::DiscoverBatch { inventory_base, .. } = &mut request {
                        *inventory_base = revision;
                    }
                    let Response::DiscoveryBatch { mut batch } =
                        exchange(&mut checked.worker, request, &self.options).map_err(fatal)?
                    else {
                        return self.unexpected();
                    };
                    let committed = state
                        .commit_reply(&self.data.info, base.as_ref(), revision, &mut batch)
                        .map_err(|e| Error::new(ErrorCode::WorkerFailed, e))?;
                    let Some((inventory, _)) = committed.into_adopted() else {
                        return self.unexpected();
                    };
                    refreshed_functions += batch.outcomes.len();
                    base = Some(inventory);
                }
            }
            let saved = state.save();
            saved
                .validate(&self.data.info)
                .and_then(|()| proposed.definitions.validate_discovery(&saved))
                .map_err(|e| Error::new(ErrorCode::WorkerFailed, e))?;
            discovery = Some(Arc::new(saved));
        }
        self.accept_edit_worker(checked)?;
        if self
            .graph
            .as_ref()
            .is_some_and(|g| proposed.impact.invalidates_graph(g.address()))
        {
            self.graph = None;
            self.code = None;
            self.data.selected_address = None;
        }
        if self
            .code
            .as_ref()
            .is_some_and(|c| proposed.impact.affects(c.address()))
        {
            self.code = None;
        }
        if self.data.info.functions != proposed.functions {
            self.queries.inventory_changed();
        }
        self.results.listing_edited(
            proposed.definitions.digest(),
            proposed.inventory,
            &proposed.impact,
        );
        self.data.info.functions = proposed.functions;
        self.data.types = proposed.types;
        self.data.definitions = proposed.definitions;
        self.data.discovery = discovery;
        self.history.pass = pass;
        self.discovery = None;
        self.queries.listing_edited(retained);
        self.history
            .publish(Entry::Listing(inverse), direction, &mut self.data.types);
        Ok(self.listing_edited(Some(proposed.address), refreshed_functions))
    }
}

struct CheckedWorker {
    worker: super::ReapingWorker,
    opened: super::Opened,
    replay: super::ReplayStatus,
}

impl Analyzer {
    // Verify the source, companion and complete replay on a disposable worker.
    // Keep the old worker and project available until every check succeeds.
    fn check_edit_worker(
        &self,
        staged: &crate::project::ProjectData,
        candidate: Option<&Prepared>,
    ) -> Result<CheckedWorker, Error> {
        let (mut worker, opened, enabled) = start_open_worker(
            &self.binary_path,
            &self.executable,
            self.source.as_ref(),
            &self.options,
            self.data.use_debug_info,
            &self.data.debug_skip,
        )?;
        let debug = opened.debug.as_ref();
        let state = debug.map_or("", |summary| summary.state.as_str());
        let companion = debug.and_then(|summary| summary.source.as_ref());
        let same_companion = match (&self.data.debug_source, companion) {
            (None, None) => true,
            (Some(a), Some(b)) => {
                a.sha256 == b.sha256 && a.uuid == b.uuid && a.pdb_age == b.pdb_age
            }
            _ => false,
        };
        if !opened.protection.same_source(&self.protection)
            || !crate::project::same_image(&self.data.info, &opened.info)
            || self.data.debug_state != state
            || !same_companion
            || enabled != self.data.use_debug_info
        {
            return Err(Error::new(
                ErrorCode::CommandFailed,
                "Binary or debug source changed. Reopen the project before editing",
            ));
        }
        let replay = replay_with_listing(&mut worker, staged, &self.options, candidate)?;
        Ok(CheckedWorker {
            worker,
            opened,
            replay,
        })
    }

    fn accept_edit_worker(&mut self, checked: CheckedWorker) -> Result<(), Error> {
        let CheckedWorker {
            worker,
            opened,
            replay,
        } = checked;
        if self.options.cancellation.is_cancelled() {
            return Err(Error::new(ErrorCode::Cancelled, "Project edit cancelled"));
        }
        self.protection
            .inherit_debug_sources(&opened.protection)
            .map_err(|e| Error::new(ErrorCode::WorkerFailed, e))?;
        self.stop();
        self.worker_epoch = self.worker_epoch.wrapping_add(1);
        self.replay_status = replay;
        self.queries.worker_opened(opened.symbols);
        self.debug_summary = opened.debug;
        self.data.debug_source = self.debug_summary.as_ref().and_then(|s| s.source.clone());
        self.worker = Some(worker);
        self.recover_optional_primary = false;
        self.decision_book = Default::default();
        Ok(())
    }

    /// A reviewed debug import is one transaction in the same chronology.
    /// The type store owns the snapshots and source metadata in both directions.
    pub(super) fn publish_import(
        &mut self,
        mut staged: crate::project::ProjectData,
        direction: Option<bool>,
    ) -> Result<(), Error> {
        let step = staged
            .types
            .step(direction == Some(false))
            .cloned()
            .ok_or_else(|| invalid("Missing type transaction"))?;
        let signatures_changed = self.data.session.signatures != staged.session.signatures;
        let digest = |project: &crate::project::ProjectData| {
            let uses = project
                .session
                .signatures
                .iter()
                .any(crate::signatures::FunctionSignature::uses_project_types);
            project.types.replay(uses).map(|(_, digest)| digest)
        };
        if signatures_changed || digest(&staged) != digest(&self.data) {
            let checked = self.check_edit_worker(&staged, None)?;
            self.accept_edit_worker(checked)?;
            staged.debug_source = self.data.debug_source.clone();
        } else if self.options.cancellation.is_cancelled() {
            return Err(Error::new(ErrorCode::Cancelled, "Type import cancelled"));
        }
        self.debug_review = None;
        self.data = staged;
        self.code = None;
        self.results.types_changed();
        self.peer_context = None;
        self.decision_book = Default::default();
        if signatures_changed {
            self.results
                .signatures_committed(&self.data.session.signatures);
            self.graph = None;
            self.discovery = None;
            self.history.pass = None;
            self.queries.listing_edited(false);
        }
        self.history
            .publish(Entry::Import(step), direction, &mut self.data.types);
        Ok(())
    }

    fn move_import(&mut self, step: Step, redo: bool) -> Result<Output, Error> {
        if !self.options.allow_debug_type_imports || self.data.types.step(redo) != Some(&step) {
            return Err(invalid(
                "This type transaction no longer matches the project",
            ));
        }
        let mut staged = self.data.clone();
        let moved = if redo {
            staged.redo_types()
        } else {
            staged.undo_types()
        }
        .map_err(invalid)?;
        if !moved || staged.types.step(!redo) != Some(&step) {
            return Err(invalid("Type history is not available"));
        }
        self.publish_import(staged, Some(redo))?;
        Ok(self.listing_edited(None, 0))
    }

    fn listing_edited(&self, address: Option<u64>, refreshed_functions: usize) -> Output {
        Output::ListingEdited {
            address,
            can_undo: !self.history.undo.is_empty(),
            can_redo: !self.history.redo.is_empty(),
            refreshed_functions,
        }
    }
}
