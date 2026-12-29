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
use crate::type_store::{BuiltinId, TypeRef, history::ProjectTypes};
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

#[derive(Default)]
pub(super) struct History {
    undo: VecDeque<Edit>,
    redo: VecDeque<Edit>,
    pub(super) pass: Option<Arc<crate::discovery::Pass>>,
}

impl History {
    fn stack(&self, redo: bool) -> &VecDeque<Edit> {
        if redo { &self.redo } else { &self.undo }
    }

    fn publish(&mut self, inverse: Edit, direction: Option<bool>, types: &mut ProjectTypes) {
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
            Edit::bytes,
        );
        for (stack, depth) in [
            (&mut self.undo, types.undo_depth()),
            (&mut self.redo, types.redo_depth()),
        ] {
            if let Some((last, _)) = stack
                .iter()
                .enumerate()
                .rev()
                .filter(|(_, edit)| edit.changes_types())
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
                .expect("checked history")
                .inverse(&self.data.definitions, &self.data.info)
        });
        // A separate worker verifies and replays the proposal before any
        // published history, analysis, continuation or selection is changed.
        let (mut worker, opened, enabled) = start_open_worker(
            &self.binary_path,
            &self.executable,
            self.source.as_ref(),
            &self.options,
            self.data.use_debug_info,
            &self.data.debug_skip,
        )?;
        if !opened.protection.same_source(&self.protection)
            || !crate::project::same_image(&self.data.info, &opened.info)
            || self.data.debug_state != opened.debug_state
            || enabled != self.data.use_debug_info
        {
            return Err(Error::new(
                ErrorCode::CommandFailed,
                "Binary or debug source changed. Reopen the project before editing",
            ));
        }
        let replay = replay_with_listing(&mut worker, &self.data, &self.options, Some(&proposed))?;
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
                        exchange(&mut worker, request, &self.options).map_err(fatal)?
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
        if self.options.cancellation.is_cancelled() {
            return Err(Error::new(ErrorCode::Cancelled, "Listing edit cancelled"));
        }
        self.protection
            .inherit_debug_sources(&opened.protection)
            .map_err(|e| Error::new(ErrorCode::WorkerFailed, e))?;

        self.stop();
        self.worker_epoch = epoch;
        self.replay_status = replay;
        self.queries.worker_opened(opened.symbols);
        self.worker = Some(worker);
        self.recover_optional_primary = false;
        self.decision_book = Default::default();
        if self
            .graph
            .as_ref()
            .is_some_and(|g| proposed.impact.graphs.contains(&g.address()))
        {
            self.graph = None;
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
            .publish(inverse, direction, &mut self.data.types);
        Ok(Output::ListingEdited {
            address: proposed.address,
            can_undo: !self.history.undo.is_empty(),
            can_redo: !self.history.redo.is_empty(),
            refreshed_functions,
        })
    }
}
