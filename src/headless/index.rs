//! Host-selected, resumable indexing. A separate session replays the saved
//! program in a disposable worker. No cache page can enqueue worker requests
//! or mark live Auto Analysis as complete.
use super::{Analyzer, Error, ErrorCode, Input, Options, SavedFunction, WorkerInventory};
use crate::discovery::Discovery;
use crate::model::{DiscoveryBatch, Request, Response};
use crate::project::index::{
    Destination, Key, Mode, OWNERS, Program, Progress, ProjectIndex, Projection, Publication,
    Rendered, layout_digest,
};
use crate::save_guards::Guards;
use std::path::{Path, PathBuf};

impl Analyzer {
    /// Build or resume the side directory of a host-selected project. Run on a
    /// background thread. The project's external image must be supplied by the
    /// host; the saved source hint is never opened.
    pub fn index_project(
        project: &Path,
        external_binary: Option<PathBuf>,
        executable: &Path,
        options: Options,
        mode: Mode,
        notify: impl FnMut(Progress),
    ) -> Result<ProjectIndex, String> {
        Self::index_session(project, external_binary, executable, options)?.build_index(
            project,
            mode,
            None,
            &Guards::default(),
            notify,
        )
    }

    pub(crate) fn index_session(
        project: &Path,
        external_binary: Option<PathBuf>,
        executable: &Path,
        options: Options,
    ) -> Result<Self, String> {
        let input = Input::Project {
            path: project.into(),
            external_binary,
        };
        Self::open_session(input, executable, options, true).map_err(|e| e.to_string())
    }

    pub(crate) fn verify_index_source(
        &self,
        active: &crate::session::BinaryProtection,
    ) -> Result<(), String> {
        // An embedded session extracts a new private image with the same SHA.
        // An external session must also match the already-open file identity.
        if self.source.is_none() && !self.protection.same_source(active) {
            return Err("The external image changed since the project opened".into());
        }
        Ok(())
    }

    fn index_key(&self, mode: Mode) -> Result<Key, String> {
        Key::capture(
            &self.results,
            &self.data.types,
            self.data.use_debug_info,
            &self.data.debug_skip,
            mode,
            layout_digest(&self.data.info)?,
            self.data.info.functions_truncated,
        )
        .ok_or_else(|| "Function context is unavailable for indexing".to_owned())
    }

    fn index_program(&self, mode: Mode, key: Key) -> Result<Program, String> {
        Projection::capture(
            key,
            mode,
            &self.data.info,
            &self.data.definitions,
            &self.replay_status.manual_code,
            !self.data.session.signatures.is_empty(),
        )?
        .prepare()
    }

    /// Attach the contiguous saved prefix for the current program. Rebuild
    /// the reference lookup without decoding any individual function records.
    pub fn read_index(
        &self,
        project: &Path,
        mode: Mode,
        notify: impl FnMut(Progress),
    ) -> Result<ProjectIndex, String> {
        self.protection.ensure_bound(&self.data.info.sha256)?;
        ProjectIndex::open(
            project,
            #[cfg(all(windows, target_arch = "x86_64"))]
            &self.executable,
            self.index_program(mode, self.index_key(mode)?)?,
            false,
            &self.options.cancellation,
            notify,
        )
    }

    pub(crate) fn build_index(
        mut self,
        project: &Path,
        mode: Mode,
        expected: Option<&Key>,
        guards: &Guards,
        mut notify: impl FnMut(Progress),
    ) -> Result<ProjectIndex, String> {
        if crate::packing::has_upx_warning(&self.data.info) {
            return Err(crate::packing::UPX_ANALYSIS_ERROR.into());
        }
        let key = self.index_key(mode)?;
        if expected.is_some_and(|expected| expected != &key) {
            return Err("The saved project and the active analysis differ. Save the project before indexing.".into());
        }
        self.protection.ensure_bound(&self.data.info.sha256)?;
        crate::project::index::verify_snapshot(
            &self.protection,
            self.data.info.file_len,
            &self.options.cancellation,
        )?;
        let program = self.index_program(mode, key.clone())?;
        let protection = self.protection.clone();
        let destination = Destination {
            protection: &protection,
            guards,
        };
        let _lease = destination.lock(project, &self.data.info)?;
        let token = self.cancellation();
        let mut index = ProjectIndex::open(
            project,
            #[cfg(all(windows, target_arch = "x86_64"))]
            &self.executable,
            program,
            true,
            &token,
            &mut notify,
        )?;
        let total = self.data.info.functions.len();
        let ranges = crate::selection::MappedRanges::new(&self.data.info.sections)?;
        let mut owners = OWNERS;
        notify(index.progress());
        while index.progress().committed < total {
            let start = index.progress().committed;
            let mut end = (start + owners).min(total);
            let batch = loop {
                if token.is_cancelled() {
                    return Err("Index operation cancelled".into());
                }
                if self.worker.is_none() {
                    self.restart().map_err(|e| {
                        let entry = self.data.info.functions[start].address;
                        format!("Cannot resume indexing at {entry:#x}: {e}")
                    })?;
                    if self.index_key(mode)? != key {
                        return Err("Worker analysis context changed during indexing".into());
                    }
                }
                match self.index_batch(start, end) {
                    Ok(batch) => break batch,
                    // Keep the restart allowance. A problem later in a batch
                    // must not permanently block earlier, independent owners.
                    Err(e)
                        if self.worker.is_none()
                            && matches!(e.code, ErrorCode::Timeout | ErrorCode::WorkerFailed) =>
                    {
                        end = start + 1;
                    }
                    Err(e) => return Err(e.to_string()),
                }
            };
            let progress = index.progress();
            let publication = index.append(
                &destination,
                &batch.outcomes,
                &batch.analysis,
                &token,
                |address| {
                    notify(Progress {
                        active: Some(address),
                        ..progress
                    });
                    if token.is_cancelled() {
                        return Err("Index operation cancelled".into());
                    }
                    let epoch = self.worker_epoch;
                    let result = self.index_function(address, mode, &ranges)?;
                    if self.worker_epoch != epoch && self.index_key(mode)? != key {
                        return Err("Worker analysis context changed during indexing".into());
                    }
                    Ok(Rendered {
                        saved: result,
                        worker_stopped: self.worker.is_none(),
                    })
                },
            )?;
            owners = match publication {
                Publication::Committed => OWNERS,
                Publication::Retry(shorter) => shorter,
            };
            notify(index.progress());
        }
        Ok(index)
    }

    fn index_batch(&mut self, start: usize, end: usize) -> Result<DiscoveryBatch, Error> {
        let mut state = Discovery::index_page(
            self.data.definitions.clone(),
            &self.data.info.functions[start..end],
        );
        let mut request = state
            .begin(1, self.worker_epoch, start as u64)
            .ok_or_else(|| Error::new(ErrorCode::InvalidAddress, "No active index entries"))?;
        let requested = self
            .inventory
            .as_ref()
            .filter(|inventory| inventory.epoch() == self.worker_epoch)
            .map(WorkerInventory::revision);
        if let Request::DiscoverBatch { inventory_base, .. } = &mut request {
            *inventory_base = requested;
        }
        let Response::DiscoveryBatch { mut batch } = self.request(request)? else {
            return self.unexpected();
        };
        let (inventory, _) = state
            .commit_reply(
                &self.data.info,
                self.inventory.as_ref(),
                requested,
                &mut batch,
            )
            .map_err(|e| Error::new(ErrorCode::WorkerFailed, e))?
            .into_adopted()
            .ok_or_else(|| Error::new(ErrorCode::WorkerFailed, "Unexpected scan while indexing"))?;
        // The saved inventory defines the queue. Extra worker targets may be
        // referenced, but acquiring new owners requires live discovery.
        batch.analysis.partial |=
            batch.truncated
                || batch.analysis.references.iter().any(|r| {
                    crate::model::function_at(&self.data.info.functions, r.target).is_none()
                });
        self.inventory = Some(inventory);
        Ok(batch)
    }

    /// Stream one worker result into the page. Avoid preparing graph
    /// geometry, syntax highlighting, or a second copy for a memory cache
    /// that this forward-only pass would never read.
    fn index_function(
        &mut self,
        address: u64,
        mode: Mode,
        ranges: &crate::selection::MappedRanges,
    ) -> Result<Option<SavedFunction>, String> {
        let mut view = match self.request(Request::Graph { address }) {
            Ok(Response::Graph { view }) if view.address == address => view,
            Ok(_) => return Err("Unexpected indexed graph reply".into()),
            Err(e) if matches!(e.code, ErrorCode::WorkerFailed | ErrorCode::Timeout) => {
                return Ok(None);
            }
            Err(e) => return Err(e.to_string()),
        };
        // Validate the live graph before removing unmapped exits. The page
        // writer checks the final graph, semantics and mappings together.
        self.data
            .definitions
            .validate_live_view(&view, &self.replay_status.manual_code)?;
        crate::project::validate_view(&view, ranges, &self.data.info)?;
        crate::project::normalize_exits(&mut view, ranges);
        let mut saved = SavedFunction {
            view,
            decompiled: None,
            mappings: Vec::new(),
            semantics: Default::default(),
        };
        if mode == Mode::ListingAndCode {
            match self.render_function(address, true) {
                Ok(render) => {
                    saved.decompiled = Some(render.text);
                    saved.mappings = render.mappings;
                    saved.semantics = render.semantics;
                }
                // A failed optional render need not discard the validated
                // listing. Any subsequent request gets a fresh worker.
                Err(e) if matches!(e.code, ErrorCode::WorkerFailed | ErrorCode::Timeout) => {
                    self.stop()
                }
                Err(e) if e.code == ErrorCode::CommandFailed => {}
                Err(e) => return Err(e.to_string()),
            }
        }
        Ok(Some(saved))
    }
}
