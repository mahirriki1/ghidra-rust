//! One desktop file task owns each chooser or preview, including the
//! immutable project snapshot, selection and protected file handles.
use super::{super::checks::Preflight, Manager, Transfer, export::Scope, review::Review};
use crate::{
    app::{DesktopApp, FileEvent},
    debug_info::recovery::{Binding, Recovered, Source},
    file_dialog::{FileDialogKind, FileDialogRequest, request_file},
    model::{Request, Response},
    session::BinaryProtection,
    type_library::{self, Export, Header, MAX_HEADER_BYTES, Standard},
    type_store::{Abi, CategoryId, history::ProjectTypes},
};
use eframe::egui;
use std::{
    path::PathBuf,
    sync::{Arc, mpsc::Sender},
};

pub(super) enum Job {
    Ghidra(Box<crate::type_library::Catalog>),
    Debug(Source),
    ReviewDebug(Box<(Binding, Recovered)>),
    Header,
    Parse(Vec<Arc<Header>>, String, bool),
    Library,
    Standard(Standard),
    Recheck(Box<Review>),
    Export(Scope, String, String),
    Save(Arc<Export>),
}

enum Output {
    Header(Header),
    Review(Box<Review>),
    Preview(Export),
    Saved(PathBuf),
}

pub(in crate::app) struct TransferReply {
    request: u64,
    result: Result<Option<Output>, String>,
}

struct Context {
    project: ProjectTypes,
    abi: Abi,
    destination: CategoryId,
    preflight: Preflight,
    sender: Sender<FileDialogRequest>,
    directory: Option<PathBuf>,
    binary: Option<BinaryProtection>,
    original_hint: PathBuf,
    project_file: Option<PathBuf>,
    annotations: Option<PathBuf>,
    other: crate::save_guards::Capture,
}

impl Context {
    fn run(self, job: Job) -> Result<Option<Output>, String> {
        let choose = |kind| request_file(&self.sender, kind, self.directory.clone());
        let catalog = match job {
            Job::Ghidra(catalog) => *catalog,
            Job::Debug(_) => return Err("Debug input must come from the analysis worker".into()),
            Job::ReviewDebug(payload) => {
                let (binding, reply) = *payload;
                type_library::Catalog::from_debug(reply, &binding, self.abi)?
            }
            Job::Header => {
                return choose(FileDialogKind::OpenHeader)
                    .map(|path| type_library::read_header(&path).map(Output::Header))
                    .transpose();
            }
            Job::Parse(headers, paste, preprocess) => {
                let mut files: Vec<_> = headers.into_iter().map(Arc::unwrap_or_clone).collect();
                if !paste.trim().is_empty() {
                    let pasted = Header {
                        name: "Pasted.h".into(),
                        text: paste,
                    };
                    files.insert(if preprocess { 0 } else { files.len() }, pasted);
                }
                let parse = if preprocess {
                    type_library::parse_preprocessed_headers
                } else {
                    type_library::parse_headers
                };
                parse(&files, self.abi, &self.project, self.destination)?
            }
            Job::Library => {
                let Some(path) = choose(FileDialogKind::OpenTypeLibrary) else {
                    return Ok(None);
                };
                type_library::load(&path, self.abi)?
            }
            Job::Standard(standard) => standard.catalog(self.abi)?,
            Job::Recheck(mut review) => {
                review.validate(&self.project, &self.preflight);
                return Ok(Some(Output::Review(review)));
            }
            Job::Export(scope, name, release) => {
                let roots = scope.roots(self.project.store());
                let export =
                    type_library::export(&self.project, self.abi, &roots, &name, &release)?;
                return Ok(Some(Output::Preview(export)));
            }
            Job::Save(export) => {
                let binary = self
                    .binary
                    .as_ref()
                    .ok_or("The analyzed binary is no longer available")?;
                let guards = self
                    .project_file
                    .iter()
                    .chain(&self.annotations)
                    .map(|p| BinaryProtection::open(p))
                    .collect::<Result<Vec<_>, _>>()?;
                let Some(path) = choose(FileDialogKind::ExportTypeLibrary) else {
                    return Ok(None);
                };
                let other = self.other.resolve()?;
                export.save_with_guards(&path, binary, &self.original_hint, &guards, &other)?;
                return Ok(Some(Output::Saved(path)));
            }
        };
        let mut review = Box::new(Review::new(catalog, self.destination));
        review.validate(&self.project, &self.preflight);
        Ok(Some(Output::Review(review)))
    }
}

impl DesktopApp {
    fn debug_type_binding(&self, source: Source) -> Result<Binding, String> {
        if !self.use_debug_info {
            return Err("Enable debug info in the Analysis menu and try again.".into());
        }
        let info = self.info.as_ref().ok_or("No binary is loaded")?;
        Binding::new(
            &info.sha256,
            &self.debug_state,
            self.debug_source.as_ref(),
            source,
        )
    }

    pub(in crate::app) fn receive_debug_types(
        &mut self,
        id: u64,
        expected: Binding,
        response: Response,
    ) {
        let binding = self.transfer_binding();
        let current = self.debug_type_binding(expected.source);
        let Some(manager) = self.type_manager.as_mut() else {
            return;
        };
        let Some(state) = manager.transfer.as_mut() else {
            return;
        };
        if state.waiting != Some((self.worker_epoch, id)) {
            return;
        }
        state.waiting = None;
        if state.binding != Some(binding)
            || !manager.types.same_snapshot(&self.types)
            || current.as_ref().ok() != Some(&expected)
        {
            state.error = Some("Project, selection or debug source changed. Review again.".into());
            return;
        }
        match response {
            Response::DebugTypes { recovered } => {
                state.debug_binding = Some((self.worker_epoch, expected.clone()));
                state.request = Some(Job::ReviewDebug(Box::new((expected, recovered))));
            }
            Response::Error { message } => state.error = Some(crate::app::crop(&message, 4096)),
            _ => {
                state.error = Some("Unexpected debug type response. Worker stopped.".into());
                self.stop_worker();
            }
        }
    }

    pub(in crate::app) fn review_migration_types(
        &mut self,
        catalog: crate::type_library::Catalog,
        ctx: &egui::Context,
    ) {
        self.begin_type_manager();
        if let Some(mut manager) = self.type_manager.take() {
            let mut transfer = super::Transfer::new(
                crate::type_store::CategoryId::ROOT,
                super::Item::Folder(crate::type_store::CategoryId::ROOT),
                false,
            );
            transfer.request = Some(Job::Ghidra(Box::new(catalog)));
            manager.transfer = Some(Box::new(transfer));
            self.start_type_transfer(&mut manager, ctx);
            self.type_manager = Some(manager);
        }
    }

    fn transfer_binding(&self) -> (u64, u64, u64) {
        (self.generation, self.selection_generation, self.revision)
    }

    pub(in crate::app::type_manager) fn check_type_transfer(&self, manager: &mut Manager) {
        let Some(state) = manager.transfer.as_mut() else {
            return;
        };
        if state.binding != Some(self.transfer_binding()) {
            manager.transfer = None;
            manager.checks.error =
                Some("Project or selection changed. Start a new type preview.".into());
        } else if state.debug_binding.as_ref().is_some_and(|(epoch, b)| {
            self.client.is_none()
                || self.worker_epoch != *epoch
                || self.debug_type_binding(b.source).as_ref().ok() != Some(b)
        }) {
            manager.transfer = None;
            manager.checks.error =
                Some("The debug source changed. Start a new type preview.".into());
        } else if state.waiting.is_some_and(|(epoch, id)| {
            epoch != self.worker_epoch || self.pending.as_ref().is_none_or(|p| p.id != id)
        }) {
            state.waiting = None;
            state.error = Some("The worker stopped before debug type recovery completed.".into());
        } else if state.running.is_some() && self.file_job.is_none() {
            state.running = None;
            state.error = Some("The type file operation stopped unexpectedly".into());
        }
    }

    pub(in crate::app::type_manager) fn start_type_transfer(
        &mut self,
        manager: &mut Manager,
        ctx: &egui::Context,
    ) {
        let Some(state) = manager.transfer.as_mut() else {
            return;
        };
        state.binding.get_or_insert_with(|| self.transfer_binding());
        let Some(job) = state.request.take() else {
            return;
        };
        if self.file_job.is_some() {
            state.error = Some("Wait for the current file operation to finish".into());
            return;
        }
        if let Job::Debug(source) = job {
            if !self.worker_idle() {
                state.error = Some(
                    if self.client.is_none() {
                        "Reopen the binary or enable debug info to restart the worker."
                    } else {
                        "Wait for the current analysis request to finish, then try again."
                    }
                    .into(),
                );
                return;
            }
            let binding = match self.debug_type_binding(source) {
                Ok(binding) => binding,
                Err(message) => {
                    state.error = Some(message);
                    return;
                }
            };
            self.send_direct(Request::DebugTypes { binding });
            if let Some(pending) = &self.pending {
                state.waiting = Some((self.worker_epoch, pending.id));
                state.error = None;
            } else {
                state.error = Some(self.status.clone());
            }
            ctx.request_repaint();
            return;
        }
        let context = Context {
            project: manager.types.clone(),
            abi: manager.abi,
            destination: state.destination,
            preflight: manager.checks.preflight(),
            sender: self.file_dialogs.sender(),
            directory: self.dialog_directory(),
            binary: self.binary_protection.clone(),
            original_hint: self
                .info
                .as_ref()
                .map(|i| PathBuf::from(&i.path))
                .unwrap_or_default(),
            project_file: self.project_path.clone(),
            annotations: self.session_path.clone(),
            other: self.other_tab_guards(),
        };
        let request = super::super::next_draft_id();
        state.running = Some(request);
        state.error = None;
        self.file_task(ctx, move || {
            FileEvent::TypeTransfer(Box::new(TransferReply {
                request,
                result: context.run(job),
            }))
        });
        if self.file_job.is_none() {
            state.running = None;
            state.error = Some(self.status.clone());
        }
        ctx.request_repaint();
    }

    pub(in crate::app) fn finish_type_transfer(&mut self, reply: TransferReply) {
        let binding = self.transfer_binding();
        let Some(manager) = self.type_manager.as_mut() else {
            return;
        };
        let Some(state) = manager.transfer.as_mut() else {
            return;
        };
        if state.binding == Some(binding)
            && manager.types.same_snapshot(&self.types)
            && state.running == Some(reply.request)
        {
            // A worker can supply a well-framed reply with an invalid store.
            // Decode and validate off the GUI thread, then retire only the
            // worker that issued this reply. Ordinary preview conflicts are
            // part of a successful Review, never a transport failure.
            if let Some((epoch, _)) = &state.debug_binding
                && self.worker_epoch == *epoch
                && let Err(reason) = &reply.result
            {
                manager.checks.error = Some(format!(
                    "Invalid debug type response. Worker stopped. {}",
                    crate::app::crop(reason, 4096)
                ));
                manager.transfer = None;
                self.stop_worker();
                return;
            }
            state.finish(reply);
        }
    }
}

impl Transfer {
    fn finish(&mut self, reply: TransferReply) {
        self.running = None;
        match reply.result {
            Ok(None) => (),
            Err(error) => self.error = Some(error),
            Ok(Some(Output::Header(header))) => {
                let bytes = self.headers.iter().map(|h| h.text.len()).sum::<usize>();
                if bytes + header.text.len() > MAX_HEADER_BYTES {
                    self.error = Some("Headers exceed the 2 MiB batch limit".into());
                } else {
                    self.headers.push(Arc::new(header));
                }
            }
            Ok(Some(Output::Review(review))) => self.review = Some(review),
            Ok(Some(Output::Preview(export))) => {
                if let Some(form) = &mut self.export {
                    form.ready = Some(Arc::new(export));
                }
            }
            Ok(Some(Output::Saved(path))) => {
                if let Some(form) = &mut self.export {
                    form.saved = Some(path);
                }
            }
        }
    }
}
