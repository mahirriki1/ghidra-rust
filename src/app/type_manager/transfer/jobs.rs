//! One desktop file task owns each chooser or preview, including the
//! immutable project snapshot, selection and protected file handles.
use super::{Manager, Transfer, export::Scope, review::Review};
use crate::{
    app::{DesktopApp, FileEvent},
    file_dialog::{FileDialogKind, FileDialogRequest, request_file},
    model::SectionInfo,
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
    Header,
    Parse(Vec<Arc<Header>>, String),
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
    image: Option<Arc<(String, Vec<SectionInfo>)>>,
    sender: Sender<FileDialogRequest>,
    directory: Option<PathBuf>,
    binary: Option<BinaryProtection>,
    original_hint: PathBuf,
    project_file: Option<PathBuf>,
    annotations: Option<PathBuf>,
}

impl Context {
    fn run(self, job: Job) -> Result<Option<Output>, String> {
        let choose = |kind| request_file(&self.sender, kind, self.directory.clone());
        let catalog = match job {
            Job::Header => {
                return choose(FileDialogKind::OpenHeader)
                    .map(|path| type_library::read_header(&path).map(Output::Header))
                    .transpose();
            }
            Job::Parse(headers, paste) => {
                let mut files: Vec<_> = headers.into_iter().map(Arc::unwrap_or_clone).collect();
                if !paste.trim().is_empty() {
                    files.push(Header {
                        name: "Pasted.h".into(),
                        text: paste,
                    });
                }
                type_library::parse_headers(&files, self.abi, &self.project, self.destination)?
            }
            Job::Library => {
                let Some(path) = choose(FileDialogKind::OpenTypeLibrary) else {
                    return Ok(None);
                };
                type_library::load(&path, self.abi)?
            }
            Job::Standard(standard) => standard.catalog(self.abi)?,
            Job::Recheck(mut review) => {
                review.validate(&self.project, self.image.as_deref());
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
                export.save(&path, binary, &self.original_hint, &guards)?;
                return Ok(Some(Output::Saved(path)));
            }
        };
        let mut review = Box::new(Review::new(catalog, self.destination));
        review.validate(&self.project, self.image.as_deref());
        Ok(Some(Output::Review(review)))
    }
}

impl DesktopApp {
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
        let context = Context {
            project: manager.types.clone(),
            abi: manager.abi,
            destination: state.destination,
            image: manager.checks.image.clone(),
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
