//! Coalesce typing into one pending validation behind at most one running
//! job. A result belongs only to the draft revision it was launched for.
use super::Item;
use super::draft::{Change, Draft, Prepared};
use crate::type_store::{Abi, history::ProjectTypes};
use eframe::egui;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

pub(super) enum Operation {
    Edit,
    Assign(Box<super::assignment::Change>),
    Delete(Item),
    Undo(Item),
    Redo(Item),
}

struct Running {
    revision: u64,
    result: mpsc::Receiver<Result<Prepared, String>>,
}

#[derive(Default)]
pub(super) struct Checks {
    pub(super) definitions: crate::listing_edits::Definitions,
    image: Option<Arc<(String, Vec<crate::model::SectionInfo>)>>,
    pub(super) signatures: Arc<[crate::signatures::FunctionSignature]>,
    revision: u64,
    running: Option<Running>,
    queued: Option<(Instant, Operation)>,
    // A preview may own the last reference to an entire store. Let the
    // next worker release it instead of freeing thousands of rows on input.
    retired: Option<Prepared>,
    pub ready: Option<Prepared>,
    pub error: Option<String>,
    pub applying: bool,
}

/// The same immutable inputs and validation apply to a draft, history step
/// or imported batch. Check the result on its background task before Apply.
pub(super) struct Preflight {
    definitions: crate::listing_edits::Definitions,
    image: Option<Arc<(String, Vec<crate::model::SectionInfo>)>>,
    signatures: Arc<[crate::signatures::FunctionSignature]>,
}

impl Preflight {
    pub(super) fn validate(&self, types: &ProjectTypes, abi: Abi) -> Result<(), String> {
        let store = types.store();
        if store.has_assignments() || !self.definitions.formats().is_empty() {
            let (architecture, sections) = self
                .image
                .as_deref()
                .ok_or("Open a binary before applying types")?;
            store.validate_listing_assignments(architecture, sections, &self.definitions)?;
        }
        crate::signatures::check_type_edit(&self.signatures, types, abi)?;
        Ok(())
    }
}

impl Checks {
    pub(super) fn bind(&mut self, info: &crate::model::BinaryInfo) {
        self.image = Some(Arc::new((info.architecture.clone(), info.sections.clone())));
    }

    pub(super) fn preflight(&self) -> Preflight {
        Preflight {
            image: self.image.clone(),
            signatures: self.signatures.clone(),
            definitions: self.definitions.clone(),
        }
    }

    pub(super) fn reset(&mut self) {
        self.revision = self.revision.wrapping_add(1);
        self.queued = None;
        if let Some(old) = self.ready.take() {
            self.retired = Some(old);
        }
        self.error = None;
        self.applying = false;
    }

    pub(super) fn schedule(&mut self, op: Operation, delay: Duration) {
        // A rejected delete or history step leaves the selected definition
        // unchanged. Keep its placements and dependency links available.
        let previous = match op {
            Operation::Edit | Operation::Assign(_) => None,
            _ => self.ready.take(),
        };
        self.reset();
        self.queued = Some((Instant::now() + delay, op));
        self.applying = !matches!(
            self.queued,
            Some((_, Operation::Edit | Operation::Assign(_)))
        );
        if self.applying {
            self.ready = previous;
        }
    }

    pub(super) fn apply(&mut self) {
        self.applying = true;
        if let Some((when, _)) = &mut self.queued {
            *when = Instant::now();
        }
    }

    pub(super) fn pending(&self) -> bool {
        self.queued.is_some()
            || self
                .running
                .as_ref()
                .is_some_and(|r| r.revision == self.revision)
    }

    fn fail(&mut self, message: String) {
        self.error = Some(message);
        self.applying = false;
    }

    pub(super) fn poll(
        &mut self,
        ctx: &egui::Context,
        types: &ProjectTypes,
        abi: Abi,
        draft: &Draft,
    ) {
        if let Some(job) = &self.running {
            let result = match job.result.try_recv() {
                Ok(result) => result,
                Err(mpsc::TryRecvError::Disconnected) => {
                    Err("Type validation stopped unexpectedly".into())
                }
                Err(mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(100));
                    return;
                }
            };
            if job.revision == self.revision {
                match result {
                    Ok(ready) => self.ready = Some(ready),
                    Err(error) => self.fail(error),
                }
            } else if let Ok(old) = result {
                self.retired = Some(old);
            }
            self.running = None;
        }
        let Some((when, _)) = &self.queued else {
            return;
        };
        if let Some(delay) = when.checked_duration_since(Instant::now()) {
            ctx.request_repaint_after(delay);
            return;
        }
        let (_, op) = self.queued.take().expect("checked queued operation");
        let change = match op {
            Operation::Edit => Change::Edit(draft.clone()),
            Operation::Assign(edit) => Change::Assign(edit),
            Operation::Delete(item) => Change::Delete(item),
            Operation::Undo(item) => Change::Undo(item),
            Operation::Redo(item) => Change::Redo(item),
        };
        let types = types.clone();
        let preflight = self.preflight();
        let retired = self.retired.take();
        let wake = ctx.clone();
        let (tx, result) = mpsc::sync_channel(1);
        match std::thread::Builder::new()
            .name("project-type-preview".into())
            .spawn(move || {
                drop(retired);
                let ready = change.prepare(types, abi).and_then(|prepared| {
                    preflight.validate(&prepared.types, abi)?;
                    Ok(prepared)
                });
                let _ = tx.send(ready);
                wake.request_repaint();
            }) {
            Ok(_) => {
                self.running = Some(Running {
                    revision: self.revision,
                    result,
                });
                ctx.request_repaint_after(Duration::from_millis(100));
            }
            Err(error) => self.fail(format!("Could not start type validation: {error}")),
        }
    }
}
