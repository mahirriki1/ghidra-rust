//! One workspace-owned comparison, with a separate, bounded capture phase.
//! Only complete, re-verified reports can supply navigation destinations.
use super::*;
use images::{Image, Report};
use std::sync::atomic::{AtomicBool, Ordering};

mod declarations;
mod images;
mod observed;
mod panel;
mod sections;

#[derive(PartialEq, Eq)]
struct Version {
    id: u64,
    generation: u64,
    inventory: u64,
    revision: u64,
    hash: String,
    count: usize,
    truncated: bool,
}

impl Version {
    fn of(app: &DesktopApp, id: u64) -> Option<Self> {
        let app = app.program_by_id(id)?;
        let info = app.info.as_ref()?;
        Some(Self {
            id,
            generation: app.generation,
            inventory: app.source_epochs.inventory,
            revision: app.revision,
            hash: info.sha256.clone(),
            count: info.functions.len(),
            truncated: info.functions_truncated,
        })
    }
}

struct Running {
    cancel: Arc<AtomicBool>,
    result: Receiver<Result<Report, String>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

#[derive(Default)]
enum Stage {
    #[default]
    Idle,
    Capturing(Box<[Image; 2]>),
    Reading(Running),
    Ready(Box<Report>),
}

#[derive(Default)]
pub(super) struct Comparison {
    open: bool,
    ids: [u64; 2],
    bound: Option<[Version; 2]>,
    stage: Stage,
    message: Option<String>,
    table: panel::Table,
}

#[derive(Clone, Copy)]
enum Destination {
    Function(u64),
    Instruction {
        function: u64,
        pc: u64,
    },
    Byte(u64),
    Declaration {
        kind: crate::linkage_ui::Table,
        row: usize,
    },
}

impl Comparison {
    fn versions(&self, app: &DesktopApp) -> Option<[Version; 2]> {
        let [a, b] = self.ids;
        Some([Version::of(app, a)?, Version::of(app, b)?])
    }

    fn start(&mut self, app: &DesktopApp) -> Result<(), String> {
        if self.busy() || self.ids[0] == self.ids[1] {
            return Err("Select two different programs".into());
        }
        app.program_switchable()?;
        let capture = |id| Image::begin(app.program_by_id(id).ok_or("Program closed")?);
        let images = [capture(self.ids[0])?, capture(self.ids[1])?];
        self.bound = Some(self.versions(app).ok_or("Program closed")?);
        self.stage = Stage::Capturing(Box::new(images));
        self.message = None;
        self.table = Default::default();
        Ok(())
    }

    fn busy(&self) -> bool {
        matches!(self.stage, Stage::Capturing(_) | Stage::Reading(_))
    }

    fn clear(&mut self) {
        // Do not start a replacement before the canceled reader has stopped.
        if let Stage::Reading(job) = &self.stage {
            job.cancel.store(true, Ordering::Relaxed);
        } else {
            self.stage = Stage::Idle;
        }
        self.bound = None;
        self.message = None;
    }

    /// Only called from application shutdown, after the last UI pass.
    /// A canceled reader may own the last lease on a closed tab's
    /// extracted image. compare() drops both images before sending.
    pub(super) fn shutdown(&mut self) {
        self.clear();
        if let Stage::Reading(job) = std::mem::take(&mut self.stage) {
            let _ = job.result.recv();
        }
    }

    fn advance(&mut self, app: &DesktopApp, ctx: &egui::Context) {
        if self.bound.is_some() && self.bound != self.versions(app) {
            self.clear();
            self.message = Some("Program or inventory changed. Compare again.".into());
        }
        match &mut self.stage {
            Stage::Capturing(inputs) => {
                for (id, image) in self.ids.iter().zip(inputs.iter_mut()) {
                    let Some(info) = app.program_by_id(*id).and_then(|app| app.info.as_ref())
                    else {
                        self.clear();
                        return;
                    };
                    if !image.capture(info) {
                        ctx.request_repaint();
                        return;
                    }
                }
                let Stage::Capturing(inputs) = std::mem::take(&mut self.stage) else {
                    unreachable!()
                };
                let (tx, result) = mpsc::sync_channel(1);
                let cancel = Arc::new(AtomicBool::new(false));
                let stop = Arc::clone(&cancel);
                let repaint = ctx.clone();
                match std::thread::Builder::new()
                    .name("compare-programs".into())
                    .spawn(move || {
                        let report = images::compare(*inputs, &stop);
                        let _ = tx.send(report);
                        repaint.request_repaint();
                    }) {
                    Ok(_) => self.stage = Stage::Reading(Running { cancel, result }),
                    Err(e) => self.message = Some(format!("Could not start comparison: {e}")),
                }
            }
            Stage::Reading(job) => {
                let result = match job.result.try_recv() {
                    Ok(result) => result,
                    Err(TryRecvError::Disconnected) => {
                        Err("Comparison stopped unexpectedly".into())
                    }
                    Err(TryRecvError::Empty) => {
                        ctx.request_repaint_after(Duration::from_millis(100));
                        return;
                    }
                };
                let canceled = job.cancel.load(Ordering::Relaxed);
                self.stage = Stage::Idle;
                if !canceled && self.bound.is_some() {
                    match result {
                        Ok(report) => self.stage = Stage::Ready(Box::new(report)),
                        Err(error) => self.message = Some(error),
                    }
                }
            }
            Stage::Idle | Stage::Ready(_) => {}
        }
        if let Stage::Ready(report) = &mut self.stage {
            report.observed.expire(app, self.ids);
            report.declarations.expire(app, self.ids);
        }
    }

    fn follow(
        &self,
        app: &mut DesktopApp,
        side: usize,
        to: Destination,
        ctx: &egui::Context,
    ) -> Result<(), String> {
        use crate::file_offsets::{FileAddress, address_at};
        app.program_switchable()?;
        let Stage::Ready(report) = &self.stage else {
            return Err("The comparison is out of date".into());
        };
        if self.bound.is_none() || self.bound != self.versions(app) {
            return Err("The comparison is out of date".into());
        }
        let id = self.ids[side];
        let info = app
            .program_by_id(id)
            .and_then(|app| app.info.as_ref())
            .ok_or("Program closed")?;
        // Validate the endpoint while both displayed programs are still
        // untouched. A stale report must never activate another tab.
        let activate = |app: &mut DesktopApp| {
            if id != app.workspace.active {
                app.switch_to(id, false, ctx);
            }
        };
        match to {
            Destination::Declaration { kind, row } => {
                let (item, place) = report
                    .declarations
                    .resolve(app, self.ids, side, kind, row)?;
                activate(app);
                app.open_linkage_place(item, place, ctx);
            }
            Destination::Byte(offset) => {
                let target = match address_at(&info.sections, info.file_len, offset) {
                    FileAddress::One(address) if address != 0 => address,
                    FileAddress::One(_) => {
                        return Err("Zero is not a navigable data address".into());
                    }
                    FileAddress::Several { .. } => {
                        return Err("This offset has multiple loaded addresses".into());
                    }
                    FileAddress::Unmapped(reason) => return Err(reason.reason().into()),
                };
                activate(app);
                app.navigate_data(target, 1, ctx);
            }
            Destination::Function(address) => {
                if function_at(&info.functions, address).is_none()
                    || !crate::call_analysis::code_address(info, address)
                {
                    return Err("Function entry is no longer executable".into());
                }
                activate(app);
                app.tab = Tab::Listing;
                app.navigate(address, true, ctx);
            }
            Destination::Instruction { function, pc } => {
                if !report.observed.current(app, self.ids)
                    || report.observed.entries[side] != function
                    || !app
                        .program_by_id(id)
                        .is_some_and(|p| p.listing().contains(pc))
                    || !crate::call_analysis::code_address(info, pc)
                {
                    return Err("This instruction is no longer in the compared function".into());
                }
                activate(app);
                app.tab = Tab::Listing;
                app.record_location(pc, function);
                app.select_instruction(pc);
                app.pending_listing_scroll = app.listing().position(pc);
                app.program.reveal = Some(program_listing::Reveal::Address(pc));
            }
        }
        Ok(())
    }
}

impl DesktopApp {
    fn program_by_id(&self, id: u64) -> Option<&Self> {
        if id == self.workspace.active {
            Some(self)
        } else {
            self.workspace
                .parked
                .iter()
                .find(|slot| slot.id == id)
                .map(|slot| slot.program.as_ref())
        }
    }

    pub(in crate::app) fn comparing(&self) -> bool {
        self.workspace.comparison.open
    }

    pub(in crate::app) fn open_comparison(&mut self) {
        let ids = self.workspace.comparison.ids;
        if ids[0] == ids[1] || ids.iter().any(|&id| self.program_by_id(id).is_none()) {
            let Some(other) = self.workspace.parked.last() else {
                return;
            };
            self.workspace.comparison.ids = [self.workspace.active, other.id];
        }
        self.workspace.comparison.open = true;
    }

    pub(in crate::app) fn comparison_dialog(&mut self, context: &egui::Context) {
        let mut dialog = std::mem::take(&mut self.workspace.comparison);
        dialog.advance(self, context);
        if dialog.open {
            dialog.show(self, context);
        }
        self.workspace.comparison = dialog;
    }
}

#[cfg(test)]
mod tests;
