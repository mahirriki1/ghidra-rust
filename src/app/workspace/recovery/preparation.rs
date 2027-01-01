//! Copy only a slice of a large executable's function list in one frame.
//! Capture all other edit state and the revision together on the final frame.
use super::*;

const ROWS_PER_FRAME: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::app::workspace) enum Trigger {
    Timed,
    Manual { fresh: bool },
}

pub(in crate::app::workspace) struct Preparation {
    id: u64,
    generation: u64,
    inventory: u64,
    count: usize,
    trigger: Trigger,
    functions: Vec<FunctionInfo>,
}

impl Preparation {
    fn new(id: u64, app: &DesktopApp, info: &BinaryInfo, trigger: Trigger) -> Self {
        Self {
            id,
            generation: app.generation,
            inventory: app.source_epochs.inventory,
            count: info.functions.len(),
            trigger,
            functions: Vec::with_capacity(info.functions.len()),
        }
    }

    fn advance(&mut self, app: &DesktopApp, source: &BinaryInfo) -> Option<BinaryInfo> {
        if self.inventory != app.source_epochs.inventory || self.count != source.functions.len() {
            // Discovery or a rename invalidates even the already copied prefix.
            *self = Self::new(self.id, app, source, self.trigger);
        }
        let start = self.functions.len();
        let end = (start + ROWS_PER_FRAME).min(self.count);
        self.functions
            .extend_from_slice(&source.functions[start..end]);
        if end < self.count {
            return None;
        }
        let mut info = info_without_functions(source);
        info.functions = std::mem::take(&mut self.functions);
        info.path.clone_from(&source.path);
        info.warnings.clone_from(&source.warnings);
        Some(info)
    }
}

impl DesktopApp {
    pub(super) fn manual_recovery(&self) -> Option<(u64, Trigger)> {
        let pending = self.workspace.recovery_capture.as_ref()?;
        (pending.trigger != Trigger::Timed).then_some((pending.id, pending.trigger))
    }

    pub(super) fn capture_recovery(&mut self, id: u64, trigger: Trigger, ctx: &egui::Context) {
        let previous = self
            .workspace
            .recovery_capture
            .take()
            .filter(|p| p.id == id && p.trigger == trigger);
        let Some(program) = self.program_by_id(id) else {
            return;
        };
        if previous
            .as_ref()
            .is_some_and(|p| p.generation != program.generation)
        {
            self.status = "Program changed. No recovery copy was written.".into();
            ctx.request_repaint();
            return;
        }
        let Some(info) = &program.info else {
            return;
        };
        let mut pending = previous.unwrap_or_else(|| Preparation::new(id, program, info, trigger));
        if let Some(snapshot) = pending.advance(program, info) {
            self.start_recovery(
                id,
                matches!(trigger, Trigger::Manual { fresh: true }),
                snapshot,
                ctx,
            );
        } else {
            if trigger != Trigger::Timed {
                self.status = format!(
                    "Preparing recovery copy · {} / {} functions",
                    pending.functions.len(),
                    pending.count
                );
            }
            self.workspace.recovery_capture = Some(pending);
            ctx.request_repaint();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sliced_copy_discards_a_renamed_prefix_and_preserves_the_complete_metadata() {
        let mut app = crate::app::tests::keyboard_app();
        let source = app.info.as_mut().unwrap();
        source.functions = (0..(ROWS_PER_FRAME + 1))
            .map(|row| FunctionInfo {
                address: 0x1000 + row as u64,
                name: format!("item_{row}"),
            })
            .collect();
        source.warnings.push("test warning".into());
        source.path = "original".into();
        let id = app.active_program_id();
        let ctx = egui::Context::default();
        app.capture_recovery(id, Trigger::Timed, &ctx);
        let mut pending = app.workspace.recovery_capture.take().unwrap();
        assert!(app.file_job.is_none());
        app.info.as_mut().unwrap().functions[0].name = "updated".into();
        app.source_epochs.bump_inventory();
        let source = app.info.as_ref().unwrap();
        assert!(pending.advance(&app, source).is_none());
        let next = pending.advance(&app, source).unwrap();
        assert_eq!(
            serde_json::to_value(next).unwrap(),
            serde_json::to_value(source).unwrap()
        );
        app.capture_recovery(id, Trigger::Manual { fresh: true }, &ctx);
        assert!(app.manual_recovery().is_some());
        app.generation = app.generation.wrapping_add(1);
        app.pump_recovery(&ctx);
        assert!(app.manual_recovery().is_none() && app.file_job.is_none());
    }
}
