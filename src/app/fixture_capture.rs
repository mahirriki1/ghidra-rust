//! Explicit developer checks use normal event delivery and shutdown so a
//! reopened, embedded input stays leased through worker cleanup.
use super::*;
use crate::capture::{Fixture, FixtureKey, ReadyFrame};

impl DesktopApp {
    pub(super) fn fixture_key(&self, fixture: Fixture) -> FixtureKey {
        FixtureKey {
            fixture,
            program: self.active_program_id(),
            view: self.capture_binding(),
        }
    }

    fn fixture_current(&self, key: FixtureKey) -> bool {
        self.info.is_some()
            && !self.multiple_programs()
            && self.revision == self.saved_revision
            && key == self.fixture_key(key.fixture)
    }

    pub(super) fn queue_fixture_frame(&mut self, frame: ReadyFrame, context: &egui::Context) {
        if !self.fixture_current(frame.key) {
            self.status = "Program changed during the native fixture check".into();
            return;
        }
        let mut sources = self.other_tab_guards();
        sources.binary(self.binary_protection.as_ref(), self.info.as_ref());
        sources.path(self.project_path.as_ref());
        sources.path(self.session_path.as_ref());
        let worker = self.client.take();
        self.file_task(context, move || {
            let result = worker
                .map_or(Ok(()), WorkerClient::stop_and_wait)
                .and_then(|()| sources.resolve())
                .and_then(|guards| {
                    crate::capture::save_fixture_frame(&frame.path, &frame.image, &guards)
                        .map_err(|error| error.to_string())
                });
            FileEvent::FixtureCaptured {
                key: frame.key,
                result,
            }
        });
    }

    pub(super) fn finish_fixture_frame(
        &mut self,
        key: FixtureKey,
        result: Result<(), String>,
        context: &egui::Context,
    ) {
        if !self.fixture_current(key) || self.client.is_some() {
            self.status = "Program changed during the native fixture check".into();
            return;
        }
        self.clear_binary();
        result.expect("save the fixture frame and reap its worker");
        let case = match key.fixture {
            Fixture::Listing => "listing",
            Fixture::Pdb => "debug import",
            Fixture::Decompiler => "decompiler",
        };
        eprintln!("native {case} check passed");
        crate::performance::event("capture_exit", 0);
        self.execute_intent(Intent::Quit, context);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::tests::keyboard_app;

    #[test]
    fn fixture_replies_cannot_close_a_different_tab_or_a_revised_project() {
        let ctx = egui::Context::default();
        for which in [Fixture::Listing, Fixture::Pdb, Fixture::Decompiler] {
            let mut app = keyboard_app();
            let key = app.fixture_key(which);
            app.finish_fixture_frame(
                FixtureKey {
                    program: key.program.wrapping_add(1),
                    ..key
                },
                Ok(()),
                &ctx,
            );
            assert!(app.info.is_some() && !app.quit_confirmed);
            app.selection_generation = app.selection_generation.wrapping_add(1);
            app.finish_fixture_frame(key, Ok(()), &ctx);
            assert!(app.info.is_some() && !app.quit_confirmed);
            let key = app.fixture_key(which);
            app.revision = app.revision.wrapping_add(1);
            app.saved_revision = app.revision;
            app.finish_fixture_frame(key, Ok(()), &ctx);
            assert!(app.info.is_some() && !app.quit_confirmed);
            app.finish_fixture_frame(app.fixture_key(which), Ok(()), &ctx);
            assert!(app.info.is_none() && app.quit_confirmed);
        }
    }
}
