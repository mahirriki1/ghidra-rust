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
            crate::capture::fail(&self.status);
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
            crate::capture::fail(&self.status);
            return;
        }
        match result {
            Err(reason) => crate::capture::fail(&reason),
            Ok(()) => match key.fixture {
                Fixture::Desktop => eprintln!("desktop frame saved"),
                Fixture::Cache => eprintln!("native cache frame saved"),
                Fixture::Listing => eprintln!("native listing check passed"),
                Fixture::Pdb => eprintln!("native debug import check passed"),
                Fixture::Decompiler => eprintln!("native decompiler check passed"),
            },
        }
        crate::performance::event("capture_exit", 0);
        // Ordinary screenshots can involve a user's existing project.
        // Preserve its standard unsaved-result review. Scripted cases only
        // use their own disposable project and may have refreshed its cache.
        // No capture mode has permission to discard debugger recordings.
        if self.recording_loss(&Intent::Quit) || (key.fixture == Fixture::Desktop && self.dirty()) {
            self.request_intent(Intent::Quit, context);
            return;
        }
        self.clear_binary();
        self.execute_intent(Intent::Quit, context);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::tests::keyboard_app;

    #[test]
    fn ordinary_screenshots_preserve_the_unsaved_result_prompt() {
        let ctx = egui::Context::default();
        let mut app = keyboard_app();
        app.project_path = Some("existing.grproj".into());
        app.result_revision = app.saved_result_revision.wrapping_add(1);
        app.finish_fixture_frame(app.fixture_key(Fixture::Desktop), Ok(()), &ctx);
        assert!(matches!(app.intent, Some(Intent::Quit)));
        assert!(app.info.is_some() && !app.quit_confirmed);
    }

    #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
    #[test]
    fn capturing_a_frame_never_authorizes_discarding_a_recording() {
        let ctx = egui::Context::default();
        for fixture in [Fixture::Desktop, Fixture::Listing] {
            let mut app = keyboard_app();
            if fixture == Fixture::Listing {
                app.project_path = Some("scripted.grproj".into());
                app.result_revision = app.saved_result_revision.wrapping_add(1);
            }
            app.live_debugger.history.observe_fixture(1);
            app.finish_fixture_frame(app.fixture_key(fixture), Ok(()), &ctx);
            assert!(matches!(app.intent, Some(Intent::Quit)));
            app.cancel_intent();
            assert!(app.info.is_some() && !app.quit_confirmed);
            assert!(app.live_debugger.unexported_recordings());
        }
    }

    #[test]
    fn fixture_replies_cannot_close_a_different_tab_or_a_revised_project() {
        let ctx = egui::Context::default();
        for which in [
            Fixture::Desktop,
            Fixture::Cache,
            Fixture::Listing,
            Fixture::Pdb,
            Fixture::Decompiler,
        ] {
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
