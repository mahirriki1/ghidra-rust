//! A tab switch or restart stops analysis in the UI. The next Open must
//! also wait for the *processes* to leave, including any optional debug peer.
//! Only the file job waits. The same handoff follows the workspace through
//! switches to cached views, which need no worker at all.
use super::*;
use std::sync::{OnceLock, Weak};

type Completion = Arc<OnceLock<Result<(), String>>>;

#[derive(Default)]
pub(in crate::app) struct Workers {
    closing: Option<Completion>,
    request: Option<Arc<()>>,
}

pub(in crate::app) struct Start {
    closing: Option<Completion>,
    request: Weak<()>,
}

impl Start {
    pub(in crate::app) fn wait(self) -> Result<(), String> {
        // Only the file job waits. Releasing this request must not lose
        // the workspace's barrier or admit a second worker prematurely.
        let started = Instant::now();
        loop {
            if self.request.strong_count() == 0 {
                return Err("Analysis cancelled".into());
            }
            let Some(closing) = &self.closing else {
                return Ok(());
            };
            if let Some(stopped) = closing.get() {
                return stopped.clone();
            }
            if started.elapsed() >= DEADLINE {
                return Err("Previous analysis worker is still closing. Try again later.".into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

fn wait(completion: Option<&Completion>) -> Result<(), String> {
    completion.map_or(Ok(()), |done| done.wait().clone())
}

impl Workers {
    pub(in crate::app) fn prepare(&mut self) -> Start {
        Start {
            closing: self.closing.clone(),
            request: Arc::downgrade(self.request.insert(Arc::new(()))),
        }
    }

    pub(in crate::app) fn cancel_start(&mut self) {
        self.request = None;
    }

    /// The installer replaces an executable that a retiring worker can hold.
    pub(in crate::app) fn ready(&self) -> Result<(), String> {
        match self.closing.as_ref() {
            None => Ok(()),
            Some(done) => done.get().cloned().unwrap_or_else(|| {
                Err("Wait for the previous program's worker to exit".to_owned())
            }),
        }
    }

    pub(in crate::app) fn retire(&mut self, client: WorkerClient) {
        let done = Arc::new(OnceLock::new());
        let previous = self.closing.replace(done.clone());
        let signal = done.clone();
        if let Err(error) = std::thread::Builder::new()
            .name("close-program-worker".into())
            .spawn(move || {
                let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    client.stop_and_wait()
                }))
                .unwrap_or_else(|_| Err("Worker cleanup stopped unexpectedly".into()))
                .map_err(|e| {
                    format!("Save your work and restart before opening another worker. {e}")
                });
                // Normally the previous close finished before this worker
                // could start. Never lose a failure on a late startup reply.
                let _ = signal.set(wait(previous.as_ref()).and(stopped));
            })
        {
            // Dropping the captured client still requests termination. We
            // cannot prove it was reaped, so do not admit another worker.
            let _ = done.set(Err(format!(
                "Could not start worker cleanup. Save your work and restart. {error}"
            )));
        }
    }
}

impl DesktopApp {
    pub(in crate::app) fn retire_program_worker(&mut self) {
        if let Some(client) = self.client.take() {
            self.workspace.workers.retire(client);
        }
    }

    /// Called after the window has finished rendering. Do not strand a
    /// private extracted-image lease in a detached thread at normal exit.
    pub(in crate::app) fn finish_program_workers(&mut self) {
        self.cancel_upgrade();
        self.retire_program_worker();
        self.workspace.comparison.shutdown();
        if let Err(error) = wait(self.workspace.workers.closing.as_ref()) {
            eprintln!("{error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn restart_waits_for_the_previous_image_lease_and_remains_cancellable() {
        use std::sync::Mutex;

        struct Lease {
            reaped: mpsc::Sender<()>,
            release: Mutex<Receiver<()>>,
        }

        impl Drop for Lease {
            fn drop(&mut self) {
                let _ = self.reaped.send(());
                let _ = self.release.get_mut().unwrap().recv_timeout(DEADLINE);
            }
        }

        let ctx = egui::Context::default();
        let dir = tempfile::tempdir().unwrap();
        let binary = dir.path().join("restart");
        std::fs::write(&binary, crate::analysis::tests::elf_fixture()).unwrap();
        let mut app = DesktopApp::empty(None);
        let mut client =
            WorkerClient::start_using_executable(ctx.clone(), &binary, &test_worker().unwrap())
                .unwrap();
        let (reaped, closing) = mpsc::channel();
        let (release, receiver) = mpsc::channel();
        client.retain_source(Arc::new(Lease {
            reaped,
            release: Mutex::new(receiver),
        }));
        app.client = Some(client);

        // Opening the same program for a retry must detach immediately but
        // wait in the file thread even after the child exits. The lease is
        // deliberately held to make that interval observable without sleeps.
        app.start_open(binary, true, None, &ctx);
        closing.recv_timeout(DEADLINE).unwrap();
        assert!(app.workspace.workers.ready().is_err());
        assert!(app.client.is_none() && app.opening.is_some());
        app.cancel_analysis();
        release.send(()).unwrap();
        let event = app.file_job.take().unwrap().recv_timeout(DEADLINE).unwrap();
        assert!(matches!(
            &event,
            FileEvent::WorkerStarted { result: Err(reason), .. } if reason == "Analysis cancelled"
        ));
        app.apply_file_event(event, &ctx);
        assert!(app.workspace.workers.ready().is_ok());
        assert!(app.client.is_none() && app.opening.is_none());
    }

    #[test]
    fn canceled_open_cannot_start_when_previous_worker_finishes() {
        let ctx = egui::Context::default();
        let mut app = DesktopApp::empty(None);
        let closing = Arc::new(OnceLock::new());
        app.workspace.workers.closing = Some(closing.clone());
        app.open_program("canceled.exe".into(), false, &ctx);
        assert!(app.opening.is_some() && app.workspace.workers.ready().is_err());
        assert!(app.analysis_cancellable());
        app.cancel_analysis();
        assert!(app.opening.is_none() && app.file_job.is_some());
        let event = app
            .file_job
            .take()
            .unwrap()
            .recv_timeout(Duration::from_secs(3))
            .unwrap();
        assert!(matches!(
            &event,
            FileEvent::WorkerStarted { result: Err(reason), .. } if reason == "Analysis cancelled"
        ));
        app.apply_file_event(event, &ctx);
        assert!(app.workspace.workers.ready().is_err());
        closing.set(Ok(())).unwrap();
        assert!(app.client.is_none() && app.workspace.workers.ready().is_ok());
        assert_eq!(app.status, "Analysis cancelled");
    }

    #[test]
    fn reaping_failure_returns_to_dirty_tab_and_keeps_future_starts_closed() {
        let ctx = egui::Context::default();
        let mut app = crate::app::tests::keyboard_app();
        app.revision += 1;
        let original = app.workspace.active;
        let closing = Arc::new(OnceLock::new());
        app.workspace.workers.closing = Some(closing.clone());
        for attempt in 0..2 {
            app.open_program("other.exe".into(), false, &ctx);
            assert_ne!(app.workspace.active, original);
            if attempt == 0 {
                closing
                    .set(Err("previous worker still running".into()))
                    .unwrap();
            }
            let event = app.file_job.take().unwrap().recv_timeout(DEADLINE).unwrap();
            app.apply_file_event(event, &ctx);
            app.settle_program_open(&ctx);
            assert_eq!(app.workspace.active, original);
            assert!(app.client.is_none() && app.dirty());
            assert_eq!(app.status, "previous worker still running");
            assert_eq!(app.workspace.workers.ready().unwrap_err(), app.status);
        }
    }
}
