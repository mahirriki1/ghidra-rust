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
    let Some(done) = completion else {
        return Ok(());
    };
    let start = Instant::now();
    loop {
        if let Some(result) = done.get() {
            return result.clone();
        }
        if start.elapsed() >= DEADLINE {
            return Err("Timed out waiting for program worker cleanup".into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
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

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn immediate_exit_drains_both_reapers_and_cancelled_peer() {
        use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
        use std::{fs, thread};
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
        };

        const ROOT: &str = "GHIDRA_RUST_TEST_REAPER_ROOT";
        let start = Instant::now();
        let pause = || {
            assert!(start.elapsed() < Duration::from_secs(30));
            thread::sleep(Duration::from_millis(10));
        };
        if let Some(root) = std::env::var_os(ROOT) {
            let root = PathBuf::from(root);
            let primary = WorkerClient::start_using_executable(
                Default::default(),
                &root.join("original.elf"),
                &test_worker().unwrap(),
            )
            .unwrap();
            let launch = primary.peer_launch();
            let reservation = launch.slot.try_reserve().unwrap();
            let peer = WorkerClient::start_peer(&launch).unwrap();
            let workers = [primary.isolation_details(), peer.isolation_details()];
            fs::write(root.join("workers"), serde_json::to_vec(&workers).unwrap()).unwrap();
            fs::write(root.join("ready"), []).unwrap();
            while !root.join("exit").exists() {
                pause();
            }
            let retired = root.join("retire").exists();
            thread::spawn(move || {
                while !reservation.is_cancelled() {
                    if start.elapsed() >= Duration::from_secs(30) {
                        return;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                // Force cleanup to straddle normal return from the test host.
                thread::sleep(Duration::from_millis(150));
                fs::write(root.join("cancelled"), []).unwrap();
                reservation.reap(peer).unwrap();
            });
            if retired {
                Workers::default().retire(primary);
            } else {
                drop(primary);
            }
            return;
        }
        for retire in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            fs::write(
                root.join("original.elf"),
                crate::analysis::tests::elf_fixture(),
            )
            .unwrap();
            if retire {
                fs::write(root.join("retire"), []).unwrap();
            }
            let mut host = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "app::workspace::workers::tests::immediate_exit_drains_both_reapers_and_cancelled_peer", "--test-threads=1", "--nocapture"])
                .env(ROOT, root)
                .spawn().unwrap();
            while !root.join("ready").exists() {
                assert!(host.try_wait().unwrap().is_none());
                pause();
            }
            let workers: [(u32, PathBuf); 2] =
                serde_json::from_slice(&fs::read(root.join("workers")).unwrap()).unwrap();
            let packages =
                PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap()).join("Packages");
            let mut handles = Vec::new();
            let mut paths = Vec::new();
            for (pid, staging) in workers {
                // SAFETY: open for observation only and own the successful result.
                let raw = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
                assert!(!raw.is_null());
                // SAFETY: OpenProcess just returned a fresh handle.
                handles.push(unsafe { OwnedHandle::from_raw_handle(raw) });
                paths.push(packages.join(staging.file_name().unwrap()));
                paths.push(staging);
            }
            assert!(paths.iter().all(|path| path.is_dir()), "{paths:?}");
            fs::write(root.join("exit"), []).unwrap();
            let status = loop {
                if let Some(status) = host.try_wait().unwrap() {
                    break status;
                }
                if start.elapsed() >= Duration::from_secs(30) {
                    let _ = host.kill();
                    let _ = host.wait();
                    panic!("Test host failed to exit");
                }
                pause();
            };
            assert!(status.success());
            for handle in handles {
                // SAFETY: the test still owns the process synchronization handle.
                assert_eq!(
                    unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) },
                    WAIT_OBJECT_0
                );
            }
            assert!(root.join("cancelled").is_file(), "{paths:?}");
            for path in paths {
                assert!(!path.try_exists().unwrap(), "Left behind {path:?}");
            }
        }
    }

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
        #[cfg(all(windows, target_arch = "x86_64"))]
        let staging = client.isolation_details().1;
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
        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            // The source destructor has just started. Both private paths
            // must already have been retired by this primary's reaper.
            let profile = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap())
                .join("Packages")
                .join(staging.file_name().unwrap());
            assert!(!staging.try_exists().unwrap());
            assert!(!profile.try_exists().unwrap());
        }
        assert!(app.workspace.workers.ready().is_err());
        assert!(app.client.is_none() && app.opening.is_some());
        app.cancel_analysis();
        // Cancellation can finish independently of the deliberately held
        // source. Do not use its delivery as a cleanup completion signal.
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
        assert!(app.client.is_none() && app.opening.is_none());
        release.send(()).unwrap();
        wait(app.workspace.workers.closing.as_ref()).unwrap();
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
