//! Windows can spend longer constructing the graphics context than the
//! worker spends opening a binary. Until eframe takes the app, give the
//! ordinary Open handler a chance to start its inventory and first Graph.
use super::{DEADLINE, DesktopApp, Request, Response, egui};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

pub(super) struct Launch {
    app: Arc<Mutex<Option<Box<DesktopApp>>>>,
    stop: mpsc::Sender<()>,
}

impl Launch {
    pub(super) fn start(app: Box<DesktopApp>, ctx: egui::Context) -> Self {
        let app = Arc::new(Mutex::new(Some(app)));
        let (stop, cancel) = mpsc::channel();
        let pending = Arc::clone(&app);
        // Failure to schedule this optional work leaves both the file job
        // and all replies for the normal first UI poll. Never hold the app
        // lock while waiting for work or graphics initialization.
        let _ = std::thread::Builder::new()
            .name("initial-open".into())
            .spawn(move || {
                let started = Instant::now();
                while started.elapsed() < Duration::from_secs(2) {
                    {
                        let mut slot = pending.lock().expect("initial app handoff");
                        let Some(app) = slot.as_deref_mut() else {
                            break;
                        };
                        if !app.poll_launch_open(&ctx) {
                            break;
                        }
                    }
                    if !matches!(
                        cancel.recv_timeout(Duration::from_millis(2)),
                        Err(mpsc::RecvTimeoutError::Timeout)
                    ) {
                        break;
                    }
                }
            });
        Self { app, stop }
    }

    pub(super) fn take(self) -> Box<DesktopApp> {
        drop(self.stop);
        self.app
            .lock()
            .expect("initial app handoff")
            .take()
            .expect("single app creator")
    }
}

impl DesktopApp {
    /// A false return hands all remaining work to the UI. Only an initial
    /// command-line binary qualifies. Projects, errors, large replies and
    /// any other request stay on their original path with the same deadline.
    fn poll_launch_open(&mut self, ctx: &egui::Context) -> bool {
        if self.info.is_none() {
            if self.opening_project.is_some()
                || self
                    .opening
                    .as_ref()
                    .is_none_or(|o| o.preserve || o.follow.is_some() || o.revision != self.revision)
            {
                return false;
            }
            self.poll_files(ctx);
            let Some(pending) = &self.pending else {
                return self.file_job.is_some();
            };
            let Some(client) = &mut self.client else {
                return false;
            };
            if !matches!(&pending.request, Request::Open { .. })
                || pending.started.elapsed() > DEADLINE
                || pending.revision != self.revision
                || pending.selection != self.selection_generation
            {
                return false;
            }
            let mut arrived = false;
            let Some(reply) = client.poll_reply_if(|ready, reply| {
                arrived = true;
                ready <= pending.started + DEADLINE
                    && reply.id == pending.id
                    && matches!(&reply.response, Response::Opened { info, .. }
                        if info.functions.len() <= 4096 && info.sections.len() <= 256)
            }) else {
                return !arrived && client.failure().is_none();
            };
            let _early = crate::performance::span("launch_open_adoption");
            self.receive_worker_reply(*reply, ctx);
        }
        if !self
            .analyze_prompt
            .as_ref()
            .is_some_and(|p| p.first_open && p.generation == self.generation)
        {
            return false;
        }
        self.poll_first_graph(ctx);
        self.pending.is_none() && self.results.preparing()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opening_before_window_creation_keeps_the_initial_graph_bound_to_its_inventory() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("initial-open");
        std::fs::write(&path, crate::analysis::tests::elf_fixture()).unwrap();
        let (ctx, mut app) = DesktopApp::preload_binary(path);
        let deadline = Instant::now() + DEADLINE;
        while app.poll_launch_open(&ctx) {
            assert!(
                Instant::now() < deadline,
                "Open did not finish without a frame"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(
            app.opening.is_none() && app.info.is_some(),
            "{}",
            app.status
        );
        let graph = app
            .pending
            .as_ref()
            .expect("initial Graph already dispatched");
        assert!(matches!(graph.request, Request::Graph { .. }));
        assert!(app.results.current(graph.result.as_ref()));
        assert!(app.analyze_prompt.as_ref().unwrap().first_open);
        app.finish_program_workers();
    }

    #[test]
    fn large_inventory_waits_for_the_first_frame_without_consuming_the_reply() {
        use crate::app::{Opening, Pending};
        use crate::client::{WorkerClient, WorkerEvent};
        use crate::model::{FunctionInfo, WorkerResponse};

        let mut info = crate::app::tests::keyboard_app().info.take().unwrap();
        info.file_len = 8192;
        info.sections[0].size = info.file_len;
        info.sections[0].file_size = info.file_len;
        info.functions = (0..info.file_len)
            .map(|i| FunctionInfo {
                address: info.entry + i,
                name: format!("f{i}"),
            })
            .collect();
        let mut app = DesktopApp::empty(None);
        let origin = app.request_origin();
        app.opening = Some(Opening {
            inspected: None,
            path: info.path.clone().into(),
            preserve: false,
            follow: None,
            revision: app.revision,
            follow_origin: origin,
        });
        let started = Instant::now();
        app.pending = Some(Pending::new(
            1,
            Request::Open {
                loader: Default::default(),
                path: info.path.clone(),
                debug: Default::default(),
            },
            started,
            origin,
            None,
        ));
        let reply = WorkerResponse {
            id: 1,
            response: Response::Opened {
                info,
                debug: None,
                macho_legacy: None,
                symbols: None,
            },
        };
        let arrived = Instant::now();
        let (client, requests) =
            WorkerClient::with_queued_events(vec![(arrived, WorkerEvent::Reply(Box::new(reply)))]);
        app.client = Some(client);

        assert!(!app.poll_launch_open(&egui::Context::default()));
        assert!(app.info.is_none() && app.opening.is_some());
        assert_eq!(app.pending.as_ref().unwrap().started, started);
        assert!(requests.try_recv().is_err());
        let (ready, event) = app.client.as_mut().unwrap().poll_timed().unwrap();
        assert_eq!(ready, arrived);
        let WorkerEvent::Reply(reply) = event else {
            panic!("the first frame lost the queued reply");
        };
        assert_eq!(reply.id, 1);
        let Response::Opened { info, .. } = reply.response else {
            panic!("the first frame lost the Open result");
        };
        assert_eq!(info.functions.len(), 8192);
    }

    #[test]
    fn immediate_handoff_leaves_normal_polling_in_charge() {
        let ctx = egui::Context::default();
        let launch = Launch::start(Box::new(DesktopApp::empty(None)), ctx);
        let app = launch.take();
        assert!(app.info.is_none() && app.opening.is_none() && app.client.is_none());
    }
}
