//! An explicit attachment per program. One background job and one lazy read
//! can be live across the whole desktop, including while a tab is retiring.
#[cfg(all(test, windows, target_arch = "x86_64"))]
mod native;
mod navigation;
mod window;

use super::{DesktopApp, worker_executable};
use crate::headless::{Analyzer, CancellationToken, Options};
use crate::project::index::{
    Direction, Key, Mode, Progress, ProjectIndex, Projection, Reference, ReferencePage, Search,
    SearchResult, layout_digest,
};
use crate::result_store::ProgramContext;
use eframe::egui;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread::{Builder, JoinHandle};
use std::time::Duration;

struct Scope {
    tab: u64,
    generation: u64,
    revision: u64,
    project: PathBuf,
    context: Arc<ProgramContext>,
    mode: Mode,
}

impl Scope {
    fn capture(app: &DesktopApp) -> Option<Self> {
        Some(Self {
            tab: app.active_program_id(),
            generation: app.generation,
            revision: app.revision,
            project: app.project_path.clone()?,
            context: app.results.current_context()?.clone(),
            mode: app.project_index.mode,
        })
    }

    fn current(&self, app: &DesktopApp) -> bool {
        app.active_program_id() == self.tab
            && app.generation == self.generation
            && app.revision == self.revision
            && app.project_path.as_ref() == Some(&self.project)
            && app.project_index.mode == self.mode
            && app
                .results
                .current_context()
                .is_some_and(|context| Arc::ptr_eq(context, &self.context))
    }
}

struct Attached {
    scope: Scope,
    index: Arc<ProjectIndex>,
    // An explicit refresh wins even after its in-memory entry is evicted.
    // A bit per committed owner costs at most 32 KiB for a full inventory.
    bypass: Box<[u64]>,
}

impl Attached {
    fn available(&self, entry: u64) -> bool {
        self.index
            .ordinal(entry)
            .is_some_and(|n| self.bypass[n / 64] & (1 << (n % 64)) == 0)
    }
}

#[derive(Default)]
pub(super) struct State {
    pub(super) open: bool,
    // Actual saved mode is independent of the checkbox for the next save.
    pub(super) embedded: bool,
    layout: std::sync::OnceLock<Result<[u8; 32], String>>,
    mode: Mode,
    attached: Option<Attached>,
    progress: Progress,
    status: String,
    search: Search,
    hits: Option<SearchResult>,
    direction: Direction,
    address: String,
    references: Option<(Direction, u64, ReferencePage)>,
    show_references: bool,
}

impl State {
    pub(super) fn bypass(&mut self, address: u64) {
        if let Some(saved) = &mut self.attached
            && let Some(n) = saved.index.ordinal(address)
        {
            saved.bypass[n / 64] |= 1 << (n % 64);
        }
    }

    fn detach(&mut self) {
        self.attached = None;
        self.hits = None;
        self.references = None;
        self.progress = Progress::default();
    }
}

enum Output {
    Attached(Arc<ProjectIndex>),
    Searched(SearchResult),
    References(Direction, u64, ReferencePage),
}

struct Task {
    scope: Scope,
    token: CancellationToken,
    progress: Arc<Mutex<Progress>>,
    handle: JoinHandle<Result<Output, String>>,
}

#[derive(Default)]
pub(super) struct Tasks {
    task: Option<Task>,
    navigation: Option<navigation::Read>,
}

impl Tasks {
    pub(super) fn busy(&self) -> bool {
        self.task.is_some()
    }

    pub(super) fn cancel(&mut self) {
        if let Some(task) = &self.task {
            task.token.cancel();
        }
        if let Some(nav) = &mut self.navigation {
            nav.retired = true;
        }
    }

    pub(super) fn shutdown(&mut self) {
        self.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.handle.join();
        }
        if let Some(nav) = self.navigation.take() {
            nav.finish();
        }
    }
}

impl Drop for Tasks {
    fn drop(&mut self) {
        self.cancel();
    }
}

fn update(progress: &Mutex<Progress>, value: Progress) {
    if let Ok(mut guard) = progress.lock() {
        *guard = value;
    }
}

impl DesktopApp {
    pub(super) fn current_index_job(&self) -> Option<&CancellationToken> {
        self.index_tasks
            .task
            .as_ref()
            .filter(|t| t.scope.tab == self.active_program_id() && !t.token.is_cancelled())
            .map(|t| &t.token)
    }

    pub(super) fn cancel_project_index(&mut self) {
        if self
            .index_tasks
            .task
            .as_ref()
            .is_some_and(|task| task.scope.tab == self.active_program_id())
        {
            self.project_index.status =
                "Index job cancelled. Completed pages are available.".into();
        }
        self.index_tasks.cancel();
    }

    pub(super) fn reset_project_index(&mut self) {
        self.index_tasks.cancel();
        self.project_index = Default::default();
    }

    fn index_key(&self) -> Option<Key> {
        let info = self.info.as_ref()?;
        // Sections are immutable for this generation. Hash them on explicit
        // attachment, never on idle draws or each subsequent navigation.
        let layout = self
            .project_index
            .layout
            .get_or_init(|| layout_digest(info))
            .as_ref()
            .ok()?;
        Key::capture(
            &self.results,
            &self.types,
            self.use_debug_info,
            &self.debug_skip,
            self.project_index.mode,
            *layout,
            info.functions_truncated,
        )
    }

    fn index_task(
        &mut self,
        status: &str,
        context: &egui::Context,
        work: impl FnOnce(CancellationToken, Arc<Mutex<Progress>>) -> Result<Output, String>
        + Send
        + 'static,
    ) {
        let Some(scope) = Scope::capture(self) else {
            self.project_index.status = "Wait for the project to finish opening".into();
            return;
        };
        if self.index_tasks.busy() {
            return;
        }
        let progress = Arc::new(Mutex::new(self.project_index.progress));
        let token = CancellationToken::default();
        let cancel = token.clone();
        let meter = progress.clone();
        let ui = context.clone();
        match Builder::new()
            .name("project-index".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                let result = work(cancel, meter);
                ui.request_repaint();
                result
            }) {
            Ok(handle) => {
                self.project_index.status = status.into();
                self.index_tasks.task = Some(Task {
                    scope,
                    handle,
                    token,
                    progress,
                });
                context.request_repaint();
            }
            Err(error) => self.project_index.status = error.to_string(),
        }
    }

    fn start_project_index(&mut self, build: bool, context: &egui::Context) -> Result<(), String> {
        if self.index_tasks.busy()
            || self.navigation_commands_blocked()
            || self.signature_replay.is_some()
        {
            return Err("Finish the current operation before indexing".into());
        }
        let project = self
            .project_path
            .clone()
            .ok_or("Save a project before indexing")?;
        if self.saved_revision != self.revision {
            return Err("Save edits to the project before indexing".into());
        }
        let key = self
            .index_key()
            .ok_or("Wait for function analysis to settle")?;
        let mode = self.project_index.mode;
        let info = self.info.as_ref().ok_or("Open a project before indexing")?;
        if crate::packing::has_upx_warning(info) {
            return Err(crate::packing::UPX_ANALYSIS_ERROR.into());
        }
        let protection = self.binary_protection.clone().ok_or("No verified binary")?;
        protection.ensure_bound(&info.sha256)?;
        let total = info.functions.len();
        let length = info.file_len;
        self.project_index.detach();
        self.project_index.progress.total = total;
        if build {
            let external = (!self.project_index.embedded).then(|| protection.path().to_owned());
            let debug_info = self.debug_path.clone();
            let mut capture = self.other_tab_guards();
            capture.binary(Some(&protection), Some(info));
            capture.path(self.project_path.as_ref());
            capture.path(self.session_path.as_ref());
            self.index_task(
                "Building or resuming saved analysis…",
                context,
                move |token, meter| {
                    let guards = capture.resolve()?;
                    crate::project::index::verify_snapshot(&protection, length, &token)?;
                    let options = Options {
                        cancellation: token,
                        debug_info,
                        ..Default::default()
                    };
                    let executable = worker_executable().map_err(|e| e.to_string())?;
                    let analyzer =
                        Analyzer::index_session(&project, external, &executable, options)?;
                    analyzer.verify_index_source(&protection)?;
                    let index = analyzer
                        .build_index(&project, mode, Some(&key), &guards, |p| update(&meter, p))?;
                    Ok(Output::Attached(Arc::new(index)))
                },
            );
        } else {
            let snapshot = Projection::capture(
                key,
                mode,
                info,
                &self.definitions,
                &self.manual_code,
                self.session
                    .as_ref()
                    .is_some_and(|s| !s.signatures.is_empty()),
            )?;
            self.index_task(
                "Reading saved references…",
                context,
                move |token, meter| {
                    crate::project::index::verify_snapshot(&protection, length, &token)?;
                    let index = ProjectIndex::open(
                        &project,
                        #[cfg(all(windows, target_arch = "x86_64"))]
                        &worker_executable().map_err(|e| e.to_string())?,
                        snapshot.prepare()?,
                        false,
                        &token,
                        |p| update(&meter, p),
                    )?;
                    if index.progress().committed == 0 {
                        return Err("No saved pages match this project and mode".into());
                    }
                    Ok(Output::Attached(Arc::new(index)))
                },
            );
        }
        Ok(())
    }

    fn start_index_search(&mut self, context: &egui::Context) {
        let Some(saved) = &self.project_index.attached else {
            return;
        };
        let index = saved.index.clone();
        let query = self.project_index.search.clone();
        self.project_index.hits = None;
        self.index_task(
            "Searching indexed functions…",
            context,
            move |token, meter| {
                let total = index.progress().committed;
                update(
                    &meter,
                    Progress {
                        total,
                        ..Default::default()
                    },
                );
                let hits = index.search(&query, &token, |checked| {
                    update(
                        &meter,
                        Progress {
                            total,
                            committed: checked,
                            ..Default::default()
                        },
                    )
                })?;
                Ok(Output::Searched(hits))
            },
        );
    }

    fn start_index_references(
        &mut self,
        address: u64,
        after: Option<Reference>,
        context: &egui::Context,
    ) {
        let Some(saved) = &self.project_index.attached else {
            return;
        };
        let index = saved.index.clone();
        let direction = self.project_index.direction;
        self.project_index.references = None;
        self.index_task("Reading indexed references…", context, move |_, _| {
            Ok(Output::References(
                direction,
                address,
                index.references(direction, address, after)?,
            ))
        });
    }

    pub(super) fn poll_project_index(&mut self, context: &egui::Context) {
        self.poll_index_navigation(context);
        if self
            .project_index
            .attached
            .as_ref()
            .is_some_and(|saved| !saved.scope.current(self))
        {
            self.project_index.detach();
            self.project_index.status =
                "Project changed. Reopen the matching index or build again.".into();
        }
        let Some(task) = &self.index_tasks.task else {
            return;
        };
        if !task.scope.current(self) {
            if self.active_program_id() == task.scope.tab
                && self.generation == task.scope.generation
            {
                self.project_index.status = "Project changed. Index job cancelled.".into();
            }
            task.token.cancel();
        }
        if !task.handle.is_finished() {
            context.request_repaint_after(Duration::from_millis(80));
            return;
        }
        let task = self.index_tasks.task.take().expect("finished index job");
        let result = task
            .handle
            .join()
            .unwrap_or_else(|_| Err("Project index job failed".into()));
        if !task.scope.current(self) {
            return;
        }
        let key = self.index_key();
        let state = &mut self.project_index;
        if state.attached.is_none()
            && let Ok(progress) = task.progress.lock()
        {
            state.progress = *progress;
        }
        if task.token.is_cancelled() {
            state.status = "Cancelled. Completed pages can be reopened or resumed.".into();
            return;
        }
        match result {
            Ok(Output::Attached(index)) if Some(index.key()) == key.as_ref() => {
                let state = &mut self.project_index;
                state.progress = index.progress();
                state.status = format!("Opened {} saved functions", state.progress.committed);
                state.attached = Some(Attached {
                    scope: task.scope,
                    index,
                    bypass: vec![0; state.progress.committed.div_ceil(64)].into_boxed_slice(),
                });
            }
            Ok(Output::Attached(_)) => self.project_index.status = "Index context changed".into(),
            Ok(Output::Searched(result)) => {
                state.status = format!(
                    "{} matching lines in {} checked functions{}",
                    result.hits.len(),
                    result.checked,
                    if result.truncated {
                        " (result limit reached)"
                    } else {
                        ""
                    }
                );
                state.hits = Some(result);
            }
            Ok(Output::References(direction, address, page)) => {
                state.status = format!("{} references on this page", page.rows.len());
                state.references = Some((direction, address, page));
            }
            Err(error) => state.status = error,
        }
    }
}
