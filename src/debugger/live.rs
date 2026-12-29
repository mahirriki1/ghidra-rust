//! Shared debugger protocol and bounded session lifecycle.
use super::{X64Registers, trace::TraceConfig};
mod capture;
use capture::Recorder;
pub use capture::Recording;
#[path = "tools.rs"]
mod tools;
pub(crate) use tools::REGS;
use tools::{Access, bad};
pub use tools::{Change, Edit, Region, Tools};
#[cfg(target_os = "linux")]
#[path = "linux/mod.rs"]
mod backend;
#[cfg(windows)]
#[path = "windows/mod.rs"]
mod backend;
use backend::Plan;
pub use backend::RuntimePc;
pub const PAGE: usize = 256;
const MAX_BREAKPOINTS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Inspect {
    Watch(String),
    Unwatch(usize),
    Preview(Edit),
    Apply,
    Cancel,
    Advanced {
        address: u64,
        kind: BreakKind,
        condition: Option<(String, u64)>,
        ignore: u32,
        once: bool,
        log: bool,
    },
    Thread(u32),
    Frame(u32),
    Memory(Option<u64>),
    Listing(u64),
    BreakAt(u64),
    BreakSymbol(String),
    Enable(u32, bool),
    Remove(u32),
}

#[derive(Debug, Clone)]
pub struct Register {
    pub name: String,
    pub value: String,
    pub changed: bool,
}
#[derive(Debug, Clone)]
pub struct Frame {
    pub level: u32,
    pub address: Option<u64>,
    pub function: String,
    pub module: String,
}
#[derive(Debug, Clone)]
pub struct Thread {
    pub id: u32,
    pub name: String,
    pub function: String,
}
#[derive(Debug, Clone)]
pub struct Instruction {
    pub bytes: Vec<u8>,
    pub function_delta: Option<u64>,
    pub address: u64,
    pub text: String,
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BreakRule {
    pub kind: BreakKind,
    pub condition: Option<(String, u64)>,
    pub ignore: u32,
    pub once: bool,
    pub log: bool,
}

#[derive(Debug, Clone)]
pub struct Breakpoint {
    pub rule: Option<BreakRule>,
    pub id: u32,
    pub location: String,
    pub address: Option<u64>,
    pub enabled: bool,
    pub hits: u64,
    pub pending: bool,
}
#[derive(Debug, Clone)]
pub struct Memory {
    pub address: u64,
    pub follow_stack: bool,
    pub bytes: [Option<u8>; PAGE],
    pub changed: [bool; PAGE],
}
#[derive(Default, Debug, Clone)]
pub struct StopView {
    pub tools: Tools,
    pub runtime: Option<Arc<RuntimePc>>,
    pub listing_runtime: Option<Arc<RuntimePc>>,
    pub stop_number: u64,
    pub thread: u32,
    pub frame: u32,
    pub registers: Vec<Register>,
    pub threads: Vec<Thread>,
    #[cfg(windows)]
    pub modules: Vec<(u64, String)>,
    #[cfg(windows)]
    pub module_entries: std::collections::BTreeMap<u64, u64>,
    pub frames: Vec<Frame>,
    pub listing: Vec<Instruction>,
    pub breakpoints: Vec<Breakpoint>,
    pub memory: Option<Memory>,
    pub warnings: Vec<String>,
}

fn valid_symbol(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        && !name.as_bytes()[0].is_ascii_digit()
}

use std::{
    collections::VecDeque,
    io,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender},
    },
    thread,
};

#[derive(Debug, Clone)]
pub enum Target {
    Launch {
        program: PathBuf,
        arguments: Vec<String>,
        directory: Option<PathBuf>,
        environment: Vec<String>,
    },
    Attach(u32),
}

impl Target {
    fn validate(&self) -> io::Result<()> {
        match self {
            Self::Attach(pid)
                if *pid <= 1 || *pid > i32::MAX as u32 || *pid == std::process::id() =>
            {
                return Err(io::Error::other("Choose another user process PID"));
            }
            Self::Launch {
                program,
                arguments,
                directory,
                environment,
            } => {
                if !program.is_absolute() || directory.as_ref().is_some_and(|p| !p.is_absolute()) {
                    return Err(io::Error::other("Use absolute paths"));
                }
                if arguments.len() + environment.len() > 256
                    || arguments
                        .iter()
                        .chain(environment)
                        .any(|s| s.len() > 2048 || s.contains(['\r', '\n', '\0']))
                {
                    return Err(io::Error::other(
                        "Use up to 256 single-line entries of at most 2048 bytes each",
                    ));
                }
                for entry in environment {
                    let Some((key, _)) = entry.split_once('=') else {
                        return Err(io::Error::other("Expected NAME=value"));
                    };
                    if key.is_empty()
                        || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        || key.as_bytes()[0].is_ascii_digit()
                    {
                        return Err(io::Error::other("Invalid environment variable name"));
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Inspect(Inspect),
    StartRecording(TraceConfig),
    StopRecording,
    RunTo(u64),
    Resume,
    Pause,
    Step,
    Next,
    Finish,
    Detach,
    Terminate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Starting,
    Running,
    Paused(X64Registers),
    Ended,
}

#[derive(Debug, Clone)]
pub struct Snapshot {
    pub status: Status,
    pub pid: Option<u32>,
    pub attached: bool,
    pub message: String,
    pub pending: bool,
    pub view: Option<Arc<StopView>>,
    pub(crate) revision: u64,
}
impl Snapshot {
    pub fn allows(&self, cmd: &Command) -> bool {
        !self.pending
            && match cmd {
                Command::Pause => self.status == Status::Running,
                Command::StartRecording(_) => {
                    matches!(self.status, Status::Paused(_))
                        && self
                            .view
                            .as_ref()
                            .is_some_and(|v| v.frame == 0 && v.thread != 0)
                }
                Command::Inspect(_)
                | Command::StopRecording
                | Command::RunTo(_)
                | Command::Resume
                | Command::Step
                | Command::Next
                | Command::Finish => {
                    matches!(self.status, Status::Paused(_))
                }
                Command::Terminate | Command::Detach => {
                    matches!(self.status, Status::Paused(_) | Status::Running)
                        && self.attached == (*cmd == Command::Detach)
                }
            }
    }
}

type StateListener = Arc<dyn Fn() + Send + Sync>;

#[derive(Clone)]
struct Shared {
    restart: Arc<Mutex<Option<Plan>>>,
    cancelled: Arc<AtomicBool>,
    state: Arc<Mutex<Snapshot>>,
    recording: Arc<Mutex<Recording>>,
    console: Arc<Mutex<VecDeque<u8>>>,
    on_state: Option<StateListener>,
}
impl Shared {
    fn new(attached: bool, on_state: Option<StateListener>) -> Self {
        Self {
            restart: Default::default(),
            cancelled: Default::default(),
            recording: Default::default(),
            state: Arc::new(Mutex::new(Snapshot {
                status: Status::Starting,
                pid: None,
                attached,
                message: "Starting debugger…".into(),
                pending: true,
                revision: 0,
                view: None,
            })),
            console: Default::default(),
            on_state,
        }
    }

    fn check_active(&self) -> io::Result<()> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(io::Error::other("Session closed"));
        }
        Ok(())
    }
    fn publish(
        &self,
        status: Status,
        pid: Option<u32>,
        message: String,
        view: Option<Arc<StopView>>,
    ) {
        let mut state = self.state.lock().unwrap();
        state.revision += 1;
        state.status = status;
        state.view = view;
        state.pid = pid;
        state.message = message;
        state.pending = false;
        // An exit can be the last event while the inspector is collapsed.
        // Publish the complete snapshot before waking the desktop to read it.
        drop(state);
        if let Some(notify) = &self.on_state {
            notify();
        }
    }
    fn output(&self, bytes: &[u8]) {
        let mut console = self.console.lock().unwrap();
        let bytes = &bytes[bytes.len().saturating_sub(32768)..];
        let discard = (console.len() + bytes.len()).saturating_sub(32768);
        console.drain(..discard);
        console.extend(bytes);
    }
}

pub struct LiveSession {
    target: Target,
    supervisor: Option<thread::JoinHandle<()>>,
    tx: SyncSender<(u64, Command)>,
    shared: Shared,
}

impl Drop for LiveSession {
    fn drop(&mut self) {
        self.shared.cancelled.store(true, Ordering::Release);
    }
}

impl LiveSession {
    /// Stop the supervisor and wait for its cleanup. This blocks and must
    /// never be called during frame rendering.
    pub fn shutdown(&mut self) {
        self.shared.cancelled.store(true, Ordering::Release);
        if let Some(worker) = self.supervisor.take() {
            let _ = worker.join();
        }
    }
    pub fn start(target: Target) -> io::Result<Self> {
        Self::start_with(target, None, None)
    }

    pub(crate) fn start_notifying(
        target: Target,
        on_state: impl Fn() + Send + Sync + 'static,
    ) -> io::Result<Self> {
        Self::start_with(target, None, Some(Arc::new(on_state)))
    }

    pub fn can_relaunch(&self) -> bool {
        self.snapshot().status == Status::Ended && self.shared.restart.lock().unwrap().is_some()
    }

    pub fn relaunch(&self) -> io::Result<Self> {
        if !self.can_relaunch() {
            return Err(io::Error::other("Relaunch unavailable"));
        }
        Self::start_with(
            self.target.clone(),
            self.shared.restart.lock().unwrap().clone(),
            self.shared.on_state.clone(),
        )
    }

    fn start_with(
        target: Target,
        plan: Option<Plan>,
        on_state: Option<StateListener>,
    ) -> io::Result<Self> {
        target.validate()?;
        let shared = Shared::new(matches!(target, Target::Attach(_)), on_state);
        let (tx, rx) = mpsc::sync_channel(1);
        let worker = shared.clone();
        let launch = target.clone();
        let supervisor = thread::Builder::new()
            .name("debug-supervisor".into())
            .spawn(move || {
                let message = backend::run(launch, rx, worker.clone(), plan)
                    .unwrap_or_else(|e| format!("Debugger error: {e}"));
                worker.recording.lock().unwrap().finish();
                worker.publish(Status::Ended, None, message, None);
            })?;
        Ok(Self {
            target,
            tx,
            shared,
            supervisor: Some(supervisor),
        })
    }
    pub fn snapshot(&self) -> Snapshot {
        self.shared.state.lock().unwrap().clone()
    }
    /// A read-only snapshot of any recording, retained even after the process exits.
    pub fn recording(&self) -> Recording {
        self.shared.recording.lock().unwrap().clone()
    }
    pub fn output(&self) -> String {
        String::from_utf8_lossy(self.shared.console.lock().unwrap().make_contiguous()).into_owned()
    }
    pub fn request(&self, cmd: Command) -> io::Result<()> {
        self.request_at(self.snapshot().revision, cmd)
    }

    pub(crate) fn request_at(&self, revision: u64, cmd: Command) -> io::Result<()> {
        let mut state = self.shared.state.lock().unwrap();
        if revision != state.revision || !state.allows(&cmd) {
            return Err(io::Error::other("Debugger command unavailable"));
        }
        if let Command::StartRecording(config) = &cmd {
            config.validate().map_err(io::Error::other)?;
            if self.shared.recording.lock().unwrap().trace.is_some() {
                return Err(io::Error::other("This session already has a recording"));
            }
        }
        if cmd == Command::StopRecording && !self.shared.recording.lock().unwrap().active {
            return Err(io::Error::other("Recording is not active"));
        }
        self.tx
            .try_send((state.revision, cmd))
            .map_err(|_| io::Error::other("Debugger unavailable"))?;
        state.pending = true;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum BreakKind {
    #[default]
    Software,
    Hardware,
    Write,
    Read,
    Access,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_idle_listener_can_read_the_final_state_without_polling() {
        let mut shared = Shared::new(false, None);
        let state = shared.state.clone();
        let (tx, rx) = mpsc::channel();
        shared.on_state = Some(Arc::new(move || {
            let s = state
                .try_lock()
                .expect("notification held the snapshot lock");
            tx.send((s.status, s.pid, s.pending, s.message.clone()))
                .unwrap();
        }));
        thread::spawn(move || {
            shared.publish(Status::Running, Some(23), "Running".into(), None);
            shared.publish(Status::Ended, None, "Exited with status 0".into(), None);
        })
        .join()
        .unwrap();
        assert_eq!(
            rx.try_iter().collect::<Vec<_>>(),
            [
                (Status::Running, Some(23), false, "Running".into()),
                (Status::Ended, None, false, "Exited with status 0".into()),
            ]
        );
    }
}
