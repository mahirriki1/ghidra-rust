//! One Win32 debug event loop per session. The creating thread also owns
//! every WaitForDebugEvent/ContinueDebugEvent and DbgHelp operation.
use super::*;
use std::{
    collections::BTreeMap,
    fs::File,
    os::windows::{
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    process::{Child, Stdio},
    ptr::null_mut,
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::*,
    System::{Diagnostics::Debug::*, SystemInformation::IMAGE_FILE_MACHINE_AMD64, Threading::*},
};
mod inspect;
pub use inspect::RuntimePc;
type Result<T> = io::Result<T>;
fn ok(value: i32) -> Result<()> {
    if value == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

// DbgHelp has process-wide, non-reentrant state.
static SESSION: Mutex<()> = Mutex::new(());
#[derive(Clone)]
pub(super) struct Plan {
    stamp: ImageStamp,
    points: Vec<(u64, bool, Option<BreakRule>)>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
struct ImageStamp {
    identity: crate::model::FileIdentity,
    size: u64,
    modified: std::time::SystemTime,
}
impl ImageStamp {
    fn read(file: &File) -> Result<Self> {
        let metadata = file.metadata()?;
        Ok(Self {
            identity: crate::windows::file_identity(file)?,
            size: metadata.len(),
            modified: metadata.modified()?,
        })
    }
}
enum Process {
    Launched(Child),
    Attached(OwnedHandle),
}
impl Process {
    fn handle(&self) -> HANDLE {
        match self {
            Self::Launched(c) => c.as_raw_handle(),
            Self::Attached(p) => p.as_raw_handle(),
        }
    }
}
struct Debugger {
    process: Process,
    pid: u32,
    threads: BTreeMap<u32, HANDLE>,
    modules: BTreeMap<u64, inspect::Module>,
    main: u64,
    symbols: bool,
    patches: BTreeMap<u64, u8>,
    points: Vec<Breakpoint>,
    temporary: Option<u64>,
    stepping: Option<(u32, bool)>,
    frozen: Vec<u32>,
    selected: u32,
    frame: u32,
    listing: Option<u64>,
    memory: Option<u64>,
    stop: u64,
    tools: Tools,
    last: Option<Arc<StopView>>,
    finished: bool,
    pending: Option<DEBUG_EVENT>,
    disposition: NTSTATUS,
}
fn native(handle: HANDLE) -> Result<()> {
    let (mut guest, mut host) = (0, 0);
    // SAFETY: handle is live with query access, both output words are writable.
    ok(unsafe { IsWow64Process2(handle, &mut guest, &mut host) })?;
    if guest != 0 || host != IMAGE_FILE_MACHINE_AMD64 {
        return Err(io::Error::other(
            "Only native Windows x64 processes are supported",
        ));
    }
    Ok(())
}
impl Debugger {
    fn start(target: Target) -> Result<Self> {
        let (process, pid) = match target {
            Target::Launch {
                program,
                arguments,
                directory,
                environment,
            } => {
                crate::windows::validate_local_path(&program)?;
                if !program
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
                {
                    return Err(io::Error::other("Select a native x64 .exe file"));
                }
                let mut cmd = std::process::Command::new(program);
                cmd.args(arguments)
                    .creation_flags(DEBUG_ONLY_THIS_PROCESS)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                if let Some(dir) = directory {
                    crate::windows::validate_local_path(&dir)?;
                    cmd.current_dir(dir);
                }
                for entry in environment {
                    let (k, v) = entry.split_once('=').unwrap();
                    cmd.env(k, v);
                }
                let child = cmd.spawn()?;
                let pid = child.id();
                (Process::Launched(child), pid)
            }
            Target::Attach(pid) => {
                // SAFETY: OpenProcess returns an owned handle or null. Keep it
                // open from architecture validation through detach to pin the PID.
                let h = unsafe {
                    OpenProcess(
                        PROCESS_QUERY_INFORMATION
                            | PROCESS_VM_READ
                            | PROCESS_VM_OPERATION
                            | PROCESS_VM_WRITE
                            | PROCESS_CREATE_THREAD,
                        0,
                        pid,
                    )
                };
                if h.is_null() {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: unique ownership of the successful OpenProcess result.
                let process = Process::Attached(unsafe { OwnedHandle::from_raw_handle(h) });
                native(h)?;
                // SAFETY: PID belongs to the validated process. No privilege changes.
                ok(unsafe { DebugActiveProcess(pid) })?;
                // SAFETY: this thread just established the debug connection.
                if let Err(e) = ok(unsafe { DebugSetProcessKillOnExit(0) }) {
                    // SAFETY: undo only our own attachment.
                    unsafe { DebugActiveProcessStop(pid) };
                    return Err(e);
                }
                (process, pid)
            }
        };
        let d = Self {
            process,
            pid,
            threads: Default::default(),
            modules: Default::default(),
            main: 0,
            symbols: false,
            patches: Default::default(),
            points: vec![],
            temporary: None,
            stepping: None,
            frozen: vec![],
            selected: 0,
            frame: 0,
            listing: None,
            memory: None,
            stop: 0,
            tools: Tools::default(),
            last: None,
            finished: false,
            pending: None,
            disposition: DBG_CONTINUE,
        };
        native(d.handle())?;
        Ok(d)
    }
    fn handle(&self) -> HANDLE {
        self.process.handle()
    }
    fn thread(&self, id: u32) -> Result<HANDLE> {
        self.threads
            .get(&id)
            .copied()
            .ok_or_else(|| io::Error::other("Thread unavailable"))
    }
    fn context(&self, id: u32) -> Result<Aligned> {
        let mut c = Aligned(CONTEXT {
            ContextFlags: CONTEXT_FULL_AMD64,
            ..Default::default()
        });
        // SAFETY: debug event suspends live threads. CONTEXT is aligned and initialized.
        ok(unsafe { GetThreadContext(self.thread(id)?, &mut c.0) })?;
        Ok(c)
    }
    fn set_control(&self, id: u32, mut c: Aligned) -> Result<()> {
        c.0.ContextFlags = CONTEXT_CONTROL_AMD64;
        // SAFETY: only control fields on the suspended originating thread are changed.
        ok(unsafe { SetThreadContext(self.thread(id)?, &c.0) })
    }
    fn resume_event(&mut self) -> Result<()> {
        if let Some(e) = self.pending {
            // SAFETY: these IDs are from the outstanding event on this thread.
            ok(unsafe { ContinueDebugEvent(self.pid, e.dwThreadId, self.disposition) })?;
            self.pending = None;
        }
        Ok(())
    }
    fn unfreeze(&mut self) {
        for id in self.frozen.drain(..) {
            if let Some(h) = self.threads.get(&id) {
                // SAFETY: balance one successful SuspendThread on a still-live thread.
                unsafe { ResumeThread(*h) };
            }
        }
    }
    fn finish_step(&mut self) -> Result<()> {
        self.unfreeze();
        if let Some((tid, _)) = self.stepping.take()
            && self.threads.contains_key(&tid)
        {
            let mut c = self.context(tid)?;
            c.0.EFlags &= !0x100;
            self.set_control(tid, c)?;
        }
        Ok(())
    }
    fn close(&mut self) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        match &mut self.process {
            Process::Launched(child) => {
                child.kill()?;
                self.resume_event()?;
            }
            Process::Attached(_) => {
                self.finish_step()?;
                self.restore()?;
                self.resume_event()?;
                // SAFETY: called by the attaching thread after removing our changes.
                ok(unsafe { DebugActiveProcessStop(self.pid) })?;
            }
        }
        self.finished = true;
        Ok(())
    }
    // A skipped, unmatched or log-only hit resumes internally. An explicit
    // step destination at the same address still takes precedence.
    fn breakpoint_message(
        &mut self,
        pc: u64,
        c: &CONTEXT,
        shared: &Shared,
    ) -> Result<Option<String>> {
        let temporary = self.temporary == Some(pc);
        let Some(index) = self
            .points
            .iter()
            .position(|p| p.enabled && p.address == Some(pc))
        else {
            return Ok(Some("Step complete".into()));
        };
        let point = &mut self.points[index];
        // Like GDB, only a matching condition consumes a skipped hit.
        if let Some((name, value)) = point.rule.as_ref().and_then(|r| r.condition.as_ref())
            && inspect::register(c, name)? != *value
        {
            return Ok(temporary.then(|| "Step complete".into()));
        }
        point.hits = point.hits.saturating_add(1);
        let id = point.id;
        if let Some(rule) = &point.rule {
            if point.hits <= u64::from(rule.ignore) {
                return Ok(temporary.then(|| "Step complete".into()));
            }
            let log = rule.log;
            if rule.once {
                self.points.remove(index);
                // A log-only point may never publish another stop before exit.
                if matches!(self.process, Process::Launched(_)) {
                    *shared.restart.lock().unwrap() = self.plan();
                }
            }
            if log {
                shared.output(format!("Logpoint #{id} · RIP {pc:#x}\n").as_bytes());
                return Ok(temporary.then(|| "Step complete".into()));
            }
        }
        Ok(Some(format!("Breakpoint #{id}")))
    }
    fn try_run(&mut self, cmd: Command) -> Result<Option<io::Error>> {
        self.tools.preview = None;
        if let Err(e) = self.run_command(cmd) {
            self.finish_step()?;
            self.restore()?;
            self.temporary = None;
            return Ok(Some(e));
        }
        Ok(None)
    }
    fn run_command(&mut self, cmd: Command) -> Result<()> {
        let tid = self.selected;
        let mut c = self.context(tid)?;
        let pc = c.0.Rip;
        let single = match cmd {
            Command::RunTo(address) => {
                if address == pc {
                    return Err(io::Error::other("Already at the selected instruction"));
                }
                self.check_location(address)?;
                self.temporary = Some(address);
                false
            }
            Command::Step => true,
            Command::Next => {
                if let Some(next) = self.call_return(pc) {
                    self.temporary = Some(next);
                    false
                } else {
                    true
                }
            }
            Command::Finish => {
                let ret = self
                    .frames(tid, &c)
                    .get(1)
                    .and_then(|f| f.address)
                    .ok_or_else(|| io::Error::other("No caller frame"))?;
                self.temporary = Some(ret);
                false
            }
            _ => false,
        };
        // Execute the replaced instruction exactly once before reinserting
        // INT3. Other threads must not slip past the disarmed breakpoint.
        let skip = self
            .points
            .iter()
            .any(|b| b.enabled && b.address == Some(pc));
        if single || skip {
            if c.0.EFlags & 0x100 != 0 {
                return Err(io::Error::other("Thread already has trap flag set"));
            }
            for (&id, &h) in &self.threads {
                if id != tid {
                    // SAFETY: event-owned thread handles are valid until thread exit.
                    if unsafe { SuspendThread(h) } == u32::MAX {
                        return Err(io::Error::last_os_error());
                    }
                    self.frozen.push(id);
                }
            }
            c.0.EFlags |= 0x100;
            self.set_control(tid, c)?;
            self.stepping = Some((tid, single));
        } else {
            self.arm()?
        }
        self.resume_event()
    }
}
#[repr(align(16))]
struct Aligned(CONTEXT);
impl Drop for Debugger {
    fn drop(&mut self) {
        let _ = self.close();
        if self.symbols {
            // SAFETY: paired with successful SymInitialize under SESSION.
            unsafe { SymCleanup(self.handle()) };
        }
    }
}

pub(super) fn run(
    target: Target,
    rx: Receiver<(u64, Command)>,
    shared: Shared,
    plan: Option<Plan>,
) -> Result<String> {
    let _guard = SESSION
        .try_lock()
        .map_err(|_| io::Error::other("Windows debugger busy"))?;
    let attached = matches!(target, Target::Attach(_));
    if let (Some(plan), Target::Launch { program, .. }) = (&plan, &target)
        && ImageStamp::read(&crate::windows::open_for_identity(program)?)? != plan.stamp
    {
        return Err(io::Error::other("Executable changed since launch"));
    }
    shared.check_active()?;
    let mut d = Debugger::start(target)?;
    let mut recorder = Recorder::default();
    let mut initial = true;
    let mut interrupt = false;
    let mut detach = false;
    let mut entry = None;
    loop {
        if shared.cancelled.load(Ordering::Acquire) {
            if !attached || d.pending.is_some() {
                d.close()?;
                return Ok("Closed".into());
            }
            detach = true;
        }
        if d.pending.is_some() {
            let (revision, cmd) = match rx.recv_timeout(Duration::from_millis(40)) {
                Ok(c) => c,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(_) => {
                    d.close()?;
                    return Ok("Closed".into());
                }
            };
            if revision != shared.state.lock().unwrap().revision {
                continue;
            }
            recorder.command(&cmd);
            match cmd {
                Command::Detach | Command::Terminate => {
                    d.close()?;
                    return Ok(if attached { "Detached" } else { "Terminated" }.into());
                }
                Command::Inspect(action) => {
                    let message = shared.state.lock().unwrap().message.clone();
                    let error = d.inspect(action).err();
                    d.publish(&shared, message, error, None)?;
                }
                Command::StartRecording(_) | Command::StopRecording => {
                    d.tools.preview = None;
                    recorder.control(&mut d, &shared, cmd);
                }
                _ => {
                    if d.disposition != DBG_CONTINUE {
                        recorder.interrupt();
                    }
                    if let Some(e) = d.try_run(cmd)? {
                        recorder.interrupt();
                        d.publish(&shared, "Paused".into(), Some(e), None)?;
                        continue;
                    }
                    shared.publish(Status::Running, Some(d.pid), "Running".into(), None);
                }
            }
            continue;
        }
        if let Ok((revision, cmd)) = rx.try_recv()
            && revision == shared.state.lock().unwrap().revision
        {
            recorder.interrupt();
            match cmd {
                Command::Terminate => {
                    d.close()?;
                    return Ok("Terminated".into());
                }
                Command::Detach => {
                    detach = true;
                    interrupt = true
                }
                Command::Pause => interrupt = true,
                _ => continue,
            }
            // SAFETY: process handle belongs to the current debug session.
            ok(unsafe { DebugBreakProcess(d.handle()) })?;
        } else if detach && !interrupt {
            interrupt = true;
            // SAFETY: request a stop before restoring breakpoints on shutdown.
            ok(unsafe { DebugBreakProcess(d.handle()) })?;
        }
        let mut e = DEBUG_EVENT::default();
        // SAFETY: e is writable and this is the only debug event consumer.
        if unsafe { WaitForDebugEventEx(&mut e, 40) } == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_SEM_TIMEOUT as i32) {
                continue;
            }
            return Err(err);
        }
        d.pending = Some(e);
        d.disposition = DBG_CONTINUE;
        let tid = e.dwThreadId;
        // SAFETY: each union member is read only for its matching event.
        // Windows retains the process/thread handles until their exit events.
        unsafe {
            match e.dwDebugEventCode {
                CREATE_PROCESS_DEBUG_EVENT => {
                    let p = e.u.CreateProcessInfo;
                    d.main = p.lpBaseOfImage as u64;
                    d.threads.insert(tid, p.hThread);
                    d.load(d.main, p.hFile)?;
                    if !attached {
                        entry = d.modules[&d.main].entry;
                        if entry.is_none() {
                            return Err(io::Error::other("No x64 PE entry point"));
                        }
                    }
                    if let Some(plan) = &plan {
                        if d.modules[&d.main].stamp != Some(plan.stamp) {
                            return Err(io::Error::other("Executable changed since launch"));
                        }
                        for (rva, enabled, rule) in &plan.points {
                            let pc = d
                                .main
                                .checked_add(*rva)
                                .ok_or_else(|| io::Error::other("Invalid breakpoint RVA"))?;
                            d.add(pc, format!("{pc:#x}"), *enabled, rule.clone())?;
                        }
                    }
                }
                CREATE_THREAD_DEBUG_EVENT => {
                    if d.threads.len() >= 4096 {
                        return Err(io::Error::other("Thread limit reached"));
                    }
                    d.threads.insert(tid, e.u.CreateThread.hThread);
                }
                EXIT_THREAD_DEBUG_EVENT => {
                    d.threads.remove(&tid);
                    if d.stepping.is_some_and(|s| s.0 == tid) {
                        recorder.interrupt();
                        d.finish_step()?;
                        d.arm()?;
                    }
                }
                LOAD_DLL_DEBUG_EVENT => {
                    let m = e.u.LoadDll;
                    d.load(m.lpBaseOfDll as u64, m.hFile)?;
                }
                UNLOAD_DLL_DEBUG_EVENT => d.unload(e.u.UnloadDll.lpBaseOfDll as u64),
                OUTPUT_DEBUG_STRING_EVENT => d.debug_string(e.u.DebugString, &shared),
                EXIT_PROCESS_DEBUG_EVENT => {
                    d.finished = true;
                    d.resume_event()?;
                    // Windows completes process teardown after ContinueDebugEvent.
                    // Wait before advertising exit and allowing a relaunch.
                    // SAFETY: Child owns an independent, synchronizable process
                    // handle that remains live after the event handles close.
                    if let Process::Launched(child) = &d.process {
                        match WaitForSingleObject(child.as_raw_handle(), 5_000) {
                            WAIT_OBJECT_0 => {}
                            WAIT_TIMEOUT => {
                                return Err(io::Error::new(
                                    io::ErrorKind::TimedOut,
                                    "Timed out waiting for Windows to finish process exit",
                                ));
                            }
                            _ => return Err(io::Error::last_os_error()),
                        }
                    }
                    return Ok(format!("Exited with status {}", e.u.ExitProcess.dwExitCode));
                }
                EXCEPTION_DEBUG_EVENT => {
                    let ex = e.u.Exception;
                    let code = ex.ExceptionRecord.ExceptionCode;
                    let pc = ex.ExceptionRecord.ExceptionAddress as u64;
                    let ours = code == EXCEPTION_BREAKPOINT && d.patches.contains_key(&pc);
                    let step =
                        code == EXCEPTION_SINGLE_STEP && d.stepping.is_some_and(|s| s.0 == tid);
                    let first = initial && code == EXCEPTION_BREAKPOINT && !ours;
                    if first {
                        initial = false;
                        d.init_symbols();
                        if let Some(address) = entry {
                            d.temporary = Some(address);
                            d.arm()?;
                            d.resume_event()?;
                            continue;
                        }
                    }
                    let hide = step && d.stepping.is_some_and(|s| !s.1);
                    d.finish_step()?;
                    d.restore()?;
                    if hide {
                        recorder.interrupt();
                        d.arm()?;
                        d.resume_event()?;
                        continue;
                    }
                    let mut error = None;
                    let message = if ours {
                        let mut c = d.context(tid)?;
                        c.0.Rip = pc;
                        let reason = if entry == Some(pc) {
                            Some("Program entry".into())
                        } else {
                            d.breakpoint_message(pc, &c.0, &shared)?
                        };
                        d.set_control(tid, c)?;
                        if let Some(message) = reason {
                            message
                        } else {
                            recorder.interrupt();
                            d.selected = tid;
                            if !detach {
                                error = d.try_run(Command::Resume)?;
                                if error.is_none() {
                                    continue;
                                }
                            }
                            "Paused".into()
                        }
                    } else if first {
                        "Attached".into()
                    } else if step {
                        "Single step".into()
                    } else if interrupt && code == EXCEPTION_BREAKPOINT {
                        "Paused".into()
                    } else {
                        d.disposition = DBG_EXCEPTION_NOT_HANDLED;
                        format!(
                            "{} chance exception {code:#010x} · continue to pass to target",
                            if ex.dwFirstChance != 0 {
                                "First"
                            } else {
                                "Second"
                            }
                        )
                    };
                    interrupt = false;
                    if detach {
                        d.close()?;
                        return Ok("Detached".into());
                    }
                    entry = None;
                    d.temporary = None;
                    d.selected = tid;
                    d.frame = 0;
                    d.listing = None;
                    d.tools.preview = None;
                    let (regions, truncated) = d.regions();
                    d.tools.regions = regions.into();
                    d.tools.regions_truncated = truncated;
                    d.stop += 1;
                    d.publish(&shared, message, error, Some((&mut recorder, step)))?;
                    continue;
                }
                _ => {}
            }
        }
        d.resume_event()?;
    }
}
