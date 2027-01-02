//! Creates workers already in their own resource and lifetime job.

use super::Handle;
use std::ffi::OsStr;
use std::ffi::OsString;
use std::io::{self, PipeReader, PipeWriter};
use std::marker::PhantomData;
use std::os::windows::{ffi::OsStrExt, io::AsRawHandle, process::ExitStatusExt};
use std::path::Path;
use std::process::ExitStatus;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::System::{JobObjects::*, Threading::*};

#[cfg(any(test, target_arch = "x86_64"))]
pub(crate) mod isolation;

pub(crate) struct WorkerProcess {
    process: Handle,
    job: Handle,
    id: u32,
    pub(crate) stdin: Option<PipeWriter>,
    pub(crate) stdout: Option<PipeReader>,
    pub(crate) stderr: Option<PipeReader>,
    #[cfg(worker_sla)]
    language: Option<crate::worker::LanguageLease>,
    #[cfg(any(test, target_arch = "x86_64"))]
    isolated: Option<isolation::analysis::Lease>,
}

impl WorkerProcess {
    #[cfg(any(test, not(target_arch = "x86_64")))]
    pub(crate) fn spawn<'a>(
        exe: &Path,
        arguments: impl IntoIterator<Item = &'a OsStr>,
    ) -> io::Result<Self> {
        Self::spawn_job(exe, arguments, false)
    }

    /// Explicitly trusted local analyzers use the resource job only. Never
    /// route analysis workers or untrusted binary parsing through this path.
    pub(crate) fn trusted_tool<'a>(
        exe: &Path,
        arguments: impl IntoIterator<Item = &'a OsStr>,
    ) -> io::Result<Self> {
        Self::spawn_job(exe, arguments, true)
    }

    fn spawn_job<'a>(
        exe: &Path,
        arguments: impl IntoIterator<Item = &'a OsStr>,
        tool: bool,
    ) -> io::Result<Self> {
        let exe = std::path::absolute(exe)?;
        let mut command = Vec::new();
        // Windows paths cannot contain a double quote. The executable token
        // (argv[0]) has its own, simpler quoting rules.
        command.push(u16::from(b'"'));
        for unit in exe.as_os_str().encode_wide() {
            if unit == 0 || unit == u16::from(b'"') {
                return Err(io::Error::other("Invalid analysis worker path"));
            }
            command.push(unit);
        }
        command.push(u16::from(b'"'));
        let application: Vec<_> = exe.as_os_str().encode_wide().chain([0]).collect();
        for argument in arguments {
            append_argument(&mut command, argument)?;
        }
        command.push(0);

        let job = worker_job()?;
        let (worker_input, stdin) = io::pipe()?;
        let (stdout, worker_output) = io::pipe()?;
        let (stderr, worker_error) = io::pipe()?;
        let worker_input = inherit(&worker_input)?;
        let worker_output = inherit(&worker_output)?;
        let worker_error = inherit(&worker_error)?;
        let handles = [
            worker_input.as_raw_handle(),
            worker_output.as_raw_handle(),
            worker_error.as_raw_handle(),
        ];
        let jobs = [job.as_raw_handle()];
        let mut attributes = Attributes::new(&handles, &jobs, 2)?;
        let startup = STARTUPINFOEXW {
            StartupInfo: STARTUPINFOW {
                cb: size_of::<STARTUPINFOEXW>() as u32,
                dwFlags: STARTF_USESTDHANDLES,
                hStdInput: handles[0],
                hStdOutput: handles[1],
                hStdError: handles[2],
                ..Default::default()
            },
            lpAttributeList: attributes.as_mut_ptr(),
        };
        let mut process = PROCESS_INFORMATION::default();
        #[cfg(worker_sla)]
        let language = if tool {
            None
        } else {
            crate::worker::LanguageLease::reserve()
        };
        let environment = worker_environment(
            tool,
            #[cfg(worker_sla)]
            language.as_ref(),
        );
        // SAFETY: application is NUL-terminated, command is writable and
        // NUL-terminated. The optional double-NUL-terminated UTF-16 block,
        // both attribute arrays and their handles live through the call.
        // Only the three listed pipe ends are inherited. The process is
        // in its configured job before it can run.
        if unsafe {
            CreateProcessW(
                application.as_ptr(),
                command.as_mut_ptr(),
                null(),
                null(),
                1,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                environment.as_ptr().cast(),
                null(),
                &startup.StartupInfo,
                &mut process,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let process_handle = Handle::new(process.hProcess);
        drop(Handle::new(process.hThread));
        Ok(Self {
            process: process_handle?,
            #[cfg(any(test, target_arch = "x86_64"))]
            isolated: None,
            job,
            id: process.dwProcessId,
            stdin: Some(stdin),
            stdout: Some(stdout),
            stderr: Some(stderr),
            #[cfg(worker_sla)]
            language,
        })
    }

    pub(crate) fn id(&self) -> u32 {
        self.id
    }

    #[cfg(all(test, target_arch = "x86_64"))]
    pub(crate) fn isolation_path(&self) -> std::path::PathBuf {
        self.isolated.as_ref().unwrap().path()
    }

    #[cfg(all(test, worker_sla))]
    pub(crate) fn language_path(&self) -> std::path::PathBuf {
        self.language.as_ref().unwrap().path()
    }

    pub(crate) fn kill(&mut self) -> io::Result<()> {
        // SAFETY: this live private job contains at most its one worker.
        if unsafe { TerminateJobObject(self.job.as_raw_handle(), 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(crate) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.wait_for_exit(0)
    }

    pub(crate) fn wait(&mut self) -> io::Result<ExitStatus> {
        drop(self.stdin.take());
        self.wait_for_exit(INFINITE)?
            .ok_or_else(|| io::Error::other("Infinite worker wait timed out"))
    }

    pub(crate) fn wait_for_exit(&mut self, timeout: u32) -> io::Result<Option<ExitStatus>> {
        let status = wait_for_exit(&self.process, timeout)?;
        #[cfg(worker_sla)]
        if status.is_some() {
            self.language = None;
        }
        Ok(status)
    }
}

fn wait_for_exit(process: &Handle, timeout: u32) -> io::Result<Option<ExitStatus>> {
    let process = process.as_raw_handle();
    // SAFETY: the process handle lives throughout the wait and exit-code query.
    match unsafe { WaitForSingleObject(process, timeout) } {
        WAIT_TIMEOUT => Ok(None),
        WAIT_OBJECT_0 => {
            let mut code = 0;
            // SAFETY: process has terminated and code is a writable DWORD.
            if unsafe { GetExitCodeProcess(process, &mut code) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Some(ExitStatus::from_raw(code)))
        }
        _ => Err(io::Error::last_os_error()),
    }
}

// Fresh, case-insensitively sorted Unicode block. Do not copy the desktop's
// entire environment (including credentials and unrelated test controls).
fn worker_environment(
    tool: bool,
    #[cfg(worker_sla)] language: Option<&crate::worker::LanguageLease>,
) -> Vec<u16> {
    let mut vars: Vec<(&str, OsString)> = [
        "SystemRoot",
        "WINDIR",
        "TEMP",
        "TMP",
        "GHIDRA_RUST_DEBUG_TRACE",
        #[cfg(feature = "performance")]
        "GHIDRA_RUST_PERF_DIR",
    ]
    .into_iter()
    .filter_map(|key| std::env::var_os(key).map(|value| (key, value)))
    .collect();
    let budgets = crate::resources::budgets();
    for (key, bytes) in [
        (crate::resources::IMAGE_SETTING, budgets.image),
        (crate::resources::RESULTS_SETTING, budgets.results as u64),
    ] {
        vars.push((key, (bytes / (1024 * 1024)).to_string().into()));
    }
    #[cfg(worker_sla)]
    vars.push(crate::worker::LanguageLease::setting(language));
    if tool {
        vars.retain(|(key, _)| matches!(*key, "SystemRoot" | "WINDIR" | "TEMP" | "TMP"));
    }
    vars.sort_by_cached_key(|(key, _)| key.to_ascii_uppercase());
    let mut block = Vec::new();
    for (key, value) in vars {
        block.extend(key.encode_utf16());
        block.push(u16::from(b'='));
        block.extend(value.encode_wide());
        block.push(0);
    }
    block.push(0);
    block
}

const REQUIRED_LIMITS: u32 = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    | JOB_OBJECT_LIMIT_PROCESS_MEMORY
    | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
    | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;

/// Membership alone could be an unrelated job inherited from a launcher.
pub(crate) fn verify_worker_job() -> Result<(), String> {
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    // SAFETY: null selects the caller's immediate job. The writable output
    // is exactly the structure selected by JobObjectExtendedLimitInformation.
    if unsafe {
        QueryInformationJobObject(
            null_mut(),
            JobObjectExtendedLimitInformation,
            (&mut limits as *mut JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of_val(&limits) as u32,
            null_mut(),
        )
    } == 0
    {
        return Err(format!(
            "Cannot inspect worker job limits: {}",
            io::Error::last_os_error()
        ));
    }
    let basic = &limits.BasicLimitInformation;
    if basic.LimitFlags & REQUIRED_LIMITS != REQUIRED_LIMITS
        || basic.LimitFlags & (JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK)
            != 0
        || basic.ActiveProcessLimit != 1
        || !(1..=crate::resources::WORKER_BYTES as usize).contains(&limits.ProcessMemoryLimit)
    {
        return Err("Windows analysis worker job lacks required containment limits".into());
    }
    Ok(())
}

fn worker_job() -> io::Result<Handle> {
    // SAFETY: null attributes and name create a private, non-inheritable job.
    let job = Handle::new(unsafe { CreateJobObjectW(null(), null()) })?;
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = REQUIRED_LIMITS;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    limits.ProcessMemoryLimit = crate::resources::WORKER_BYTES as usize;
    // SAFETY: initialized limits structure and a live, owned job handle.
    if unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of_val(&limits) as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(job)
}

fn inherit(pipe: &impl AsRawHandle) -> io::Result<Handle> {
    // SAFETY: the pseudo-handle designates the current process.
    let process = unsafe { GetCurrentProcess() };
    let mut inherited = null_mut();
    // SAFETY: pipe is open in the current process and inherited is writable.
    // Only the duplicate is inheritable, never the original or the host end.
    if unsafe {
        DuplicateHandle(
            process,
            pipe.as_raw_handle(),
            process,
            &mut inherited,
            0,
            1,
            DUPLICATE_SAME_ACCESS,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Handle::new(inherited)
}

struct Attributes<'a> {
    storage: Vec<usize>,
    values: PhantomData<&'a [HANDLE]>,
}

impl<'a> Attributes<'a> {
    fn new(handles: &'a [HANDLE], jobs: &'a [HANDLE], count: u32) -> io::Result<Self> {
        let mut bytes = 0;
        // SAFETY: the null first argument requests the allocation size only.
        let result = unsafe { InitializeProcThreadAttributeList(null_mut(), count, 0, &mut bytes) };
        let error = io::Error::last_os_error();
        if result != 0 || error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(error);
        }
        let mut storage = vec![0usize; bytes.div_ceil(size_of::<usize>())];
        // SAFETY: storage is aligned and at least the queried size.
        if unsafe {
            InitializeProcThreadAttributeList(storage.as_mut_ptr().cast(), count, 0, &mut bytes)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut attributes = Self {
            storage,
            values: PhantomData,
        };
        for (kind, value) in [
            (PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles),
            (PROC_THREAD_ATTRIBUTE_JOB_LIST, jobs),
        ] {
            // SAFETY: initialized list, correct length in bytes, and the
            // borrowed handle lists outlive the attribute list.
            if unsafe {
                UpdateProcThreadAttribute(
                    attributes.as_mut_ptr(),
                    0,
                    kind as usize,
                    value.as_ptr().cast(),
                    size_of_val(value),
                    null_mut(),
                    null(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(attributes)
    }

    fn as_mut_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.storage.as_mut_ptr().cast()
    }
}

impl Drop for Attributes<'_> {
    fn drop(&mut self) {
        // SAFETY: the initialized list is still backed by storage.
        unsafe { DeleteProcThreadAttributeList(self.as_mut_ptr()) }
    }
}

fn append_argument(command: &mut Vec<u16>, argument: &OsStr) -> io::Result<()> {
    const QUOTE: u16 = b'"' as u16;
    const SLASH: u16 = b'\\' as u16;
    command.extend([u16::from(b' '), QUOTE]);
    let mut slashes = 0;
    for unit in argument.encode_wide() {
        match unit {
            0 => return Err(io::Error::other("Invalid analysis worker argument")),
            SLASH => {
                slashes += 1;
                continue;
            }
            QUOTE => command.extend(std::iter::repeat_n(SLASH, slashes + 1)),
            _ => {}
        }
        command.extend(std::iter::repeat_n(SLASH, slashes));
        command.push(unit);
        slashes = 0;
    }
    command.extend(std::iter::repeat_n(SLASH, 2 * slashes));
    command.push(QUOTE);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{IsTerminal, Read, Write};

    #[cfg(target_arch = "x86_64")]
    fn isolated_worker(binary: &Path, extra: &[&str]) -> WorkerProcess {
        let mut command = std::process::Command::new(crate::app::test_worker().unwrap());
        command
            .args(["--analysis-worker", crate::worker::BOUND_ARGUMENT])
            .args(extra);
        isolation::analysis::start(&command, &std::fs::File::open(binary).unwrap(), None).unwrap()
    }

    #[cfg(any(worker_sla, target_arch = "x86_64", feature = "test-hooks"))]
    fn open_image(child: &mut WorkerProcess, id: u64, binary: &Path, architecture: &str) {
        use crate::model::{MAX_REPLY_BYTES, Request, Response, WorkerRequest, WorkerResponse};
        use std::io::{BufRead, BufReader};
        let open = WorkerRequest {
            id,
            request: Request::Open {
                loader: Default::default(),
                path: binary.to_str().unwrap().into(),
                debug: Default::default(),
            },
        };
        let stdin = child.stdin.as_mut().unwrap();
        serde_json::to_writer(&mut *stdin, &open).unwrap();
        stdin.write_all(b"\n").unwrap();
        let mut line = Vec::new();
        BufReader::new(child.stdout.as_mut().unwrap())
            .take(MAX_REPLY_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)
            .unwrap();
        let reply: WorkerResponse = serde_json::from_slice(&line).unwrap();
        assert_eq!(reply.id, id);
        assert!(
            matches!(&reply.response, Response::Opened { info, .. } if info.architecture == architecture),
            "{:?}",
            reply.response
        );
        assert!(child.try_wait().unwrap().is_none());
    }

    #[cfg(feature = "test-hooks")]
    #[test]
    fn contained_prepare_exit_has_no_baseline_and_reports_cpu_limit() {
        use crate::model::{Request, WorkerRequest};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("original.elf");
        std::fs::write(&path, crate::analysis::tests::elf_fixture()).unwrap();
        #[cfg(target_arch = "x86_64")]
        let mut child = isolated_worker(&path, &["--test-debug-fault=prepare-exit@0x401000"]);
        #[cfg(not(target_arch = "x86_64"))]
        let mut child = WorkerProcess::spawn(
            &crate::app::test_worker().unwrap(),
            [
                "--analysis-worker",
                "--test-debug-fault=prepare-exit@0x401000",
            ]
            .map(OsStr::new),
        )
        .unwrap();
        open_image(&mut child, 1, &path, "x86-64");
        let request = WorkerRequest {
            id: 2,
            request: Request::PrepareDecompile {
                logical_id: 1,
                address: 0x401000,
                renames: Vec::new(),
                refresh: false,
                inference_only: false,
            },
        };
        let input = child.stdin.as_mut().unwrap();
        serde_json::to_writer(&mut *input, &request).unwrap();
        input.write_all(b"\n").unwrap();
        let status = child
            .wait_for_exit(30_000)
            .unwrap()
            .expect("faulted worker exit");
        assert_eq!(status.code(), Some(124));
        assert_eq!(child.stdout.as_mut().unwrap().read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn worker_checks_its_own_job_and_enforces_memory_limit() {
        for active_limit in [1, 2] {
            let mut child = WorkerProcess::spawn(
                &std::env::current_exe().unwrap(),
                [
                    "--ignored",
                    "--exact",
                    "windows::worker_process::tests::check_job_child",
                    "--test-threads=1",
                ]
                .map(OsStr::new),
            )
            .unwrap();
            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            limits.BasicLimitInformation.LimitFlags = REQUIRED_LIMITS;
            limits.BasicLimitInformation.ActiveProcessLimit = active_limit;
            limits.ProcessMemoryLimit = 128 * 1024 * 1024;
            // SAFETY: only this fixture's private job is modified, before
            // signalling the test child. The limit buffer lives through the call.
            assert_ne!(
                unsafe {
                    SetInformationJobObject(
                        child.job.as_raw_handle(),
                        JobObjectExtendedLimitInformation,
                        (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                        size_of_val(&limits) as u32,
                    )
                },
                0
            );
            child
                .stdin
                .take()
                .unwrap()
                .write_all(&[active_limit as u8])
                .unwrap();
            let status = child
                .wait_for_exit(10_000)
                .unwrap()
                .expect("job probe timed out");
            assert_eq!(
                status.code(),
                Some(73),
                "active limit {active_limit}: {status}"
            );
        }
    }

    #[test]
    #[ignore = "Child of worker_checks_its_own_job_and_enforces_memory_limit"]
    fn check_job_child() {
        use windows_sys::Win32::System::Memory::{
            MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc,
        };
        let mut signal = [0];
        if io::stdin().is_terminal() || io::stdin().read_exact(&mut signal).is_err() {
            return;
        }
        assert!(std::env::var_os("PATH").is_none());
        assert!(std::env::var_os(crate::resources::IMAGE_SETTING).is_some());
        if signal == [1] {
            crate::limits::configure_worker().unwrap();
            // SAFETY: request a fresh anonymous region just over the reduced
            // test job limit. No bytes are touched. The child exits immediately.
            let allocation = unsafe {
                VirtualAlloc(
                    null(),
                    129 * 1024 * 1024,
                    MEM_RESERVE | MEM_COMMIT,
                    PAGE_READWRITE,
                )
            };
            assert!(allocation.is_null());
        } else {
            assert_eq!(signal, [2]);
            assert!(
                crate::limits::configure_worker()
                    .unwrap_err()
                    .contains("containment limits")
            );
        }
        std::process::exit(73);
    }

    #[cfg(any(worker_sla, target_arch = "x86_64"))]
    #[test]
    fn repeated_worker_shutdown_releases_jobs_and_private_files() {
        fn handles() -> u32 {
            let mut count = 0;
            // SAFETY: the current process pseudo-handle is valid and the
            // output is one writable DWORD.
            assert_ne!(
                unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut count) },
                0
            );
            count
        }
        let dir = tempfile::tempdir().unwrap();
        let binary = dir.path().join("original.elf");
        let image = crate::analysis::tests::elf_fixture();
        std::fs::write(&binary, &image).unwrap();
        let mut samples = Vec::new();
        for run in 0..8 {
            #[cfg(target_arch = "x86_64")]
            let mut child = isolated_worker(&binary, &[]);
            #[cfg(not(target_arch = "x86_64"))]
            let mut child = WorkerProcess::spawn(
                &crate::app::test_worker().unwrap(),
                ["--analysis-worker", crate::worker::BOUND_ARGUMENT].map(OsStr::new),
            )
            .unwrap();
            #[cfg(target_arch = "x86_64")]
            let lease = child.isolation_path();
            #[cfg(not(target_arch = "x86_64"))]
            let lease = child.language_path();
            open_image(&mut child, 1, &binary, "x86-64");
            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            // SAFETY: query the live fixture's job into its exact limits structure.
            assert_ne!(
                unsafe {
                    QueryInformationJobObject(
                        child.job.as_raw_handle(),
                        JobObjectExtendedLimitInformation,
                        (&mut limits as *mut JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                        size_of_val(&limits) as u32,
                        null_mut(),
                    )
                },
                0
            );
            assert!(limits.PeakProcessMemoryUsed <= limits.ProcessMemoryLimit);
            if run % 2 == 0 {
                child.kill().unwrap();
            } else {
                drop(child.stdin.take());
            }
            let status = child
                .wait_for_exit(10_000)
                .unwrap()
                .expect("worker did not exit");
            assert_eq!(status.success(), run % 2 != 0);
            drop(child);
            assert!(!lease.try_exists().unwrap());
            // The harness may run other tests concurrently. Compare these
            // process-wide samples only on an isolated single-threaded run.
            samples.push((limits.PeakProcessMemoryUsed, handles()));
        }
        eprintln!("(peak worker commit bytes, host handles after close): {samples:?}");
        assert_eq!(std::fs::read(binary).unwrap(), image);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn isolated_open_uses_only_brokered_image_and_rejects_unrestricted_launch() {
        let root = tempfile::tempdir().unwrap();
        let image = root.path().join("selected.elf");
        let other = root.path().join("other.elf");
        std::fs::write(&image, crate::analysis::tests::elf_fixture()).unwrap();
        std::fs::write(&other, crate::architecture::fixtures::elf(true).0).unwrap();
        let mut child = isolated_worker(&image, &[]);
        // The path carried in the protocol cannot redirect a bound read.
        open_image(&mut child, 1, &other, "x86-64");
        open_image(&mut child, 2, &image, "x86-64");
        assert!(child.wait().unwrap().success());
        for args in [vec![], vec![crate::worker::ISOLATED_ANALYSIS]] {
            let mut arguments = vec!["--analysis-worker"];
            arguments.extend(args);
            arguments.push(crate::worker::BOUND_ARGUMENT);
            let mut raw = WorkerProcess::spawn(
                &crate::app::test_worker().unwrap(),
                arguments.into_iter().map(OsStr::new),
            )
            .unwrap();
            assert!(!raw.wait_for_exit(10_000).unwrap().unwrap().success());
        }
    }

    #[cfg(worker_sla)]
    #[test]
    fn language_directories_live_until_normal_or_forced_worker_exit() {
        let root = tempfile::tempdir().unwrap();
        let binary = root.path().join("original.elf");
        std::fs::write(&binary, crate::analysis::tests::elf_fixture()).unwrap();
        let launch = || {
            let mut child = WorkerProcess::spawn(
                &crate::app::test_worker().unwrap(),
                ["--analysis-worker", crate::worker::BOUND_ARGUMENT].map(OsStr::new),
            )
            .unwrap();
            let path = child.language_path();
            open_image(&mut child, 1, &binary, "x86-64");
            assert!(std::fs::read_dir(&path).unwrap().next().is_none());
            (child, path)
        };
        let (mut normal, first) = launch();
        let (mut killed, second) = launch();
        assert_ne!(first, second);
        killed.kill().unwrap();
        let start = std::time::Instant::now();
        while killed.try_wait().unwrap().is_none() {
            assert!(start.elapsed() < std::time::Duration::from_secs(10));
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(!second.exists());
        assert!(first.is_dir());
        assert!(normal.wait().unwrap().success());
        assert!(!first.exists());
    }

    #[cfg(worker_sla)]
    #[test]
    fn replacement_open_resolves_a_new_target_even_when_staging_is_blocked() {
        let root = tempfile::tempdir().unwrap();
        let x86 = root.path().join("original.elf");
        let arm = root.path().join("arm.elf");
        let apple = root.path().join("apple");
        std::fs::write(&x86, crate::analysis::tests::elf_fixture()).unwrap();
        std::fs::write(&arm, crate::architecture::fixtures::elf(true).0).unwrap();
        std::fs::write(&apple, crate::architecture::fixtures::macho().0).unwrap();
        let mut child = WorkerProcess::spawn(
            &crate::app::test_worker().unwrap(),
            ["--analysis-worker", crate::worker::BOUND_ARGUMENT].map(OsStr::new),
        )
        .unwrap();
        let dir = child.language_path();
        open_image(&mut child, 1, &x86, "x86-64");
        // Force the next load to require the restored embedded registry.
        let blocked = dir.join("other.ldefs");
        std::fs::write(&blocked, b"foreign").unwrap();
        open_image(&mut child, 2, &arm, "AArch64");
        assert_eq!(std::fs::read(&blocked).unwrap(), b"foreign");
        std::fs::remove_file(blocked).unwrap();
        open_image(&mut child, 3, &arm, "AArch64");
        open_image(&mut child, 4, &apple, "AArch64");
        assert!(std::fs::read_dir(&dir).unwrap().next().is_none());
        assert!(child.wait().unwrap().success());
        assert!(!dir.exists());
    }

    #[test]
    fn workers_have_independent_jobs_and_die_when_their_job_closes() {
        let exe = std::env::current_exe().unwrap();
        let run_child = || {
            let mut child = WorkerProcess::spawn(
                &exe,
                [
                    "--ignored",
                    "--exact",
                    "windows::worker_process::tests::job_child_waits",
                ]
                .map(OsStr::new),
            )
            .unwrap();
            child.stdin.as_mut().unwrap().write_all(b"W").unwrap();
            child
        };
        let mut first = run_child();
        let mut second = run_child();
        assert!(first.try_wait().unwrap().is_none());
        assert!(second.try_wait().unwrap().is_none());
        for (worker, other) in [(&first, &second), (&second, &first)] {
            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            // SAFETY: live job, writable limits structure of the given size.
            assert_ne!(
                unsafe {
                    QueryInformationJobObject(
                        worker.job.as_raw_handle(),
                        JobObjectExtendedLimitInformation,
                        (&mut limits as *mut JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                        size_of_val(&limits) as u32,
                        null_mut(),
                    )
                },
                0
            );
            assert_eq!(limits.ProcessMemoryLimit, 2 * 1024 * 1024 * 1024);
            assert_eq!(limits.BasicLimitInformation.ActiveProcessLimit, 1);
            for (job, expected) in [(&worker.job, 1), (&other.job, 0)] {
                let mut member = 0;
                // SAFETY: both handles are live and member is writable.
                let checked = unsafe {
                    IsProcessInJob(
                        worker.process.as_raw_handle(),
                        job.as_raw_handle(),
                        &mut member,
                    )
                };
                assert_ne!(checked, 0);
                assert_eq!(member, expected);
            }
        }
        // Closing only the first job must terminate its worker independently
        // of the second job and the still-open process and stdin handles.
        std::thread::spawn(move || drop(first.job)).join().unwrap();
        assert!(wait_for_exit(&first.process, 5_000).unwrap().is_some());
        assert!(second.try_wait().unwrap().is_none());
        second.kill().unwrap();
        assert!(wait_for_exit(&second.process, 5_000).unwrap().is_some());
    }

    #[test]
    #[ignore = "Subprocess fixture for the job lifecycle test"]
    fn job_child_waits() {
        let stdin = io::stdin();
        let mut marker = [0];
        if !stdin.is_terminal() && stdin.lock().read_exact(&mut marker).is_ok() && marker == *b"W" {
            loop {
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
        }
    }
}
