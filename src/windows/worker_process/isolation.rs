//! Native launch gate for a worker without network or file capabilities.
use super::*;
pub(crate) mod analysis;
mod shutdown;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek};
use std::os::windows::fs::OpenOptionsExt;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::{
    Authorization::*,
    Isolation::{
        CreateAppContainerProfile, DeleteAppContainerProfile,
        DeriveAppContainerSidFromAppContainerName,
    },
    *,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    WRITE_DAC,
};

struct Sid(PSID);

#[derive(Clone, Copy, Debug)]
enum Policy {
    Restricted,
    #[cfg(test)]
    StandardControl,
}

impl Drop for Sid {
    fn drop(&mut self) {
        // SAFETY: both userenv functions transfer ownership of an allocated SID.
        unsafe { FreeSid(self.0) };
    }
}

impl Sid {
    fn derive(name: &OsStr) -> io::Result<Self> {
        let name: Vec<_> = name.encode_wide().chain([0]).collect();
        let mut sid = null_mut();
        // SAFETY: terminated name and writable SID pointer. No profile is created.
        let result = unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut sid) };
        if result < 0 || sid.is_null() {
            return Err(io::Error::other(format!(
                "AppContainer SID failed: {result:#x}"
            )));
        }
        Ok(Self(sid))
    }

    /// Only on a newly created private copy, never the installed EXE or source.
    fn grant(&self, file: &File, rights: u32) -> io::Result<()> {
        let mut descriptor = null_mut();
        let mut acl = null_mut();
        let entry = EXPLICIT_ACCESS_W {
            grfAccessPermissions: rights,
            grfAccessMode: GRANT_ACCESS,
            Trustee: TRUSTEE_W {
                TrusteeForm: TRUSTEE_IS_SID,
                ptstrName: self.0.cast(),
                ..Default::default()
            },
            ..Default::default()
        };
        // SAFETY: file and SID remain live throughout. The old ACL points
        // into descriptor, released only after constructing the new ACL.
        unsafe {
            let result = GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut acl,
                null_mut(),
                &mut descriptor,
            );
            if result != 0 {
                return Err(io::Error::from_raw_os_error(result as i32));
            }
            let mut updated = null_mut();
            let result = SetEntriesInAclW(1, &entry, acl, &mut updated);
            LocalFree(descriptor);
            if result != 0 {
                return Err(io::Error::from_raw_os_error(result as i32));
            }
            let result = SetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                updated,
                null(),
            );
            LocalFree(updated.cast());
            if result != 0 {
                return Err(io::Error::from_raw_os_error(result as i32));
            }
        }
        Ok(())
    }

    fn verify(&self, process: HANDLE, policy: Policy) -> io::Result<()> {
        let mut token = null_mut();
        // SAFETY: process is a live process handle or the current pseudo handle.
        if unsafe { OpenProcessToken(process, TOKEN_QUERY | TOKEN_DUPLICATE, &mut token) } == 0 {
            return Err(io::Error::other(format!(
                "OpenProcessToken: {}",
                io::Error::last_os_error()
            )));
        }
        let token = Handle::new(token)?;
        // Fixed, aligned space for an empty capability list or one package SID.
        // A larger response also fails closed.
        let mut buffer = [0usize; 128];
        for (kind, expected) in [
            (TokenIsAppContainer, 1),
            (TokenCapabilities, 0),
            (TokenAppContainerSid, 0),
        ] {
            let mut written = 0;
            // SAFETY: token is live and the supplied size covers the writable buffer.
            if unsafe {
                GetTokenInformation(
                    token.as_raw_handle(),
                    kind,
                    buffer.as_mut_ptr().cast(),
                    size_of_val(&buffer) as u32,
                    &mut written,
                )
            } == 0
            {
                return Err(io::Error::other(format!(
                    "Token query {kind} failed: {}",
                    io::Error::last_os_error()
                )));
            }
            let valid = if kind == TokenAppContainerSid {
                let sid = buffer[0] as PSID;
                // SAFETY: TOKEN_APPCONTAINER_INFORMATION starts with the SID
                // pointer and its backing buffer is still live.
                written as usize >= size_of::<TOKEN_APPCONTAINER_INFORMATION>()
                    && !sid.is_null()
                    && unsafe { EqualSid(sid, self.0) } != 0
            } else {
                // DWORD flag or TOKEN_GROUPS.GroupCount, both at offset zero.
                written >= 4 && buffer[0] as u32 == expected
            };
            if !valid {
                return Err(io::Error::other(format!(
                    "Unexpected AppContainer token field {kind}"
                )));
            }
        }
        verify_package_policy(&token, policy)
    }
}

// TokenIsLessPrivilegedAppContainer can return ERROR_INVALID_PARAMETER.
// Require the effective access decision instead: a token must match the
// restricted package group and must not receive rights via all packages.
fn verify_package_policy(token: &Handle, policy: Policy) -> io::Result<()> {
    const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
    let mut duplicate = null_mut();
    // SAFETY: token has TOKEN_DUPLICATE, and only identification is requested.
    if unsafe {
        DuplicateToken(
            token.as_raw_handle(),
            SecurityIdentification,
            &mut duplicate,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let duplicate = Handle::new(duplicate)?;
    // A synthetic descriptor, never attached to any file. Everyone has
    // both rights in the ordinary check. The package check must grant only
    // bit 2 (ALL RESTRICTED APPLICATION PACKAGES), not bit 1 (all apps).
    let sddl: Vec<_> = "O:SYG:SYD:(A;;0x3;;;WD)(A;;0x1;;;AC)(A;;0x2;;;S-1-15-2-2)"
        .encode_utf16()
        .chain([0])
        .collect();
    let mut descriptor = null_mut();
    // SAFETY: terminated constant SDDL and writable output pointer.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut privileges = [0usize; 128];
    let mut length = size_of_val(&privileges) as u32;
    let mut granted = 0;
    let mut status = 0;
    // SAFETY: the descriptor remains live for AccessCheck, no generic bits
    // are requested, and all output buffers are aligned and writable.
    let result = unsafe {
        AccessCheck(
            descriptor,
            duplicate.as_raw_handle(),
            MAXIMUM_ALLOWED,
            &GENERIC_MAPPING::default(),
            privileges.as_mut_ptr().cast(),
            &mut length,
            &mut granted,
            &mut status,
        )
    };
    let error = io::Error::last_os_error();
    // SAFETY: ownership came from ConvertStringSecurityDescriptorToSecurityDescriptorW.
    unsafe { LocalFree(descriptor) };
    if result == 0 {
        return Err(error);
    }
    let matches = match policy {
        Policy::Restricted => granted == 2,
        #[cfg(test)]
        Policy::StandardControl => granted & 1 == 1,
    };
    if status == 0 || !matches {
        return Err(io::Error::other(format!(
            "Unexpected app package access: {status} {granted:#x}"
        )));
    }
    Ok(())
}

struct Profile(Vec<u16>);

impl Profile {
    fn new(name: &OsStr) -> io::Result<(Self, Sid)> {
        let name: Vec<_> = name.encode_wide().chain([0]).collect();
        let mut sid = null_mut();
        // SAFETY: all three strings are terminated. No capabilities requested.
        // Only a new registration confers ownership, never an existing profile.
        let hr = unsafe {
            CreateAppContainerProfile(
                name.as_ptr(),
                name.as_ptr(),
                name.as_ptr(),
                null(),
                0,
                &mut sid,
            )
        };
        if hr != 0 {
            return Err(io::Error::other(format!(
                "Cannot create isolated profile: {hr:#x}"
            )));
        }
        Ok((Self(name), Sid(sid)))
    }

    fn remove(&mut self) -> io::Result<()> {
        if self.0.is_empty() {
            return Ok(());
        }
        // SAFETY: terminated name of the fresh registration we own.
        let hr = unsafe { DeleteAppContainerProfile(self.0.as_ptr()) };
        if hr != 0 {
            return Err(io::Error::other(format!(
                "Cannot remove isolated profile: {hr:#x}"
            )));
        }
        self.0.clear();
        Ok(())
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

struct Container {
    sid: Sid,
    profile: Profile,
    pins: Vec<File>,
    directory: tempfile::TempDir,
    lifetime: shutdown::Lifetime,
}

fn pin_directory(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::MetadataExt;
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::other("Invalid isolation directory"));
    }
    Ok(file)
}

impl Container {
    fn for_program(executable: &Path) -> io::Result<Self> {
        let mut container = Self::new()?;
        let mut program = File::open(executable)?;
        crate::windows::verify_regular_file(&program)?;
        container.copy(
            &mut program,
            "child.exe",
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            u64::MAX,
        )?;
        Ok(container)
    }

    fn new() -> io::Result<Self> {
        let lifetime = shutdown::Lifetime::begin()?;
        let parent = std::path::absolute(std::env::temp_dir())?;
        crate::windows::validate_local_path(&parent)?;
        let chain: Vec<_> = parent.ancestors().collect();
        if chain.len() > 32 {
            return Err(io::Error::other("Isolation path too deep"));
        }
        let mut pins = chain
            .into_iter()
            .rev()
            .map(pin_directory)
            .collect::<io::Result<Vec<_>>>()?;
        let directory = tempfile::Builder::new()
            .prefix("grisolated")
            .rand_bytes(24)
            .tempdir_in(parent)?;
        pins.push(pin_directory(directory.path())?);
        let (profile, sid) = Profile::new(directory.path().file_name().unwrap())?;
        Ok(Self {
            sid,
            profile,
            pins,
            directory,
            lifetime,
        })
    }

    fn copy(&mut self, source: &mut File, name: &str, rights: u32, maximum: u64) -> io::Result<()> {
        let path = self.directory.path().join(name);
        let mut copy = OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(0)
            .access_mode(FILE_GENERIC_WRITE | WRITE_DAC | FILE_GENERIC_READ)
            .open(&path)?;
        let identity = crate::windows::file_identity(&copy)?;
        let length = source.metadata()?.len();
        if length > maximum
            || io::copy(&mut source.take(length.saturating_add(1)), &mut copy)? != length
        {
            return Err(io::Error::other("Isolated input changed length"));
        }
        self.sid.grant(&copy, rights)?;
        drop(copy);
        let mut pin = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)?;
        if identity != crate::windows::file_identity(&pin)? || pin.metadata()?.len() != length {
            return Err(io::Error::other("Isolated copy replaced"));
        }
        source.rewind()?;
        let mut original = [0u8; 32768];
        let mut staged = [0u8; 32768];
        let mut remaining = length;
        while remaining > 0 {
            let n = remaining.min(original.len() as u64) as usize;
            source.read_exact(&mut original[..n])?;
            pin.read_exact(&mut staged[..n])?;
            if original[..n] != staged[..n] {
                return Err(io::Error::other("Isolated copy changed"));
            }
            remaining -= n as u64;
        }
        self.pins.push(pin);
        Ok(())
    }

    fn launch(&self, arguments: &[&OsStr], restriction: Policy) -> io::Result<WorkerProcess> {
        let path = self.directory.path().join("child.exe");
        let exe: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
        let directory: Vec<_> = self
            .directory
            .path()
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect();
        let mut command: Vec<_> = [u16::from(b'"')]
            .into_iter()
            .chain(path.as_os_str().encode_wide())
            .chain([u16::from(b'"')])
            .collect();
        for arg in arguments {
            append_argument(&mut command, arg)?;
        }
        command.push(0);
        let job = worker_job()?;
        let (input, stdin) = io::pipe()?;
        let (stdout, output) = io::pipe()?;
        let (stderr, error) = io::pipe()?;
        let pipes = [inherit(&input)?, inherit(&output)?, inherit(&error)?];
        let handles = pipes.each_ref().map(Handle::as_raw_handle);
        let jobs = [job.as_raw_handle()];
        let caps = SECURITY_CAPABILITIES {
            AppContainerSid: self.sid.0,
            ..Default::default()
        };
        // PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT
        let policy: u32 = match restriction {
            Policy::Restricted => 1,
            #[cfg(test)]
            Policy::StandardControl => 0,
        };
        let mut attributes = Attributes::new(&handles, &jobs, 4)?;
        for (key, ptr, bytes) in [
            (
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                std::ptr::from_ref(&caps).cast(),
                size_of_val(&caps),
            ),
            (
                PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
                std::ptr::from_ref(&policy).cast(),
                size_of_val(&policy),
            ),
        ] {
            // SAFETY: caps, policy and their backing SID outlive the list.
            if unsafe {
                UpdateProcThreadAttribute(
                    attributes.as_mut_ptr(),
                    0,
                    key as usize,
                    ptr,
                    bytes,
                    null_mut(),
                    null(),
                )
            } == 0
            {
                return Err(io::Error::other(format!(
                    "Set attribute {key}: {}",
                    io::Error::last_os_error()
                )));
            }
        }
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
        // Windows remaps the profile and temporary directories at launch.
        let mut env = Vec::new();
        let budgets = crate::resources::budgets();
        for key in [
            "APPDATA",
            "GHIDRA_RUST_DEBUG_TRACE",
            crate::resources::IMAGE_SETTING,
            crate::resources::RESULTS_SETTING,
            "LOCALAPPDATA",
            "SystemRoot",
            "TEMP",
            "TMP",
            "USERPROFILE",
        ] {
            let value = match key {
                // Only the presence of this opt-in diagnostic switch matters.
                // Never pass its value or a host profiling directory.
                "GHIDRA_RUST_DEBUG_TRACE" => {
                    if std::env::var_os(key).is_none() {
                        continue;
                    }
                    "1".into()
                }
                crate::resources::IMAGE_SETTING => {
                    (budgets.image / (1024 * 1024)).to_string().into()
                }
                crate::resources::RESULTS_SETTING => {
                    (budgets.results / (1024 * 1024)).to_string().into()
                }
                _ => std::env::var_os(key)
                    .ok_or_else(|| io::Error::other(format!("Missing {key}")))?,
            };
            env.extend(key.encode_utf16());
            env.push(b'=' as u16);
            env.extend(value.encode_wide());
            env.push(0);
        }
        env.push(0);
        let mut info = PROCESS_INFORMATION::default();
        // SAFETY: the command is writable, strings are terminated, environment
        // is double terminated. All four attributes stay live during launch.
        if unsafe {
            CreateProcessW(
                exe.as_ptr(),
                command.as_mut_ptr(),
                null(),
                null(),
                1,
                EXTENDED_STARTUPINFO_PRESENT
                    | CREATE_UNICODE_ENVIRONMENT
                    | CREATE_NO_WINDOW
                    | CREATE_SUSPENDED,
                env.as_ptr().cast(),
                directory.as_ptr(),
                &startup.StartupInfo,
                &mut info,
            )
        } == 0
        {
            return Err(io::Error::other(format!(
                "CreateProcessW for isolated worker: {}",
                io::Error::last_os_error()
            )));
        }
        let process = Handle::new(info.hProcess)?;
        let thread = Handle::new(info.hThread)?;
        // Dropping the sole job handle terminates even a suspended child.
        self.sid.verify(process.as_raw_handle(), restriction)?;
        let mut member = 0;
        // SAFETY: process and private job are live. member is writable.
        if unsafe { IsProcessInJob(process.as_raw_handle(), jobs[0], &mut member) } == 0
            || member == 0
        {
            return Err(io::Error::other("Child outside the assigned job"));
        }
        // SAFETY: primary thread of our verified suspended child.
        if unsafe { ResumeThread(thread.as_raw_handle()) } != 1 {
            return Err(io::Error::other("Cannot start isolated child"));
        }
        Ok(WorkerProcess {
            process,
            job,
            isolated: None,
            id: info.dwProcessId,
            stdin: Some(stdin),
            stdout: Some(stdout),
            stderr: Some(stderr),
            #[cfg(worker_sla)]
            language: None,
        })
    }
}

/// One request per child. The caller supplies the executable, never the
/// document. Keep all leases until the child is gone, including on timeout.
pub(crate) fn parse<T: Send + 'static>(
    executable: &Path,
    mut input: File,
    maximum: u64,
    role: &'static str,
    cancelled: Option<&dyn Fn() -> bool>,
    receive: impl FnOnce(PipeReader) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let fail = |error| format!("Cannot run isolated reader: {error}");
    let check = || {
        if cancelled.is_some_and(|stop| stop()) {
            Err("Isolated read cancelled".to_owned())
        } else {
            Ok(())
        }
    };
    check()?;
    let mut container = Container::for_program(executable).map_err(fail)?;
    check()?;
    container
        .copy(&mut input, "snapshot", FILE_GENERIC_READ, maximum)
        .map_err(fail)?;
    check()?;
    let mut child = container
        .launch(
            &["--analysis-worker", role].map(OsStr::new),
            Policy::Restricted,
        )
        .map_err(fail)?;
    drop(child.stdin.take());
    drop(child.stderr.take());
    let output = child.stdout.take().expect("private reply pipe");
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    let deadline = std::time::Instant::now() + crate::model::WORKER_REQUEST_TIMEOUT;
    let result = std::thread::Builder::new()
        .name("isolated-reply".into())
        .spawn(move || {
            let _ = sender.send(receive(output));
        })
        .map_err(fail)
        .and_then(|_| {
            loop {
                check()?;
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    return Err("Isolated reader timed out".into());
                }
                match receiver.recv_timeout(remaining.min(std::time::Duration::from_millis(25))) {
                    Ok(reply) => break reply,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(_) => break Err("Isolated reader disconnected".into()),
                }
            }
        });
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    let status = child.wait_for_exit(if result.is_ok() {
        remaining.as_millis() as u32
    } else {
        0
    });
    if !matches!(status, Ok(Some(_))) {
        child.kill().map_err(fail)?;
        child
            .wait_for_exit(10_000)
            .map_err(fail)?
            .ok_or("Cannot reap isolated reader")?;
    }
    drop(child);
    container.profile.remove().map_err(fail)?;
    container.pins.clear();
    container.directory.close().map_err(fail)?;
    let value = result?;
    if !status.map_err(fail)?.is_some_and(|status| status.success()) {
        return Err("Isolated reader did not exit successfully".into());
    }
    Ok(value)
}

pub(crate) fn snapshot() -> Result<std::path::PathBuf, String> {
    let directory = verify_current()?;
    crate::limits::begin_request()?;
    Ok(directory.join("snapshot"))
}

pub(crate) fn verify_current() -> Result<std::path::PathBuf, String> {
    crate::limits::configure_worker()?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let directory = exe.parent().ok_or("Missing isolation directory")?;
    let name = directory.file_name().ok_or("Missing isolation identity")?;
    let sid = Sid::derive(name).map_err(|e| e.to_string())?;
    // SAFETY: GetCurrentProcess is a pseudo handle for this process.
    sid.verify(unsafe { GetCurrentProcess() }, Policy::Restricted)
        .map_err(|e| e.to_string())?;
    Ok(directory.to_owned())
}

#[cfg(test)]
mod tests;
