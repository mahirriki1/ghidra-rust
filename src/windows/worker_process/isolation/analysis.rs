//! Broker one retained executable and at most one selected companion.
//! Handles are duplicated directly into the already verified child. They
//! are never inheritable in the parent or obtained from a request path.
use super::*;
use std::os::windows::io::FromRawHandle;
use std::sync::OnceLock;
use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, ReOpenFile};

struct InputFiles {
    image: File,
    debug: Option<File>,
}

static FILES: OnceLock<InputFiles> = OnceLock::new();

fn broker(child: &WorkerProcess, file: &File) -> io::Result<usize> {
    // Use a separate file pointer. Neither peer reads nor a host save
    // may change the position of a worker that's still reading.
    // SAFETY: the host retains the regular file through this entire call.
    let fresh = Handle::new(unsafe {
        ReOpenFile(
            file.as_raw_handle(),
            FILE_GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            0,
        )
    })?;
    let mut remote = null_mut();
    // SAFETY: live source and destination process, writable result. The new
    // handle belongs to the child and closes on its termination.
    if unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            fresh.as_raw_handle(),
            child.process.as_raw_handle(),
            &mut remote,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(remote as usize)
}

fn received(value: usize) -> io::Result<File> {
    if value == 0 || value > u32::MAX as usize {
        return Err(io::Error::other("Missing isolated input handle"));
    }
    let mut copy = null_mut();
    // SAFETY: never take ownership of a raw protocol value. Ask Windows
    // for our own read handle and reject non-disk objects before use.
    let owner = unsafe { GetCurrentProcess() };
    // SAFETY: both process handles are current, copy points to writable storage.
    if unsafe {
        DuplicateHandle(
            owner,
            value as HANDLE,
            owner,
            &mut copy,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: DuplicateHandle returned a new, uniquely owned kernel handle.
    let file = unsafe { File::from_raw_handle(copy) };
    crate::windows::verify_regular_file(&file)?;
    Ok(file)
}

pub(crate) fn configure() -> Result<(), String> {
    super::verify_current()?;
    let read_handle = || {
        let mut bytes = [0; size_of::<usize>()];
        io::stdin()
            .read_exact(&mut bytes)
            .map_err(|e| e.to_string())?;
        Ok::<_, String>(usize::from_le_bytes(bytes))
    };
    let image = received(read_handle()?).map_err(|e| e.to_string())?;
    let companion = read_handle()?;
    let debug = (companion != 0)
        .then(|| received(companion))
        .transpose()
        .map_err(|e| e.to_string())?;
    FILES
        .set(InputFiles { image, debug })
        .map_err(|_| "Isolated inputs already configured".to_owned())
}

pub(crate) fn input(companion: bool) -> Option<Result<File, String>> {
    let inputs = FILES.get()?;
    let selected = if companion {
        inputs.debug.as_ref()
    } else {
        Some(&inputs.image)
    };
    Some((|| {
        let mut file = selected
            .ok_or("No selected companion")?
            .try_clone()
            .map_err(|e| e.to_string())?;
        file.rewind().map_err(|e| e.to_string())?;
        Ok(file)
    })())
}

pub(crate) fn start(
    command: &std::process::Command,
    image: &File,
    debug: Option<&File>,
) -> io::Result<WorkerProcess> {
    use std::io::Write;
    let container = Container::for_program(Path::new(command.get_program()))?;
    let mut arguments: Vec<_> = command.get_args().collect();
    arguments.insert(1, OsStr::new(crate::worker::ISOLATED_ANALYSIS));
    let mut child = container.launch(&arguments, Policy::Restricted)?;
    let setup = (|| {
        let binary = broker(&child, image)?;
        let companion = debug.map(|f| broker(&child, f)).transpose()?.unwrap_or(0);
        let pipe = child.stdin.as_mut().expect("analysis input");
        pipe.write_all(&binary.to_le_bytes())?;
        pipe.write_all(&companion.to_le_bytes())
    })();
    if let Err(error) = setup {
        let _ = child.kill();
        let _ = child.wait_for_exit(10_000);
        return Err(error);
    }
    Ok(retain(child, container))
}

pub(crate) fn start_index(executable: &Path) -> io::Result<WorkerProcess> {
    let container = Container::for_program(executable)?;
    let child = container.launch(
        &["--analysis-worker", crate::worker::INDEX_ARGUMENT].map(OsStr::new),
        Policy::Restricted,
    )?;
    Ok(retain(child, container))
}

fn retain(mut child: WorkerProcess, container: Container) -> WorkerProcess {
    child.isolated = Some(Lease {
        _profile: container.profile,
        _pins: container.pins,
        _directory: container.directory,
        _lifetime: container.lifetime,
    });
    child
}

// Field order releases file pins before removing the staging directory.
pub(crate) struct Lease {
    _profile: Profile,
    _pins: Vec<File>,
    _directory: tempfile::TempDir,
    _lifetime: shutdown::Lifetime,
}

#[cfg(test)]
impl Lease {
    pub(crate) fn path(&self) -> std::path::PathBuf {
        self._directory.path().to_owned()
    }
}
