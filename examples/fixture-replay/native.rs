//! Native capture for the built-in Windows x64 fixture only.
use super::model::{self, STOPS};
use ghidra_rust::{
    debugger::{
        trace::{Trace, TraceConfig, TraceHeader},
        windows::{Command, LiveSession, Snapshot, Status, Target},
    },
    model::FileIdentity,
    session::BinaryProtection,
};
use std::{
    fs::OpenOptions,
    os::windows::fs::OpenOptionsExt,
    sync::Arc,
    time::{Duration, Instant},
};

// SAFETY: This x64 leaf only changes the volatile RAX, RCX and flags. It
// touches no memory or nonvolatile registers, leaves RSP alone, and returns
// a u32 in EAX according to the Windows C ABI. Both inputs are constants.
#[unsafe(naked)]
pub(super) extern "C" fn arithmetic() -> u32 {
    core::arch::naked_asm!(
        "mov eax, 7",
        "mov ecx, 4",
        "2:",
        "add eax, ecx",
        "dec ecx",
        "jne 2b",
        "add eax, 25",
        "ret",
    );
}

// SAFETY: The MSVC linker defines this symbol at the image base. Only its
// address is used to calculate the offset of our own routine in this image.
unsafe extern "C" {
    static __ImageBase: u8;
}

fn wait(session: &LiveSession, deadline: Instant) -> Result<Snapshot, String> {
    loop {
        let state = session.snapshot();
        if !state.pending && state.status != Status::Running {
            return Ok(state);
        }
        if Instant::now() >= deadline {
            return Err("Timed out waiting for the local fixture".into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn verify_build(
    expected: &TraceHeader,
    binary: &BinaryProtection,
    length: u64,
) -> Result<(), String> {
    if expected.image_size != length {
        return Err("The local fixture size differs from the recording".into());
    }
    binary
        .verify_sha256(&expected.sha256)
        .map_err(|e| format!("Cannot verify the recorded fixture against this build: {e}"))
}

pub(super) fn capture(expected: Option<&TraceHeader>) -> Result<(Trace, BinaryProtection), String> {
    // The target is always a second invocation of this very example. Neither
    // a trace nor the command line supplies a launch target or arguments.
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let guard = BinaryProtection::open(&exe)?;
    let file = OpenOptions::new()
        .read(true)
        .share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ)
        .open(guard.path())
        .map_err(|e| e.to_string())?;
    let identity = FileIdentity::from_file(&file).ok_or("Cannot identify the local fixture")?;
    // The second open excludes writes and deletion. Check that no replacement
    // occurred between resolving the path and acquiring that handle. A trace
    // for a different build must fail before starting another process.
    if !guard.same_source(&BinaryProtection::open(guard.path())?) {
        return Err("The local fixture changed before launch".into());
    }
    if let Some(expected) = expected {
        verify_build(
            expected,
            &guard,
            file.metadata().map_err(|e| e.to_string())?.len(),
        )?;
    }
    let mut session = LiveSession::start(Target::Launch {
        program: guard.path().to_path_buf(),
        directory: guard.path().parent().map(ToOwned::to_owned),
        arguments: vec!["--arithmetic-child".into()],
        environment: Vec::new(),
    })
    .map_err(|e| e.to_string())?;
    let result = sample(&session, identity, &guard);
    session.shutdown();
    drop(file);
    result.map(|trace| (trace, guard))
}

fn sample(
    session: &LiveSession,
    identity: FileIdentity,
    guard: &BinaryProtection,
) -> Result<Trace, String> {
    let deadline = Instant::now() + Duration::from_secs(45);
    let entry = wait(session, deadline)?;
    let view = entry
        .view
        .as_ref()
        .ok_or_else(|| format!("Missing entry stop: {}", entry.message))?;
    let pc = view.runtime.as_ref().ok_or("Missing entry mapping")?;
    if pc.identity != identity || pc.address != pc.runtime_entry || entry.message != "Program entry"
    {
        return Err("The stopped image is not the launched fixture".into());
    }
    let mut modules = view
        .module_entries
        .iter()
        .filter(|(_, address)| **address == pc.runtime_entry);
    let (&base, _) = modules.next().ok_or("Main module is missing")?;
    if modules.next().is_some() {
        return Err("Ambiguous main module".into());
    }
    let rva = (arithmetic as *const () as usize)
        .checked_sub((&raw const __ImageBase) as usize)
        .and_then(|distance| u32::try_from(distance).ok())
        .ok_or("Invalid arithmetic fixture offset")?;
    let address = base
        .checked_add(u64::from(rva))
        .ok_or("Relocated address overflow")?;
    let request = |cmd| {
        session.request(cmd).map_err(|e| e.to_string())?;
        wait(session, deadline)
    };
    let first = request(Command::RunTo(address))?;
    if first
        .view
        .as_ref()
        .and_then(|v| v.runtime.as_ref())
        .is_none_or(|pc| pc.address != address || pc.identity != identity)
    {
        return Err(format!(
            "Could not reach arithmetic entry: {}",
            first.message
        ));
    }
    // Execute the two constant loads before recording. No debugger memory,
    // register edits, or recorded inputs initialize this computation.
    for _ in 0..2 {
        let step = request(Command::Step)?;
        if step.message != "Single step" {
            return Err(format!("Setup stopped: {}", step.message));
        }
    }
    request(Command::StartRecording(TraceConfig {
        max_stops: STOPS,
        ranges: Vec::new(),
    }))?;
    for _ in 1..STOPS {
        let step = request(Command::Step)?;
        if step.message != "Single step" {
            return Err(format!("Interrupted step: {}", step.message));
        }
    }
    if session.recording().active {
        request(Command::StopRecording)?;
    }
    let recording = session.recording();
    if !recording
        .binary()
        .is_some_and(|binary| guard.same_source(binary))
    {
        return Err("Recording lost the selected executable identity".into());
    }
    let mut trace = recording
        .trace
        .as_deref()
        .ok_or("No completed recording")?
        .clone();
    model::check(&trace)?;
    let done = request(Command::Resume)?;
    if done.status != Status::Ended || done.message != "Exited with status 42" {
        return Err(format!("Arithmetic result unavailable: {}", done.message));
    }
    // Retain authentic addresses and timings but remove all unrelated paths,
    // frames and registers before a capture can be written to disk.
    for stop in &mut trace.stops {
        let stop = Arc::make_mut(stop);
        stop.registers
            .retain(|(name, _)| matches!(name.as_str(), "rip" | "rax" | "rcx"));
        stop.frames.clear();
        stop.modules.clear();
        stop.modules_truncated = true;
        stop.function_delta = None;
    }
    Ok(trace)
}

#[test]
fn rerun_requires_the_recorded_build_before_launch() {
    use ghidra_rust::debugger::trace::TraceFormat;
    use sha2::{Digest, Sha256};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("comparison.dat");
    let bytes = b"fixture version A";
    std::fs::write(&path, bytes).unwrap();
    let binary = BinaryProtection::open(&path).unwrap();
    let len = bytes.len() as u64;
    let mut header = TraceHeader {
        sha256: format!("{:x}", Sha256::digest(bytes)),
        image_size: len,
        format: TraceFormat::Pe,
        pid: 1,
        started_ms: 0,
        config: TraceConfig {
            max_stops: STOPS,
            ranges: Vec::new(),
        },
        attached: false,
    };
    verify_build(&header, &binary, len).unwrap();
    assert!(verify_build(&header, &binary, len + 1).is_err());
    header.sha256 = format!("{:x}", Sha256::digest(b"fixture version B"));
    assert!(verify_build(&header, &binary, len).is_err());
}
