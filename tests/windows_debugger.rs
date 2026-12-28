#![cfg(all(windows, target_arch = "x86_64"))]
use ghidra_rust::{
    analysis::LoadedProgram,
    debugger::windows::{BreakKind, Command, Edit, Inspect, LiveSession, Snapshot, Status, Target},
};
use std::{
    io::{BufRead, BufReader, Write},
    path::PathBuf,
    process::{self, Stdio},
    thread,
    time::{Duration, Instant},
};

fn fixture() -> PathBuf {
    std::env::var_os("GHIDRA_RUST_DEBUG_FIXTURE")
        .expect("Build tests/fixtures/windows_debug_session.c first")
        .into()
}
fn wait(s: &LiveSession) -> Snapshot {
    let start = Instant::now();
    loop {
        let state = s.snapshot();
        if !state.pending && state.status != Status::Running {
            return state;
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "timeout {:?} {}",
            state.status,
            state.message
        );
        thread::sleep(Duration::from_millis(10));
    }
}
fn request(s: &LiveSession, c: Command) -> Snapshot {
    s.request(c).unwrap();
    wait(s)
}
fn launch(arg: Option<&str>) -> LiveSession {
    let s = LiveSession::start(Target::Launch {
        program: fixture(),
        directory: None,
        arguments: arg.into_iter().map(String::from).collect(),
        environment: vec!["FIXTURE_VALUE=yes".into()],
    })
    .unwrap();
    let st = wait(&s);
    assert_eq!(st.message, "Program entry");
    s
}

#[test]
#[ignore = "requires native MSVC fixture and local Windows debugging permission"]
fn native_windows_session() {
    let program = LoadedProgram::open(fixture().to_str().unwrap()).unwrap();
    let s = launch(None);
    let first = wait(&s);
    let view = first.view.unwrap();
    assert!(view.registers.iter().any(|r| r.name == "rsp"));
    assert!(view.memory.as_ref().unwrap().bytes[0].is_some());
    assert!(!view.listing.is_empty());
    let live = view.runtime.as_ref().expect("entry mapping");
    assert!(view.module_entries.values().any(|pc| *pc == live.address));
    assert_eq!(
        live.static_address(&program.info),
        Some(program.info.entry),
        "{live:?} static identity {:?}",
        program.info.source_identity
    );
    let second = request(&s, Command::Step);
    assert_eq!(second.message, "Single step");
    let pc = second.view.unwrap().listing[0].address;
    assert_ne!(live.address, pc);
    let browsed = request(&s, Command::Inspect(Inspect::Listing(live.address)))
        .view
        .unwrap();
    assert_eq!(browsed.runtime.as_ref().unwrap().address, pc);
    assert_eq!(
        browsed.listing_runtime.as_ref().unwrap().address,
        live.address
    );
    let unmapped = request(&s, Command::Inspect(Inspect::Listing(0)))
        .view
        .unwrap();
    assert!(unmapped.listing_runtime.is_none());
    assert_eq!(unmapped.runtime.as_ref().unwrap().address, pc);
    let named = request(
        &s,
        Command::Inspect(Inspect::BreakSymbol("inspect_here".into())),
    );
    let v = named.view.unwrap();
    assert_eq!(v.breakpoints.len(), 1, "{:?}", v.warnings);
    let hit = request(&s, Command::Resume);
    assert!(hit.message.starts_with("Breakpoint"), "{}", hit.message);
    let v = hit.view.unwrap();
    assert!(v.threads.len() >= 2);
    assert!(
        v.modules
            .iter()
            .any(|(_, n)| n.to_ascii_lowercase().ends_with("version.dll"))
    );
    assert!(v.frames.len() >= 2, "{:?}", v.frames);
    assert_eq!(v.breakpoints[0].hits, 1);
    assert_eq!(s.output(), "fixture output");
    let frame = request(&s, Command::Inspect(Inspect::Frame(1)))
        .view
        .unwrap();
    assert_eq!(frame.listing[0].address, v.frames[1].address.unwrap());
    request(&s, Command::Inspect(Inspect::Frame(0)));
    let second = request(&s, Command::Finish);
    assert_eq!(second.message, "Step complete");
    let again = request(&s, Command::Resume);
    assert_eq!(again.view.unwrap().breakpoints[0].hits, 2);
    let done = request(&s, Command::Resume);
    assert_eq!(done.message, "Exited with status 42");
    let next = s.relaunch().unwrap();
    let start = wait(&next);
    assert_eq!(start.message, "Program entry");
    assert_eq!(start.view.unwrap().breakpoints[0].hits, 0);
    assert_eq!(request(&next, Command::Resume).message, "Breakpoint #1");
    assert_eq!(request(&next, Command::Terminate).message, "Terminated");
}

#[test]
#[ignore = "requires native MSVC fixture and local Windows debugging permission"]
fn exception_and_pause() {
    let s = launch(Some("exception"));
    let ex = request(&s, Command::Resume);
    assert!(ex.message.contains("0xe0123456"), "{}", ex.message);
    assert_eq!(
        request(&s, Command::Resume).message,
        "Exited with status 17"
    );
    let s = launch(Some("wait"));
    s.request(Command::Resume).unwrap();
    thread::sleep(Duration::from_millis(350));
    assert_eq!(request(&s, Command::Pause).message, "Paused");
    assert_eq!(request(&s, Command::Terminate).message, "Terminated");
}

#[test]
#[ignore = "requires native MSVC fixture and local Windows debugging permission"]
fn attach_and_detach() {
    for running in [false, true] {
        detach_fixture(running);
    }
}
fn detach_fixture(running: bool) {
    let mut child = process::Command::new(fixture())
        .arg("attach")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line.trim(), "ready");
    let s = LiveSession::start(Target::Attach(child.id())).unwrap();
    assert_eq!(wait(&s).message, "Attached");
    trace_session::record_attached(&s, child.id());
    if running {
        // The child calls inspect_here after detach. A leftover INT3 would
        // raise an unhandled exception instead of letting it exit normally.
        let b = request(
            &s,
            Command::Inspect(Inspect::BreakSymbol("inspect_here".into())),
        );
        assert_eq!(b.view.unwrap().breakpoints.len(), 1);
        s.request(Command::Resume).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while s.snapshot().status != Status::Running {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }
    }
    assert_eq!(request(&s, Command::Detach).message, "Detached");
    assert!(!s.recording().active);
    assert_eq!(s.recording().trace.unwrap().stops.len(), 1);
    child.stdin.take().unwrap().write_all(b"q\n").unwrap();
    assert!(child.wait().unwrap().success());
}

#[test]
#[ignore = "requires native MSVC fixture and local Windows debugging permission"]
fn relaunch_rejects_in_place_changes() {
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("changed fixture.exe");
    std::fs::copy(fixture(), &program).unwrap();
    let s = LiveSession::start(Target::Launch {
        program: program.clone(),
        arguments: vec![],
        directory: None,
        environment: vec![],
    })
    .unwrap();
    assert_eq!(wait(&s).message, "Program entry");
    assert_eq!(request(&s, Command::Resume).message, "Exited with status 2");
    std::fs::OpenOptions::new()
        .append(true)
        .open(&program)
        .unwrap()
        .write_all(&[0])
        .unwrap();
    let ended = wait(&s.relaunch().unwrap());
    assert_eq!(ended.status, Status::Ended);
    assert!(
        ended.message.contains("Executable changed"),
        "{}",
        ended.message
    );
}

#[path = "support/live_tools.rs"]
mod live_tools;
#[path = "support/trace_session.rs"]
mod trace_session;

#[test]
#[ignore = "requires native MSVC fixture and local Windows debugging permission"]
fn record_export_and_verify_stops() {
    trace_session::record(&launch(None), &fixture());
}

#[test]
#[ignore = "requires native MSVC fixture and local Windows debugging permission"]
fn recording_stops_without_resuming() {
    trace_session::stop(&launch(None));
}
#[test]
#[ignore = "requires local debugger fixture"]
fn preview_and_watch_live_edits() {
    live_tools::check(&launch(None));
}

fn fixture_point(s: &LiveSession) -> u64 {
    let point = request(
        s,
        Command::Inspect(Inspect::BreakSymbol("inspect_here".into())),
    )
    .view
    .unwrap();
    let bp = &point.breakpoints[0];
    request(s, Command::Inspect(Inspect::Remove(bp.id)));
    bp.address.unwrap()
}

#[test]
#[ignore = "requires native MSVC fixture and local Windows debugging permission"]
fn software_rules_and_relaunch() {
    let s = launch(None);
    let address = fixture_point(&s);
    let advanced = |kind| Inspect::Advanced {
        address,
        kind,
        condition: Some(("rcx".into(), 41)),
        ignore: 0,
        once: false,
        log: false,
    };
    let unsupported = request(&s, Command::Inspect(advanced(BreakKind::Hardware)))
        .view
        .unwrap();
    assert!(unsupported.breakpoints.is_empty() && !unsupported.warnings.is_empty());
    let set = request(&s, Command::Inspect(advanced(BreakKind::Software)))
        .view
        .unwrap();
    let rule = set.breakpoints[0].rule.as_ref().unwrap();
    // The worker calls inspect_here(40) and then inspect_here(41).
    let hit = request(&s, Command::Resume);
    assert_eq!(hit.message, "Breakpoint #1");
    let hit = hit.view.unwrap();
    assert_eq!(hit.breakpoints[0].hits, 1);
    assert!(
        hit.registers
            .iter()
            .any(|r| r.name == "rcx" && r.value == "0x0000000000000029")
    );
    assert_eq!(
        request(&s, Command::Resume).message,
        "Exited with status 42"
    );
    let next = s.relaunch().unwrap();
    let entry = wait(&next).view.unwrap();
    assert_eq!(entry.breakpoints[0].hits, 0);
    assert_eq!(entry.breakpoints[0].rule.as_ref(), Some(rule));
    assert_eq!(
        request(&next, Command::Resume).view.unwrap().breakpoints[0].hits,
        1
    );
    assert_eq!(request(&next, Command::Terminate).message, "Terminated");
}

#[test]
#[ignore = "requires native MSVC fixture and local Windows debugging permission"]
fn skip_and_one_shot_logpoints() {
    for log in [false, true] {
        let s = launch(None);
        let address = fixture_point(&s);
        request(&s, Command::StartRecording(Default::default()));
        assert!(s.recording().active);
        request(
            &s,
            Command::Inspect(Inspect::Advanced {
                address,
                kind: BreakKind::Software,
                condition: None,
                ignore: u32::from(!log),
                once: true,
                log,
            }),
        );
        if !log {
            let hit = request(&s, Command::Resume);
            assert_eq!(hit.message, "Breakpoint #1");
            let view = hit.view.unwrap();
            assert!(view.breakpoints.is_empty());
            let rcx = view.registers.iter().find(|r| r.name == "rcx").unwrap();
            assert_eq!(rcx.value, "0x0000000000000029");
        }
        assert_eq!(
            request(&s, Command::Resume).message,
            "Exited with status 42"
        );
        assert_eq!(s.output().matches("Logpoint #").count(), usize::from(log));
        let ended = s.recording();
        assert!(!ended.active);
        let trace = ended.trace.unwrap();
        assert_eq!(trace.stops.len(), if log { 1 } else { 2 });
        assert!(trace.stops.iter().all(|stop| !stop.stepped_from_previous));
        let next = s.relaunch().unwrap();
        assert!(wait(&next).view.unwrap().breakpoints.is_empty());
        assert!(next.recording().trace.is_none());
        assert_eq!(request(&next, Command::Terminate).message, "Terminated");
    }
}

#[test]
#[ignore = "requires native MSVC fixture and local Windows debugging permission"]
fn run_to_cursor_interruption_and_failed_resume() {
    let s = launch(None);
    let address = fixture_point(&s);
    let listing = request(&s, Command::Inspect(Inspect::Listing(address)))
        .view
        .unwrap();
    let next = listing.listing[1].address;
    request(&s, Command::Inspect(Inspect::BreakAt(address)));
    let preview = request(
        &s,
        Command::Inspect(Inspect::Preview(Edit::Register("rax".into(), 42))),
    )
    .view
    .unwrap();
    assert!(preview.tools.preview.is_some());
    let duplicate = request(&s, Command::RunTo(address)).view.unwrap();
    assert!(!duplicate.warnings.is_empty());
    assert!(duplicate.tools.preview.is_none());
    assert_eq!(request(&s, Command::RunTo(next)).message, "Breakpoint #1");
    // The interrupted temporary destination must not survive a plain resume.
    let again = request(&s, Command::Resume);
    assert_eq!(again.message, "Breakpoint #1");
    assert_eq!(again.view.unwrap().breakpoints[0].hits, 2);
    let reached = request(&s, Command::RunTo(next));
    assert_eq!(reached.message, "Step complete");
    assert_eq!(reached.view.unwrap().listing[0].address, next);
    assert_eq!(
        request(&s, Command::Resume).message,
        "Exited with status 42"
    );
}
