#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use ghidra_rust::debugger::linux::{Command, LiveSession, Snapshot, Status, Target};
use std::{
    process, thread,
    time::{Duration, Instant},
};

fn wait(session: &LiveSession) -> Snapshot {
    let now = Instant::now();
    loop {
        let s = session.snapshot();
        if !s.pending && s.status != Status::Running {
            return s;
        }
        assert!(now.elapsed() < Duration::from_secs(20), "{s:?}");
        thread::sleep(Duration::from_millis(10));
    }
}
fn launch(path: &str, args: &[&str]) -> Target {
    Target::Launch {
        program: path.into(),
        directory: None,
        arguments: args.iter().map(|s| s.to_string()).collect(),
        environment: vec![],
    }
}

#[test]
fn reject_invalid_configuration() {
    for target in [
        Target::Attach(0),
        Target::Attach(process::id()),
        launch("relative", &[]),
        launch("/bin/true", &["x\n-exec-run"]),
    ] {
        assert!(LiveSession::start(target).is_err());
    }
}

#[test]
#[ignore = "requires local GDB and permission to trace the child"]
fn launch_step_and_exit() {
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("test fixture");
    assert!(
        process::Command::new("gcc")
            .args(["-fPIE", "-pie", "-g", "tests/fixtures/sample.c", "-o"])
            .arg(&program)
            .status()
            .unwrap()
            .success()
    );
    let session = LiveSession::start(launch(program.to_str().unwrap(), &[])).unwrap();
    let start = wait(&session);
    let Status::Paused(r) = start.status else {
        panic!("{start:?}")
    };
    let mapping = start
        .view
        .as_ref()
        .unwrap()
        .runtime
        .as_ref()
        .expect("executable RIP mapping");
    let data = std::fs::read(&program).unwrap();
    assert_eq!(
        &data[mapping.offset as usize..][..mapping.bytes.len()],
        mapping.bytes
    );
    assert_eq!(mapping.address, r.rip);
    assert_eq!(
        Some(mapping.identity),
        ghidra_rust::model::FileIdentity::from_file(&std::fs::File::open(&program).unwrap())
    );
    let maps = std::fs::read_to_string(format!("/proc/{}/maps", start.pid.unwrap())).unwrap();
    assert!(maps.lines().any(
        |line| line.ends_with("test fixture") && line.contains("r-x") && {
            let (lo, hi) = line
                .split_whitespace()
                .next()
                .unwrap()
                .split_once('-')
                .unwrap();
            (u64::from_str_radix(lo, 16).unwrap()..u64::from_str_radix(hi, 16).unwrap())
                .contains(&r.rip)
        }
    ));
    assert!(session.request(Command::Detach).is_err());
    for cmd in [Command::Step, Command::Next] {
        session.request(cmd).unwrap();
        let next = wait(&session);
        assert!(
            matches!(next.status,Status::Paused(regs) if regs.rip!=r.rip),
            "{next:?}"
        );
    }
    session.request(Command::Resume).unwrap();
    let end = wait(&session);
    assert_eq!(end.status, Status::Ended, "{end:?}");
    assert!(end.message.starts_with("Exited"), "{end:?}");
    assert!(!session.output().is_empty());
}

#[test]
#[ignore = "requires local GDB and permission to trace the child"]
fn output_is_not_control_traffic() {
    let session = LiveSession::start(launch(
        "/usr/bin/printf",
        &["%s|%s", "*stopped,reason=exited", "hello world"],
    ))
    .unwrap();
    let start = wait(&session);
    assert!(matches!(start.status, Status::Paused(_)), "{start:?}");
    session.request(Command::Resume).unwrap();
    let end = wait(&session);
    assert_eq!(end.message, "Exited with status 0");
    assert_eq!(session.output(), "*stopped,reason=exited|hello world");
}

#[test]
#[ignore = "requires local GDB and permission to trace the child"]
fn pause_and_terminate() {
    let session = LiveSession::start(launch("/usr/bin/sleep", &["30"])).unwrap();
    let start = wait(&session);
    assert!(matches!(start.status, Status::Paused(_)), "{start:?}");
    session.request(Command::Resume).unwrap();
    let now = Instant::now();
    while session.snapshot().status != Status::Running {
        assert!(now.elapsed() < Duration::from_secs(3));
        thread::sleep(Duration::from_millis(10));
    }
    session.request(Command::Pause).unwrap();
    let paused = wait(&session);
    assert!(matches!(paused.status, Status::Paused(_)), "{paused:?}");
    session.request(Command::Terminate).unwrap();
    assert_eq!(wait(&session).message, "Terminated");
}

fn fixture(dir: &std::path::Path) -> std::path::PathBuf {
    let path = dir.join("debug_session");
    assert!(
        process::Command::new("gcc")
            .args([
                "-g",
                "-O0",
                "-pthread",
                "tests/fixtures/debug_session.c",
                "-o"
            ])
            .arg(&path)
            .status()
            .unwrap()
            .success()
    );
    path
}

#[test]
#[ignore = "requires local GDB and permission to trace the child"]
fn signal_step_out_and_exit_code() {
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("marker"), []).unwrap();
    let session = LiveSession::start(Target::Launch {
        program: fixture(temp.path()),
        arguments: vec![],
        directory: Some(temp.path().into()),
        environment: vec!["FIXTURE_VALUE=two words".into()],
    })
    .unwrap();
    let start = wait(&session);
    assert!(matches!(start.status, Status::Paused(_)), "{start:?}");
    session.request(Command::Resume).unwrap();
    let stopped = wait(&session);
    assert!(stopped.message.contains("SIGTRAP"), "{stopped:?}");
    assert!(session.output().contains("two words"));
    session.request(Command::Finish).unwrap();
    let returned = wait(&session);
    assert_ne!(returned.status, stopped.status, "{returned:?}");
    session.request(Command::Resume).unwrap();
    assert_eq!(wait(&session).message, "Exited with status 42");
}

#[test]
#[ignore = "requires local GDB and permission to trace the cooperating child"]
fn detach_keeps_attached_process_alive() {
    use std::io::{BufRead, BufReader, Write};
    let temp = tempfile::tempdir().unwrap();
    let mut child = process::Command::new(fixture(temp.path()))
        .arg("attach")
        .stdin(process::Stdio::piped())
        .stdout(process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut ready = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    assert_eq!(ready, "ready\n");
    let session = LiveSession::start(Target::Attach(child.id())).unwrap();
    let attached = wait(&session);
    assert!(matches!(attached.status, Status::Paused(_)), "{attached:?}");
    assert_eq!(attached.pid, Some(child.id()));
    assert!(session.request(Command::Terminate).is_err());
    trace_session::record_attached(&session, child.id());
    session.request(Command::Detach).unwrap();
    assert_eq!(wait(&session).message, "Detached");
    assert!(!session.recording().active);
    assert_eq!(session.recording().trace.unwrap().stops.len(), 1);
    child.stdin.take().unwrap().write_all(b"q").unwrap();
    assert!(child.wait().unwrap().success());
}

#[test]
#[ignore = "requires local GDB and permission to trace the child"]
fn dropping_a_running_session_reaps_the_launched_process() {
    let session = LiveSession::start(launch("/usr/bin/sleep", &["30"])).unwrap();
    let start = wait(&session);
    assert_eq!(start.message, "Program entry");
    let path = std::path::PathBuf::from(format!("/proc/{}", start.pid.unwrap()));
    session.request(Command::Resume).unwrap();
    let now = Instant::now();
    while session.snapshot().status != Status::Running {
        assert!(now.elapsed() < Duration::from_secs(3));
        thread::sleep(Duration::from_millis(10));
    }
    drop(session);
    while path.exists() {
        assert!(
            now.elapsed() < Duration::from_secs(5),
            "Target survived debugger shutdown"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
#[ignore = "requires local GDB and permission to trace the child"]
fn inspect_nested_calls_and_manage_live_breakpoints() {
    use ghidra_rust::debugger::linux::Inspect::*;
    let temp = tempfile::tempdir().unwrap();
    let session =
        LiveSession::start(launch(fixture(temp.path()).to_str().unwrap(), &["threads"])).unwrap();
    let check = |snapshot: Snapshot| {
        let view = snapshot
            .view
            .unwrap_or_else(|| panic!("{}", snapshot.message));
        assert!(view.warnings.is_empty(), "{:?}", view.warnings);
        view
    };
    let inspect = |action| {
        session.request(Command::Inspect(action)).unwrap();
        check(wait(&session))
    };
    let entry = check(wait(&session));
    assert!(!entry.listing.is_empty());
    for name in ["rax", "rsp", "rip", "eflags", "st0", "xmm0", "xmm15"] {
        assert!(
            entry
                .registers
                .iter()
                .any(|r| r.name == name && r.value.starts_with("0x")),
            "missing {name}"
        );
    }
    let address = entry.listing[1].address;
    let at = inspect(BreakAt(address));
    let bp = &at.breakpoints[0];
    assert_eq!(bp.address, Some(address));
    assert!(!inspect(Enable(bp.id, false)).breakpoints[0].enabled);
    assert!(inspect(Enable(bp.id, true)).breakpoints[0].enabled);
    assert!(inspect(Remove(bp.id)).breakpoints.is_empty());
    let pending = inspect(BreakSymbol("not_loaded_yet".into()));
    assert!(pending.breakpoints[0].pending);
    inspect(Remove(pending.breakpoints[0].id));
    let symbol = inspect(BreakSymbol("inspect_here".into()));
    assert_eq!(symbol.breakpoints.len(), 1);
    session.request(Command::Resume).unwrap();
    let hit = check(wait(&session));
    assert_eq!(hit.breakpoints[0].hits, 1);
    assert_eq!(hit.frames[0].function, "inspect_here");
    assert_eq!(hit.frames[1].function, "worker");
    assert_eq!(hit.threads.len(), 2);
    assert!(hit.memory.as_ref().unwrap().bytes[0].is_some());
    let caller = inspect(Frame(1));
    assert_eq!(caller.listing[0].address, hit.frames[1].address.unwrap());
    assert_eq!(caller.frame, 1);
    assert_eq!(inspect(Thread(entry.thread)).thread, entry.thread);
    let active = inspect(Thread(hit.thread));
    assert_eq!(active.frame, 0);
    assert_eq!(active.thread, hit.thread);
    let unreadable = inspect(Memory(Some(0)));
    assert!(
        unreadable
            .memory
            .as_ref()
            .unwrap()
            .bytes
            .iter()
            .all(Option::is_none)
    );
    let stack = inspect(Memory(None));
    assert!(stack.memory.as_ref().unwrap().follow_stack);
    session.request(Command::Resume).unwrap();
    let again = check(wait(&session));
    assert_eq!(again.breakpoints[0].hits, 2);
    assert!(again.registers.iter().any(|r| r.name == "rdi" && r.changed));
    assert!(again.memory.as_ref().unwrap().changed.contains(&true));
    inspect(Remove(again.breakpoints[0].id));
    session.request(Command::Resume).unwrap();
    assert_eq!(wait(&session).message, "Exited with status 0");
}

#[test]
#[ignore = "requires local GDB and permission to trace the child"]
fn relaunch_rebinds_breakpoints_and_rejects_a_replaced_image() {
    use ghidra_rust::debugger::linux::Inspect::*;
    let temp = tempfile::tempdir().unwrap();
    let program = fixture(temp.path());
    let session = LiveSession::start(launch(program.to_str().unwrap(), &["threads"])).unwrap();
    let entry = wait(&session).view.unwrap();
    let pc = entry.listing[1].address;
    let delta = pc - entry.listing[0].address;
    session.request(Command::Inspect(BreakAt(pc))).unwrap();
    let saved = wait(&session).view.unwrap();
    assert_eq!(saved.breakpoints[0].address, Some(pc));
    session
        .request(Command::Inspect(BreakSymbol("worker".into())))
        .unwrap();
    let id = wait(&session).view.unwrap().breakpoints[1].id;
    session
        .request(Command::Inspect(Enable(id, false)))
        .unwrap();
    assert!(!wait(&session).view.unwrap().breakpoints[1].enabled);
    session.request(Command::Terminate).unwrap();
    assert_eq!(wait(&session).message, "Terminated");
    let second = session.relaunch().unwrap();
    let start = wait(&second);
    let view = start.view.as_ref().expect(&start.message);
    let expected = view.listing[0].address + delta;
    assert_eq!(view.breakpoints[0].address, Some(expected));
    assert!(!view.breakpoints[1].enabled);
    second.request(Command::Resume).unwrap();
    let hit = wait(&second);
    assert!(
        matches!(hit.status,Status::Paused(r) if r.rip==expected),
        "{hit:?}"
    );
    second.request(Command::Resume).unwrap();
    assert_eq!(wait(&second).message, "Exited with status 0");
    std::fs::rename(&program, temp.path().join("old")).unwrap();
    std::fs::copy(temp.path().join("old"), &program).unwrap();
    let rejected = second.relaunch().unwrap();
    assert!(wait(&rejected).message.contains("Executable changed"));
}

#[path = "support/live_tools.rs"]
mod live_tools;
#[path = "support/trace_session.rs"]
mod trace_session;

#[test]
#[ignore = "requires local GDB and permission to trace the child"]
fn record_export_and_verify_stops() {
    let dir = tempfile::tempdir().unwrap();
    let path = fixture(dir.path());
    let session = LiveSession::start(launch(path.to_str().unwrap(), &["policies"])).unwrap();
    trace_session::record(&session, &path);
}

#[test]
#[ignore = "requires local GDB and permission to trace the child"]
fn recorded_loop_distinguishes_taken_and_fallthrough_steps() {
    use ghidra_rust::{
        analysis::LoadedProgram, debugger::trace::coverage, headless::CancellationToken,
        session::BinaryProtection,
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("two_iterations");
    assert!(
        process::Command::new("gcc")
            .args(["-nostdlib", "-no-pie", "tests/fixtures/debug_trace.S", "-o"])
            .arg(&path)
            .status()
            .unwrap()
            .success()
    );
    let session = LiveSession::start(launch(path.to_str().unwrap(), &[])).unwrap();
    let start = wait(&session);
    let code = &start.view.as_ref().unwrap().listing;
    let (entry, body, jump, exit) = (
        code[0].address,
        code[1].address,
        code[2].address,
        code[3].address,
    );
    session
        .request(Command::StartRecording(Default::default()))
        .unwrap();
    wait(&session);
    for expected in [body, jump, body, jump, exit] {
        session.request(Command::Step).unwrap();
        let stop = wait(&session);
        assert!(
            matches!(stop.status, Status::Paused(r) if r.rip == expected),
            "{stop:?}"
        );
    }
    session.request(Command::Resume).unwrap();
    assert_eq!(wait(&session).message, "Exited with status 0");
    let recording = session.recording();
    let trace = recording.trace.unwrap();
    assert_eq!(trace.stops.len(), 6);
    let info = LoadedProgram::open(path.to_str().unwrap()).unwrap().info;
    let bound = BinaryProtection::open(&path)
        .unwrap()
        .bind_snapshot(&info)
        .unwrap();
    let result = coverage::analyze_with_executable(
        &trace,
        &bound,
        None,
        &CancellationToken::default(),
        std::path::Path::new(env!("CARGO_BIN_EXE_ghidra-rust")),
    )
    .unwrap();
    assert_eq!(result.functions, [(entry, 6)].into(), "{result:?}");
    assert_eq!(result.instructions[&jump], 2);
    assert_eq!(result.blocks[&(entry, body)], 4);
    assert_eq!(result.branches[&(jump, body)], 1);
    assert_eq!(result.branches[&(jump, exit)], 1);
    assert_eq!(result.branch_to[2], Some(body));
    assert_eq!(result.branch_to[4], Some(exit));
    assert_eq!(result.branch_to[5], None);
}

#[test]
#[ignore = "requires local GDB and permission to trace the child"]
fn recording_stops_without_resuming() {
    let dir = tempfile::tempdir().unwrap();
    let path = fixture(dir.path());
    let session = LiveSession::start(launch(path.to_str().unwrap(), &["policies"])).unwrap();
    wait(&session);
    trace_session::stop(&session);
}
#[test]
#[ignore = "requires local debugger fixture"]
fn preview_and_watch_live_edits() {
    let dir = tempfile::tempdir().unwrap();
    live_tools::check(
        &LiveSession::start(launch(fixture(dir.path()).to_str().unwrap(), &["threads"])).unwrap(),
    );
}

#[test]
#[ignore = "requires local GDB and x64 hardware watchpoints"]
fn advanced_breakpoint_policies() {
    use ghidra_rust::debugger::live::{BreakKind, Inspect};
    let dir = tempfile::tempdir().unwrap();
    let s =
        LiveSession::start(launch(fixture(dir.path()).to_str().unwrap(), &["threads"])).unwrap();
    let run = |cmd| {
        s.request(cmd).unwrap();
        let state = wait(&s);
        let v = state.view.unwrap_or_else(|| panic!("{}", state.message));
        assert!(v.warnings.is_empty(), "{:?}", v.warnings);
        v
    };
    let first = wait(&s).view.unwrap();
    let bp = run(Command::Inspect(Inspect::BreakSymbol(
        "inspect_here".into(),
    )));
    let b = &bp.breakpoints[0];
    let pc = b.address.unwrap();
    run(Command::Inspect(Inspect::Remove(b.id)));
    let addr = first.memory.as_ref().unwrap().address;
    for kind in [BreakKind::Write, BreakKind::Read, BreakKind::Access] {
        let v = run(Command::Inspect(Inspect::Advanced {
            kind,
            address: addr,
            condition: None,
            ignore: 0,
            once: false,
            log: false,
        }));
        run(Command::Inspect(Inspect::Remove(v.breakpoints[0].id)));
    }
    run(Command::Inspect(Inspect::Advanced {
        address: pc,
        kind: BreakKind::Hardware,
        condition: Some(("rdi".into(), 42)),
        ignore: 0,
        once: true,
        log: false,
    }));
    let hit = run(Command::Resume);
    assert_eq!(hit.listing[0].address, pc);
    assert!(hit.breakpoints.is_empty());
    let next = hit.listing[1].address;
    assert_eq!(run(Command::RunTo(next)).listing[0].address, next);
    s.request(Command::Terminate).unwrap();
    wait(&s);
}

#[test]
#[ignore = "requires local GDB and x64 hardware watchpoints"]
fn watchpoints_stop_on_real_reads_and_writes() {
    use ghidra_rust::debugger::live::{BreakKind, Inspect};
    let dir = tempfile::tempdir().unwrap();
    let path = fixture(dir.path());
    for (kind, reason) in [
        (BreakKind::Write, "watchpoint-trigger"),
        (BreakKind::Read, "read-watchpoint-trigger"),
        (BreakKind::Access, "access-watchpoint-trigger"),
    ] {
        let s = LiveSession::start(launch(path.to_str().unwrap(), &["policies"])).unwrap();
        let run = |cmd| {
            s.request(cmd).unwrap();
            wait(&s)
        };
        wait(&s);
        let bp = run(Command::Inspect(Inspect::BreakSymbol("watch_here".into())))
            .view
            .unwrap();
        let hit = run(Command::Resume).view.unwrap();
        assert_eq!(hit.frames[0].function, "watch_here");
        let arg = &hit
            .registers
            .iter()
            .find(|r| r.name == "rdi")
            .unwrap()
            .value;
        let address = u64::from_str_radix(arg.trim_start_matches("0x"), 16).unwrap();
        run(Command::Inspect(Inspect::Remove(bp.breakpoints[0].id)));
        let point = run(Command::Inspect(Inspect::Advanced {
            kind,
            address,
            condition: None,
            ignore: 0,
            once: false,
            log: false,
        }))
        .view
        .unwrap();
        assert!(point.warnings.is_empty(), "{:?}", point.warnings);
        let watched = &point.breakpoints[0];
        assert_eq!(watched.address, Some(address));
        assert_eq!(watched.rule.as_ref().unwrap().kind, kind);
        let stopped = run(Command::Resume);
        assert_eq!(stopped.message, reason, "{kind:?}");
        let stopped = stopped.view.unwrap();
        assert_eq!(stopped.breakpoints[0].hits, 1);
        let bytes = run(Command::Inspect(Inspect::Memory(Some(address))))
            .view
            .unwrap();
        assert_eq!(bytes.memory.as_ref().unwrap().bytes[0], Some(7));
        run(Command::Inspect(Inspect::Remove(watched.id)));
        assert_eq!(run(Command::Resume).message, "Exited with status 51");
    }
}

#[test]
#[ignore = "requires local GDB and permission to trace the child"]
fn skip_once_log_and_interrupted_cursor_are_session_scoped() {
    use ghidra_rust::debugger::live::{BreakKind, Inspect};
    let dir = tempfile::tempdir().unwrap();
    let path = fixture(dir.path());
    let s = LiveSession::start(launch(path.to_str().unwrap(), &["policies"])).unwrap();
    let run = |cmd| {
        s.request(cmd).unwrap();
        wait(&s)
    };
    let inspect = |action| run(Command::Inspect(action)).view.unwrap();
    let entry = wait(&s).view.unwrap();
    // GDB cannot plant the cursor breakpoint on the unmapped null page.
    // A subsequent real breakpoint must still be usable.
    let failed = run(Command::RunTo(0));
    assert!(matches!(failed.status, Status::Paused(r) if r.rip == entry.listing[0].address));
    let symbol = inspect(Inspect::BreakSymbol("inspect_here".into()));
    let bp = &symbol.breakpoints[0];
    let pc = bp.address.unwrap();
    assert!(!inspect(Inspect::BreakAt(pc)).warnings.is_empty());
    assert!(run(Command::RunTo(pc)).message.contains("already exists"));
    assert!(
        run(Command::RunTo(entry.listing[0].address))
            .message
            .contains("Already at")
    );
    let cursor = inspect(Inspect::Listing(pc)).listing[1].address;
    let stop = run(Command::RunTo(cursor)).view.unwrap();
    assert_eq!(stop.listing[0].address, pc);
    assert_eq!(stop.breakpoints.len(), 1);
    inspect(Inspect::Remove(bp.id));
    let point = inspect(Inspect::Advanced {
        kind: BreakKind::Software,
        address: pc,
        condition: None,
        ignore: 1,
        once: true,
        log: false,
    });
    assert_eq!(point.breakpoints[0].rule.as_ref().unwrap().ignore, 1);
    let skipped = run(Command::Resume).view.unwrap();
    assert_eq!(skipped.listing[0].address, pc);
    assert!(skipped.breakpoints.is_empty());
    let arg = &skipped
        .registers
        .iter()
        .find(|r| r.name == "rdi")
        .unwrap()
        .value;
    assert_eq!(
        u64::from_str_radix(arg.trim_start_matches("0x"), 16).unwrap(),
        43
    );
    assert_eq!(run(Command::Resume).message, "Exited with status 51");
    assert!(s.can_relaunch());

    let second = s.relaunch().unwrap();
    let inspect = |action| {
        second.request(Command::Inspect(action)).unwrap();
        wait(&second).view.unwrap()
    };
    wait(&second);
    let point = inspect(Inspect::BreakSymbol("inspect_here".into()));
    let pc = point.breakpoints[0].address.unwrap();
    inspect(Inspect::Remove(point.breakpoints[0].id));
    let logs = inspect(Inspect::Advanced {
        kind: BreakKind::Software,
        address: pc,
        condition: None,
        ignore: 0,
        once: true,
        log: true,
    });
    let id = logs.breakpoints[0].id;
    assert!(logs.breakpoints[0].rule.as_ref().unwrap().log);
    inspect(Inspect::BreakSymbol("watch_here".into()));
    second
        .request(Command::StartRecording(Default::default()))
        .unwrap();
    wait(&second);
    assert!(second.recording().active);
    second.request(Command::Resume).unwrap();
    let stopped = wait(&second).view.unwrap();
    assert_eq!(stopped.frames[0].function, "watch_here");
    assert_eq!(stopped.breakpoints.len(), 1);
    assert_eq!(
        second.output().matches(&format!("Logpoint #{id} ")).count(),
        1
    );
    second.request(Command::Resume).unwrap();
    assert_eq!(wait(&second).message, "Exited with status 51");
    let ended = second.recording();
    assert!(!ended.active);
    let trace = ended.trace.unwrap();
    assert_eq!(trace.stops.len(), 2, "auto-continued logpoint stays hidden");
    assert_eq!(trace.stops[1].rip, stopped.listing[0].address);
    assert!(!trace.stops[1].stepped_from_previous);
    assert!(second.can_relaunch());
}

#[test]
#[ignore = "requires local GDB and permission to trace the child"]
fn cursor_obeys_capacity_and_advanced_points_never_relaunch_as_plain() {
    use ghidra_rust::debugger::live::{BreakKind, Inspect};
    let dir = tempfile::tempdir().unwrap();
    let path = fixture(dir.path());
    let s = LiveSession::start(launch(path.to_str().unwrap(), &["policies"])).unwrap();
    let entry = wait(&s).view.unwrap();
    let inspect = |action| {
        s.request(Command::Inspect(action)).unwrap();
        wait(&s).view.unwrap()
    };
    let first = inspect(Inspect::Advanced {
        kind: BreakKind::Software,
        address: entry.listing[1].address,
        condition: None,
        ignore: 1,
        once: false,
        log: false,
    });
    let id = first.breakpoints[0].id;
    inspect(Inspect::Enable(id, false));
    for i in 1..64 {
        let added = inspect(Inspect::BreakSymbol(format!("pending_{i}")));
        assert!(added.warnings.is_empty(), "{:?}", added.warnings);
    }
    let pc = entry.listing[2].address;
    s.request(Command::RunTo(pc)).unwrap();
    let full = wait(&s);
    assert!(full.message.contains("64 breakpoint limit"));
    assert_eq!(full.view.unwrap().breakpoints.len(), 64);
    let denied = inspect(Inspect::BreakAt(pc));
    assert!(!denied.warnings.is_empty());
    let points = inspect(Inspect::Remove(denied.breakpoints[1].id));
    assert_eq!(points.breakpoints.len(), 63);
    assert_eq!(points.breakpoints[0].rule.as_ref().unwrap().ignore, 1);
    s.request(Command::Terminate).unwrap();
    assert_eq!(wait(&s).message, "Terminated");
    assert!(!s.can_relaunch());
}
