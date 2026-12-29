//! Exercise the same capture and archival contract in both native debuggers.
use super::{Command, LiveSession, Status, wait};
use ghidra_rust::{
    analysis::LoadedProgram,
    debugger::{
        live::Inspect,
        trace::{MemoryRange, TraceConfig, coverage, store},
    },
    headless::CancellationToken,
    session::BinaryProtection,
};
use std::{path::Path, sync::Arc};

pub fn record_attached(session: &LiveSession, pid: u32) {
    session
        .request(Command::StartRecording(Default::default()))
        .unwrap();
    let paused = wait(session);
    let recording = session.recording();
    assert!(recording.active, "{:?}", recording.message);
    let trace = recording.trace.unwrap();
    assert!(trace.header.attached);
    assert_eq!(trace.header.pid, pid);
    assert_eq!(trace.stops.len(), 1);
    assert_eq!(trace.stops[0].tid, paused.view.unwrap().thread);
    assert!(trace.stops[0].memory.is_empty());
}

pub fn record(session: &LiveSession, path: &Path) {
    let initial = wait(session);
    let Status::Paused(regs) = initial.status else {
        panic!("{}", initial.message)
    };
    let first_view = initial.view.unwrap();
    assert!(session.recording().trace.is_none());
    let send = |cmd| {
        session.request(cmd).unwrap();
        wait(session)
    };
    // Inspect a different listing first. The trace must still capture RIP.
    send(Command::Inspect(Inspect::Listing(
        first_view.listing[1].address,
    )));
    let config = TraceConfig {
        max_stops: 3,
        ranges: vec![
            MemoryRange {
                address: None,
                length: 8,
            },
            MemoryRange {
                address: Some(regs.rip),
                length: 1,
            },
            MemoryRange {
                address: Some(0),
                length: 4,
            },
        ],
    };
    let recording = send(Command::StartRecording(config.clone()));
    assert_eq!(recording.status, initial.status);
    let state = session.recording();
    assert!(state.active, "{:?}", state.message);
    let first = state.trace.as_ref().unwrap();
    assert_eq!(Some(first.header.pid), initial.pid);
    assert_eq!(first.stops.len(), 1);
    let sample = &first.stops[0];
    assert_eq!(sample.rip, regs.rip);
    assert_eq!(sample.tid, first_view.thread);
    assert_eq!(sample.bytes, first_view.listing[0].bytes);
    assert!(sample.image.is_some());
    assert!(!sample.registers.is_empty() && !sample.modules.is_empty());
    assert_eq!(sample.memory[0].address, regs.rsp);
    assert_eq!(sample.memory[0].bytes.as_ref().unwrap().len(), 8);
    assert_eq!(sample.memory[1].bytes, Some(vec![sample.bytes[0]]));
    assert_eq!(sample.memory[2].bytes, None);
    assert!(
        session
            .request(Command::StartRecording(config.clone()))
            .is_err()
    );
    send(Command::Inspect(Inspect::Memory(None)));
    assert_eq!(session.recording().trace.unwrap().stops.len(), 1);
    let step = send(Command::Step);
    assert!(matches!(step.status, Status::Paused(_)), "{}", step.message);
    send(Command::Inspect(Inspect::BreakSymbol(
        "inspect_here".into(),
    )));
    let hit = send(Command::Resume);
    assert!(matches!(hit.status, Status::Paused(_)), "{}", hit.message);
    let full = session.recording();
    assert!(!full.active, "{:?}", full.message);
    let trace = full.trace.as_ref().unwrap();
    assert_eq!(trace.stops.len(), 3, "{:?}", full.message);
    assert!(
        trace.stops[1].stepped_from_previous,
        "{}",
        trace.stops[1].reason
    );
    assert!(!trace.stops[2].stepped_from_previous);
    assert!(!trace.stops[2].frames.is_empty());
    assert!(Arc::ptr_eq(&first.stops[0], &trace.stops[0]));
    assert_eq!(first.stops.len(), 1, "a reader keeps a frozen stop list");
    assert!(session.request(Command::StartRecording(config)).is_err());
    send(Command::Step);
    assert_eq!(send(Command::Terminate).status, Status::Ended);
    assert_eq!(session.recording().trace.as_ref(), Some(trace));

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("stops.grtrace");
    let source = BinaryProtection::open(path).unwrap();
    assert!(source.same_source(full.binary().unwrap()));
    store::save(&file, trace, true, std::slice::from_ref(&source)).unwrap();
    let mut history = store::load(&file).unwrap();
    assert_eq!(&history, trace.as_ref());
    let image = LoadedProgram::open(path.to_str().unwrap()).unwrap();
    let entry = image.info.entry;
    let bound = source.bind_snapshot(&image.info).unwrap();
    drop(image);
    let analyze = |trace: &_| {
        coverage::analyze_with_executable(
            trace,
            &bound,
            None,
            &CancellationToken::default(),
            Path::new(env!("CARGO_BIN_EXE_ghidra-rust")),
        )
    };
    // A frozen first stop and the full run must use one worker snapshot,
    // without sharing their counts or inferring the run-to-breakpoint gap.
    let (observed, baseline) = coverage::analyze_pair_with_executable(
        &history,
        Some(first),
        &bound,
        None,
        &CancellationToken::default(),
        Path::new(env!("CARGO_BIN_EXE_ghidra-rust")),
    )
    .unwrap();
    let baseline = baseline.unwrap();
    assert_eq!(baseline.locations, [Some((entry, entry))]);
    assert_eq!(baseline.instructions, [(entry, 1)].into());
    assert!(baseline.branches.is_empty());
    assert_eq!(observed.branch_to[1], None);
    assert_eq!(observed.locations[0], Some((entry, entry)));
    assert_eq!(observed.instructions.get(&entry), Some(&1));
    assert!(observed.matched >= 2, "{observed:?}");
    assert_eq!(
        observed.functions.values().sum::<u64>(),
        observed.matched as u64
    );
    assert_eq!(
        observed.blocks.values().sum::<u64>(),
        observed.matched as u64
    );
    Arc::make_mut(&mut history.stops[0]).bytes[0] ^= 1;
    assert_eq!(analyze(&history).unwrap().locations[0], None);
    history.header.sha256 = "0".repeat(64);
    assert!(analyze(&history).is_err());
    assert!(
        coverage::analyze_pair_with_executable(
            first,
            Some(&history),
            &bound,
            None,
            &CancellationToken::default(),
            Path::new(env!("CARGO_BIN_EXE_ghidra-rust")),
        )
        .is_err()
    );
    bound.verify_current_snapshot().unwrap();
}

pub fn stop(session: &LiveSession) {
    let send = |cmd| {
        session.request(cmd).unwrap();
        wait(session)
    };
    assert!(session.request(Command::StopRecording).is_err());
    assert!(
        session
            .request(Command::StartRecording(TraceConfig {
                max_stops: 0,
                ..Default::default()
            }))
            .is_err()
    );
    send(Command::StartRecording(TraceConfig::default()));
    assert!(session.recording().active);
    send(Command::StopRecording);
    let recorded = session.recording();
    assert!(!recorded.active);
    let trace = recorded.trace.unwrap();
    assert!(trace.stops[0].memory.is_empty());
    send(Command::Step);
    assert_eq!(send(Command::Terminate).status, Status::Ended);
    assert_eq!(session.recording().trace.unwrap(), trace);
}
