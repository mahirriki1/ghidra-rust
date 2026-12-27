#![cfg(feature = "test-hooks")]

use ghidra_rust::debugger::{Action, Session, State};
use std::{
    io::{self, Write},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const DESKTOP: &str = env!("CARGO_BIN_EXE_ghidra-rust");

fn settle(session: &mut Session) -> io::Result<State> {
    let deadline = Instant::now() + Duration::from_secs(8);
    while session.pending() {
        assert!(Instant::now() < deadline, "session timed out");
        session.poll()?;
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(session.state())
}

#[test]
fn simulation_enforces_stops_and_isolates_restarts() {
    let mut session = Session::start(DESKTOP.into()).unwrap();
    assert!(session.request(Action::Step).is_err());
    let State::Paused(entry) = settle(&mut session).unwrap() else {
        panic!()
    };
    assert!(session.request(Action::Pause).is_err());
    session.request(Action::Step).unwrap();
    assert!(session.request(Action::Resume).is_err());
    let State::Paused(step) = settle(&mut session).unwrap() else {
        panic!()
    };
    assert!(step.rip > entry.rip);
    session.request(Action::Resume).unwrap();
    assert_eq!(settle(&mut session).unwrap(), State::Running);
    assert!(session.request(Action::Step).is_err());
    session.request(Action::Pause).unwrap();
    let State::Paused(paused) = settle(&mut session).unwrap() else {
        panic!()
    };
    assert_ne!(paused.rax, step.rax);
    session.request(Action::Resume).unwrap();
    drop(session);
    let mut restarted = Session::start(DESKTOP.into()).unwrap();
    assert_eq!(settle(&mut restarted).unwrap(), State::Paused(entry));
    restarted.request(Action::Stop).unwrap();
    assert_eq!(settle(&mut restarted).unwrap(), State::Exited);
    assert!(restarted.request(Action::Step).is_err());
}

#[test]
fn failed_spawn_disconnects_the_session() {
    let dir = tempfile::tempdir().unwrap();
    let mut session = Session::start(dir.path().join("missing")).unwrap();
    assert!(settle(&mut session).is_err());
    assert_eq!(session.state(), State::Disconnected);
}

#[test]
fn worker_rejects_partial_oversized_and_out_of_order_commands() {
    for input in [
        vec![b'x'; 1025],
        br#"{"id":1,"body":"Start"}"#.to_vec(),
        b"{\"id\":2,\"body\":\"Start\"}\n".to_vec(),
        b"{\"id\":1,\"body\":\"Resume\"}\n".to_vec(),
    ] {
        let mut child = Command::new(DESKTOP)
            .arg("--debug-simulator")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&input).unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn unexpected_worker_exit_is_reported() {
    let mut session = Session::start("/bin/false".into()).unwrap();
    assert!(settle(&mut session).is_err());
    assert_eq!(session.state(), State::Disconnected);
    assert!(session.request(Action::Resume).is_err());
}
