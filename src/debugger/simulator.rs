use super::X64Registers;
use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, Read, Write};

#[derive(Debug, Copy, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Action {
    Start,
    Resume,
    Pause,
    Step,
    Stop,
}

#[derive(Debug, Copy, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum State {
    Disconnected,
    Paused(X64Registers),
    Running,
    Exited,
}

impl State {
    pub fn allows(self, action: Action) -> bool {
        matches!(
            (self, action),
            (Self::Disconnected, Action::Start)
                | (
                    Self::Paused(_),
                    Action::Resume | Action::Step | Action::Stop
                )
                | (Self::Running, Action::Pause | Action::Stop)
        )
    }

    pub(super) fn accepts(self, action: Action, next: Self) -> bool {
        self.allows(action)
            && matches!(
                (action, next),
                (
                    Action::Start | Action::Pause | Action::Step,
                    Self::Paused(_)
                ) | (Action::Resume, Self::Running)
                    | (Action::Stop, Self::Exited)
            )
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Frame<T> {
    pub(super) id: u64,
    pub(super) body: T,
}

pub(super) fn read_frame<T: serde::de::DeserializeOwned>(
    input: &mut impl BufRead,
) -> io::Result<Option<Frame<T>>> {
    let mut bytes = Vec::new();
    if input.take(1024).read_until(b'\n', &mut bytes)? == 0 {
        return Ok(None);
    }
    if bytes.last() != Some(&b'\n') {
        return Err(io::Error::other("Incomplete or oversized debugger frame"));
    }
    Ok(Some(serde_json::from_slice(&bytes)?))
}

pub(super) fn send_frame<T: Serialize>(mut out: impl Write, id: u64, body: T) -> io::Result<()> {
    serde_json::to_writer(&mut out, &Frame { id, body })?;
    out.write_all(b"\n")?;
    out.flush()
}

trait Backend {
    fn execute(&mut self, action: Action) -> io::Result<State>;
}

struct Simulator(X64Registers);

impl Backend for Simulator {
    fn execute(&mut self, action: Action) -> io::Result<State> {
        Ok(match action {
            Action::Start => State::Paused(self.0),
            Action::Resume => State::Running,
            Action::Step | Action::Pause => {
                // One synthetic tick per step or run/pause cycle.
                self.0.rip = self
                    .0
                    .rip
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("PC overflow"))?;
                self.0.rax = self.0.rax.wrapping_add(1);
                State::Paused(self.0)
            }
            Action::Stop => State::Exited,
        })
    }
}

fn serve(
    mut backend: impl Backend,
    mut input: impl BufRead,
    mut output: impl Write,
) -> io::Result<()> {
    let mut state = State::Disconnected;
    let mut id = 0u64;
    while let Some(request) = read_frame::<Action>(&mut input)? {
        if id.checked_add(1) != Some(request.id) || !state.allows(request.body) {
            return Err(io::Error::other("Invalid debugger request"));
        }
        id = request.id;
        state = backend.execute(request.body)?;
        send_frame(&mut output, id, state)?;
        if state == State::Exited {
            break;
        }
    }
    Ok(())
}

pub fn run_simulator() -> io::Result<()> {
    serve(
        Simulator(X64Registers {
            rip: 0x401000,
            rsp: 0x7fff0000,
            rax: 0,
        }),
        io::stdin().lock(),
        io::stdout().lock(),
    )
}
