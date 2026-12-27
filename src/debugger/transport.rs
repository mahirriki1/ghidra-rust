use super::{Action, State, read_frame, send_frame};
use std::{
    io::{self, BufReader},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver, SyncSender, TryRecvError},
    thread,
    time::{Duration, Instant},
};

/// A fresh pair of channels per worker prevents late events crossing restarts.
/// Only one request can be outstanding. Dropping the sender cancels even a
/// pending read, without waiting for the child on the desktop thread.
pub struct Session {
    commands: SyncSender<Action>,
    events: Receiver<io::Result<State>>,
    state: State,
    pending: bool,
}

impl Session {
    pub fn start(executable: PathBuf) -> io::Result<Self> {
        let (commands, rx) = mpsc::sync_channel(1);
        let (tx, events) = mpsc::sync_channel(2);
        thread::Builder::new()
            .name("debug-supervisor".into())
            .spawn(move || {
                if let Err(error) = supervise(executable, rx, &tx) {
                    let _ = tx.try_send(Err(error));
                }
            })?;
        Ok(Self {
            commands,
            events,
            state: State::Disconnected,
            pending: true,
        })
    }

    pub fn state(&self) -> State {
        self.state
    }
    pub fn pending(&self) -> bool {
        self.pending
    }

    pub fn request(&mut self, action: Action) -> io::Result<()> {
        if self.pending || !self.state.allows(action) {
            return Err(io::Error::other("Debugger command unavailable"));
        }
        self.commands
            .try_send(action)
            .map_err(|_| io::Error::other("Debugger unavailable"))?;
        self.pending = true;
        Ok(())
    }

    pub fn poll(&mut self) -> io::Result<()> {
        if self.state == State::Exited {
            return Ok(());
        }
        match self.events.try_recv() {
            Ok(Ok(state)) => {
                self.state = state;
                self.pending = false;
                Ok(())
            }
            Err(TryRecvError::Empty) => Ok(()),
            result => {
                self.state = State::Disconnected;
                self.pending = false;
                Err(match result {
                    Ok(Err(error)) => error,
                    _ => io::Error::other("Debugger worker disconnected"),
                })
            }
        }
    }
}

struct Worker(Child);
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn supervise(
    executable: PathBuf,
    commands: Receiver<Action>,
    events: &SyncSender<io::Result<State>>,
) -> io::Result<()> {
    let mut child = Worker(
        Command::new(executable)
            .arg("--debug-simulator")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?,
    );
    let mut input = child.0.stdin.take().unwrap();
    let mut output = BufReader::new(child.0.stdout.take().unwrap());
    let (tx, replies) = mpsc::sync_channel(1);
    thread::Builder::new()
        .name("debug-reader".into())
        .spawn(move || {
            while let Ok(Some(frame)) = read_frame::<State>(&mut output) {
                if tx.try_send(frame).is_err() {
                    break;
                }
            }
        })?;

    let mut state = State::Disconnected;
    let mut id = 0u64;
    let mut action = Action::Start;
    loop {
        id = id
            .checked_add(1)
            .ok_or_else(|| io::Error::other("Debugger request overflow"))?;
        send_frame(&mut input, id, action)?;
        let deadline = Instant::now() + Duration::from_secs(5);
        let reply = loop {
            match replies.recv_timeout(Duration::from_millis(25)) {
                Ok(frame) => break frame,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(io::Error::other("Debugger worker lost or invalid reply"));
                }
                Err(_) if Instant::now() >= deadline => {
                    return Err(io::Error::other("Debugger worker timed out"));
                }
                Err(_) => match commands.try_recv() {
                    Err(TryRecvError::Disconnected) => return Ok(()),
                    Err(TryRecvError::Empty) => (),
                    Ok(_) => return Err(io::Error::other("Overlapping debugger commands")),
                },
            }
        };
        if reply.id != id || !state.accepts(action, reply.body) {
            return Err(io::Error::other("Unexpected debugger reply"));
        }
        state = reply.body;
        if state == State::Exited {
            drop(child);
            let _ = events.try_send(Ok(state));
            return Ok(());
        }
        if events.try_send(Ok(state)).is_err() {
            return Ok(());
        }
        loop {
            match commands.recv_timeout(Duration::from_millis(100)) {
                Ok(next) => {
                    action = next;
                    break;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
                Err(_) => {
                    if !matches!(replies.try_recv(), Err(TryRecvError::Empty)) {
                        return Err(io::Error::other("Unexpected debugger output or disconnect"));
                    }
                }
            }
        }
    }
}
