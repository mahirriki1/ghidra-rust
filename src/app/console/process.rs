//! The supervisor owns the child. A blocked pipe never holds up the UI,
//! cancellation, or the command deadline.
use super::*;
use std::io::{BufRead, BufReader, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};

const FRAME: usize = 128 * 1024;
const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(serde::Deserialize, Debug)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Message {
    Ready,
    Function {
        target: String,
    },
    Strings {
        target: String,
    },
    References {
        target: String,
    },
    Done {
        text: String,
        failed: bool,
        #[serde(deserialize_with = "crate::bounded::vec::<_, _, ROW_LIMIT>")]
        show: Vec<usize>,
    },
}

pub(super) enum Input {
    Code(String),
    Rows(serde_json::Value),
}

pub(super) struct Process {
    pub incoming: Receiver<Message>,
    pub send: mpsc::SyncSender<Input>,
    pub task: JoinHandle<Result<(), String>>,
    pub canceled: Arc<AtomicBool>,
}

impl Process {
    #[cfg(not(any(windows, target_os = "linux")))]
    pub fn launch(
        _exe: runner::Executable,
        _guards: crate::save_guards::Capture,
        _ctx: egui::Context,
    ) -> Result<Self, String> {
        Err("Local Python sessions require Windows or Linux".into())
    }

    #[cfg(any(windows, target_os = "linux"))]
    pub fn launch(
        exe: runner::Executable,
        guards: crate::save_guards::Capture,
        ctx: egui::Context,
    ) -> Result<Self, String> {
        let (send, commands) = mpsc::sync_channel(1);
        let (events, incoming) = mpsc::sync_channel(1);
        let canceled = Arc::new(AtomicBool::new(false));
        let stop = canceled.clone();
        let task = thread::Builder::new()
            .name("python-session".into())
            .spawn(move || {
                let result = runner::verified(exe, guards, |path| {
                    if stop.load(Ordering::Acquire) {
                        return Err("Canceled".into());
                    }
                    let args = [
                        "-I",
                        "-B",
                        "-S",
                        "-u",
                        "-X",
                        "utf8",
                        "-c",
                        include_str!("session.py"),
                    ];
                    let mut child = Child(runner::spawn(path, &args).map_err(|e| e.to_string())?);
                    drop(child.0.stderr.take());
                    let stdin = child.0.stdin.take().ok_or("Missing Python input")?;
                    let stdout = child.0.stdout.take().ok_or("Missing Python output")?;
                    let (out, write) = mpsc::sync_channel(1);
                    let (read, replies) = mpsc::sync_channel(1);
                    let pipe = thread::Builder::new()
                        .name("python-pipes".into())
                        .spawn(move || exchange(stdin, stdout, write, read))
                        .map_err(|e| e.to_string())?;
                    let result = supervise(commands, events, out, replies, &stop, &ctx, TIMEOUT);
                    drop(child);
                    // A trusted process could have detached a pipe holder on Linux.
                    // Never wait indefinitely on external descriptors at shutdown.
                    if pipe.is_finished() {
                        let _ = pipe.join();
                    }
                    result
                });
                ctx.request_repaint();
                result
            })
            .map_err(|e| e.to_string())?;
        Ok(Self {
            incoming,
            send,
            task,
            canceled,
        })
    }
}

#[cfg(windows)]
struct Child(crate::windows::WorkerProcess);
#[cfg(target_os = "linux")]
struct Child(std::process::Child);

#[cfg(any(windows, target_os = "linux"))]
impl Drop for Child {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        // SAFETY: this is our own new process group. The leader has never
        // been reaped, so its PID cannot yet have been reused.
        unsafe {
            libc::kill(-(self.0.id() as i32), libc::SIGKILL);
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn exchange(
    mut stdin: impl Write,
    stdout: impl Read,
    write: Receiver<Input>,
    read: mpsc::SyncSender<Result<Message, String>>,
) {
    let mut stdout = BufReader::new(stdout);
    loop {
        let message = read_frame(&mut stdout);
        let failed = message.is_err();
        if read.try_send(message).is_err() || failed {
            return;
        }
        let Ok(input) = write.recv() else {
            return;
        };
        let encoded = match input {
            Input::Code(s) => serde_json::to_vec(&s),
            Input::Rows(rows) => serde_json::to_vec(&rows),
        };
        let Ok(mut bytes) = encoded else {
            return;
        };
        if bytes.len() > 1024 * 1024 {
            return;
        }
        bytes.push(b'\n');
        if stdin.write_all(&bytes).and_then(|_| stdin.flush()).is_err() {
            return;
        }
    }
}

fn read_frame(reader: &mut impl BufRead) -> Result<Message, String> {
    let mut bytes = vec![];
    reader
        .take(FRAME as u64 + 1)
        .read_until(b'\n', &mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > FRAME || bytes.last() != Some(&b'\n') {
        return Err("Python closed the pipe or exceeded the reply limit".into());
    }
    serde_json::from_slice(&bytes).map_err(|_| "Invalid Python session reply".into())
}

fn supervise(
    commands: Receiver<Input>,
    events: mpsc::SyncSender<Message>,
    out: mpsc::SyncSender<Input>,
    replies: Receiver<Result<Message, String>>,
    stop: &AtomicBool,
    ctx: &egui::Context,
    timeout: Duration,
) -> Result<(), String> {
    let mut starting = true;
    let mut idle = false;
    let mut reading = true;
    let mut deadline = Instant::now() + timeout;
    let mut queries = 0;
    loop {
        if stop.load(Ordering::Acquire) {
            return Err("Canceled".into());
        }
        if Instant::now() >= deadline {
            return Err("Python session timed out".into());
        }
        let wait = Duration::from_millis(20);
        if reading {
            let message = match replies.recv_timeout(wait) {
                Ok(result) => result?,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(_) => return Err("Python pipe stopped".into()),
            };
            idle = match &message {
                Message::Ready if starting => true,
                Message::Done { text, .. } if !starting && text.len() <= 40 * 1024 => true,
                Message::Function { target }
                | Message::Strings { target }
                | Message::References { target }
                    if !starting && queries < 16 && target.len() <= 512 =>
                {
                    queries += 1;
                    false
                }
                _ => return Err("Invalid reply or too many helper calls".into()),
            };
            starting = false;
            if idle {
                deadline = Instant::now() + Duration::from_secs(900);
            }
            events
                .try_send(message)
                .map_err(|_| "Python session closed")?;
            ctx.request_repaint();
            reading = false;
        } else {
            let input = match commands.recv_timeout(wait) {
                Ok(cmd) => cmd,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(_) => return Err("Python session closed".into()),
            };
            if matches!(input, Input::Code(_)) != idle {
                return Err("Unexpected Python input".into());
            }
            if idle {
                deadline = Instant::now() + timeout;
                queries = 0;
            }
            out.try_send(input).map_err(|_| "Python pipe closed")?;
            reading = true;
        }
    }
}

#[test]
fn rejects_oversized_truncated_and_unexpected_messages() {
    for bytes in [
        vec![b'x'; FRAME + 1],
        b"{\"kind\":\"ready\"}".to_vec(),
        b"{\"kind\":\"apply\"}\n".to_vec(),
    ] {
        assert!(read_frame(&mut bytes.as_slice()).is_err());
    }
}
