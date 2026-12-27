//! Local MI3 transport. Only the supervisor owns the child and writes commands.
//! Inferior output uses a separate PTY and can never be parsed as MI.
use super::{Shared, Target};
use std::{
    ffi::CStr,
    fs::File,
    io::{self, BufRead, BufReader, Read, Write},
    os::fd::{AsRawFd, FromRawFd},
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver, RecvTimeoutError},
    thread,
    time::{Duration, Instant},
};

const RECORD_LIMIT: u64 = 64 * 1024;
const TIMEOUT: Duration = Duration::from_secs(15);

fn terminal() -> io::Result<(File, String)> {
    // SAFETY: posix_openpt returns a fresh descriptor on success. File owns it
    // exclusively. The name buffer stays writable for the entire ptsname_r call.
    unsafe {
        let fd =
            libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let master = File::from_raw_fd(fd);
        if libc::grantpt(fd) != 0 || libc::unlockpt(fd) != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut name = [0u8; 128];
        let rc = libc::ptsname_r(master.as_raw_fd(), name.as_mut_ptr().cast(), name.len());
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        let path = CStr::from_bytes_until_nul(&name).map_err(io::Error::other)?;
        Ok((master, path.to_string_lossy().into_owned()))
    }
}

// Read only the leading scalar fields needed by this client. Do not search
// frame names, nested arguments or console text for control fields.
pub(super) fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let mut rest = line.split_once(',')?.1;
    loop {
        let (name, quoted) = rest.split_once("=\"")?;
        if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return None;
        }
        let mut escaped = false;
        let end = quoted.find(|ch| {
            if escaped {
                escaped = false;
                false
            } else {
                escaped = ch == '\\';
                ch == '"'
            }
        })?;
        if name == key {
            return Some(&quoted[..end]);
        }
        rest = quoted[end + 1..].strip_prefix(',')?;
    }
}

// Large thread tables and long symbol names can exceed the per-record
// budget. Discard an oversized result as a unit and report it to the
// matching request. Never parse its tail as a fresh control record.
fn read_record(input: &mut impl BufRead) -> io::Result<String> {
    let mut bytes = Vec::new();
    input.take(RECORD_LIMIT).read_until(b'\n', &mut bytes)?;
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        return Ok(String::from_utf8_lossy(&bytes).into_owned());
    }
    if bytes.len() == RECORD_LIMIT as usize
        && let Some(index) = bytes.iter().position(|c| *c == b'^')
        && (1..=20).contains(&index)
        && bytes[..index].iter().all(u8::is_ascii_digit)
    {
        let mut remainder = input.take(1024 * 1024);
        let consumed = remainder.skip_until(b'\n')?;
        if consumed > 0 && remainder.limit() > 0 {
            let token = String::from_utf8_lossy(&bytes[..index]);
            return Ok(format!(r#"{token}^error,msg="GDB result exceeds 64 KiB""#));
        }
    }
    Err(io::Error::other("Truncated or oversized GDB record"))
}

pub(super) struct Gdb {
    child: Child,
    lines: Receiver<String>,
    tty: Option<File>,
    token: u64,
    pub pid: Option<u32>,
    pub stop: Option<String>,
    pub shared: Shared,
}

impl Gdb {
    pub fn spawn(target: &Target, shared: Shared) -> io::Result<Self> {
        let mut cmd = Command::new("/usr/bin/gdb");
        cmd.args([
            "-nx",
            "-q",
            "--interpreter=mi3",
            "-iex",
            "set auto-load off",
            "-iex",
            "set debuginfod enabled off",
            "-iex",
            "set startup-with-shell off",
            "-iex",
            "set confirm off",
            "-iex",
            "set disable-randomization off",
        ])
        .env("LC_ALL", "C")
        .env_remove("DEBUGINFOD_URLS")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
        let mut tty = None;
        if let Target::Launch {
            program,
            arguments,
            directory,
            ..
        } = target
        {
            let (master, path) = terminal()?;
            tty = Some(master);
            if let Some(dir) = directory {
                cmd.current_dir(dir);
            }
            cmd.arg(format!("--tty={path}"))
                .arg("--args")
                .arg(program)
                .args(arguments);
        }
        let (tx, lines) = mpsc::sync_channel(32);
        let child = cmd
            .spawn()
            .map_err(|e| io::Error::other(format!("Cannot start /usr/bin/gdb: {e}")))?;
        let mut gdb = Self {
            child,
            lines,
            tty,
            token: 0,
            pid: None,
            stop: None,
            shared,
        };
        let mut reader = BufReader::new(gdb.child.stdout.take().unwrap());
        thread::Builder::new()
            .name("gdb-mi-reader".into())
            .spawn(move || {
                while let Ok(line) = read_record(&mut reader) {
                    if matches!(line.as_bytes().first(), Some(b'~' | b'&' | b'@')) {
                        continue;
                    }
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            })?;
        Ok(gdb)
    }

    pub fn drain(&mut self) -> io::Result<()> {
        if let Some(tty) = &mut self.tty {
            let mut buf = [0; 8192];
            for _ in 0..16 {
                match tty.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => self.shared.output(&buf[..n]),
                    Err(e)
                        if e.kind() == io::ErrorKind::WouldBlock
                            || e.raw_os_error() == Some(libc::EIO) =>
                    {
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(())
    }

    fn receive(&mut self) -> io::Result<Option<String>> {
        self.shared.check_active()?;
        self.drain()?;
        let line = match self.lines.recv_timeout(Duration::from_millis(10)) {
            Ok(s) => s,
            Err(RecvTimeoutError::Timeout) => return Ok(None),
            Err(_) => {
                return Err(io::Error::other(
                    "GDB disconnected or exceeded the MI record limit",
                ));
            }
        };
        if line.starts_with("=thread-group-started,") {
            self.pid = field(&line, "pid").and_then(|p| p.parse().ok());
        } else if line.starts_with("*stopped,") || line == "*stopped" {
            self.stop = Some(line);
            return Ok(None);
        }
        Ok(Some(line))
    }

    pub fn idle(&mut self) -> io::Result<()> {
        self.receive().map(|_| ())
    }

    pub fn send(&mut self, command: &str) -> io::Result<String> {
        self.shared.check_active()?;
        self.token += 1;
        let prefix = format!("{}^", self.token);
        writeln!(
            self.child.stdin.as_mut().unwrap(),
            "{}{command}",
            self.token
        )?;
        let deadline = Instant::now() + TIMEOUT;
        let mut running = None;
        while Instant::now() < deadline {
            let Some(line) = self.receive()? else {
                continue;
            };
            // GDB can emit ^running and then a same-token ^error before
            // the MI prompt when it fails to insert a breakpoint. Publishing
            // Running early leaves a stopped process waiting indefinitely.
            if line.trim_end() == "(gdb)"
                && let Some(reply) = running.take()
            {
                return Ok(reply);
            }
            if let Some(reply) = line.strip_prefix(&prefix) {
                match reply.split(',').next() {
                    Some("running") => running = Some(line),
                    Some("done" | "exit") => return Ok(line),
                    _ => {
                        return Err(io::Error::other(
                            field(&line, "msg")
                                .unwrap_or("GDB command failed")
                                .to_owned(),
                        ));
                    }
                }
            }
        }
        Err(io::Error::other("GDB command timed out"))
    }

    pub fn wait_stop(&mut self) -> io::Result<String> {
        let deadline = Instant::now() + TIMEOUT;
        while Instant::now() < deadline {
            if let Some(stop) = self.stop.take() {
                return Ok(stop);
            }
            self.idle()?;
        }
        Err(io::Error::other("Timed out waiting for GDB to stop"))
    }
}

impl Drop for Gdb {
    fn drop(&mut self) {
        // GDB's quit policy kills launched inferiors and detaches attached ones.
        if let Some(mut stdin) = self.child.stdin.take() {
            let _ = writeln!(stdin, "-gdb-exit");
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            if matches!(
                self.lines.recv_timeout(Duration::from_millis(10)),
                Err(RecvTimeoutError::Disconnected)
            ) {
                thread::sleep(Duration::from_millis(5));
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn large_query_cannot_inject_a_stop_or_disconnect_the_next_query() {
        let data = format!(
            "12^done,{}*stopped,reason=bogus\n13^done\n",
            "x".repeat(RECORD_LIMIT as usize)
        );
        let mut input = data.as_bytes();
        assert!(read_record(&mut input).unwrap().starts_with("12^error,"));
        assert_eq!(read_record(&mut input).unwrap(), "13^done");
        assert!(read_record(&mut &b"14^done"[..]).is_err());
    }
}
