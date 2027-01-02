//! A trusted executable is chosen independently for each invocation. Resource
//! limits and protocol validation do not isolate its filesystem or network.
use super::*;
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};

pub(super) const PYTHON_SDK: &str = include_str!("../../../examples/extensions/ghidra_rust.py");
const EXEC_LIMIT: u64 = 128 * 1024 * 1024;

#[derive(PartialEq)]
pub(in crate::app) struct Executable {
    pub path: PathBuf,
    pub hash: String,
    stamp: crate::save_guards::FileStamp,
}
impl Executable {
    pub fn inspect(path: PathBuf, guards: &crate::save_guards::Guards) -> Result<Self, String> {
        #[cfg(windows)]
        crate::windows::validate_local_path(&path).map_err(|e| e.to_string())?;
        let path = path.canonicalize().map_err(|e| e.to_string())?;
        if path
            .to_str()
            .is_none_or(|s| s.chars().any(theme::label_control))
        {
            return Err("Choose a path without hidden control characters".into());
        }
        #[cfg(windows)]
        if path
            .extension()
            .is_none_or(|e| !e.eq_ignore_ascii_case("exe"))
        {
            return Err("Choose a trusted .exe file".into());
        }
        #[cfg(windows)]
        crate::windows::validate_local_path(&path).map_err(|e| e.to_string())?;
        guards.check(&path)?;
        let file = crate::session::open_regular_file(&path, EXEC_LIMIT)?;
        let stamp = crate::save_guards::FileStamp::from_file(&file)?;
        let mut hash = Sha256::new();
        if io::copy(&mut file.take(EXEC_LIMIT + 1), &mut hash).map_err(|e| e.to_string())?
            > EXEC_LIMIT
        {
            return Err("Executable exceeds 128 MiB".into());
        }
        Ok(Self {
            path,
            hash: format!("{:x}", hash.finalize()),
            stamp,
        })
    }
}

#[cfg(windows)]
pub(in crate::app) fn spawn(
    path: &Path,
    args: &[&str],
) -> io::Result<crate::windows::WorkerProcess> {
    crate::windows::WorkerProcess::trusted_tool(path, args.iter().map(std::ffi::OsStr::new))
}

#[cfg(target_os = "linux")]
pub(in crate::app) fn spawn(path: &Path, args: &[&str]) -> io::Result<std::process::Child> {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    let mut cmd = Command::new(path);
    cmd.args(args)
        .env_clear()
        .current_dir("/")
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // SAFETY: only async-signal-safe syscalls using stack values run after fork.
    unsafe {
        cmd.pre_exec(|| {
            for (kind, limit) in [
                (
                    libc::RLIMIT_AS,
                    crate::resources::WORKER_BYTES as libc::rlim_t,
                ),
                (libc::RLIMIT_CPU, 10),
                (libc::RLIMIT_CORE, 0),
            ] {
                if libc::setrlimit(
                    kind,
                    &libc::rlimit {
                        rlim_cur: limit,
                        rlim_max: limit,
                    },
                ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    cmd.spawn()
}

#[cfg(any(windows, target_os = "linux"))]
fn exchange(path: &Path, args: &[&str], input: Vec<u8>, stop: &AtomicBool) -> io::Result<Vec<u8>> {
    use std::thread;
    if stop.load(Ordering::Relaxed) {
        return Err(io::Error::other("Canceled"));
    }
    let mut child = spawn(path, args)?;
    drop(child.stderr.take());
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let run = || {
        let writer = thread::Builder::new().spawn(move || stdin.write_all(&input))?;
        let reader = thread::Builder::new().spawn(move || {
            let mut bytes = Vec::new();
            stdout
                .take(sdk::MAX_FRAME as u64 + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() > sdk::MAX_FRAME {
                return Err(io::Error::other("Oversize analyzer response"));
            }
            Ok(bytes)
        })?;
        let mut status = None;
        loop {
            if stop.load(Ordering::Relaxed) {
                return Err(io::Error::other("Canceled"));
            }
            if Instant::now() >= deadline {
                return Err(io::Error::other("Analyzer timed out"));
            }
            if status.is_none() {
                status = child.try_wait()?
            }
            if let Some(exit) = status {
                if !exit.success() {
                    return Err(io::Error::other(format!("Analyzer failed ({exit})")));
                }
                if reader.is_finished() && writer.is_finished() {
                    writer
                        .join()
                        .map_err(|_| io::Error::other("Analyzer writer stopped"))??;
                    return reader
                        .join()
                        .map_err(|_| io::Error::other("Analyzer reader stopped"))?;
                }
            }
            thread::sleep(Duration::from_millis(15));
        }
    };
    let result = run();
    if result.is_err() {
        #[cfg(target_os = "linux")]
        if child.try_wait().is_ok_and(|s| s.is_none()) {
            // SAFETY: this live child is the leader of its new process group.
            unsafe {
                libc::kill(-(child.id() as i32), libc::SIGKILL);
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

pub(in crate::app) fn verified<T>(
    exe: Executable,
    guards: crate::save_guards::Capture,
    launch: impl FnOnce(&Path) -> Result<T, String>,
) -> Result<T, String> {
    // Keep the reviewed file open across launch. On Windows disallow both
    // modification and replacement while creating the process.
    #[cfg(windows)]
    let _lease = {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
        };
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .share_mode(FILE_SHARE_READ)
            .open(&exe.path)
            .map_err(|e| e.to_string())?;
        crate::windows::verify_regular_file(&file).map_err(|e| e.to_string())?;
        if crate::save_guards::FileStamp::from_file(&file)? != exe.stamp {
            return Err("Executable replaced during launch".into());
        }
        file
    };
    #[cfg(target_os = "linux")]
    let lease = crate::session::open_regular_file(&exe.path, EXEC_LIMIT)?;
    #[cfg(target_os = "linux")]
    let program = {
        use std::os::fd::AsRawFd;
        if crate::save_guards::FileStamp::from_file(&lease)? != exe.stamp {
            return Err("Executable replaced during launch".into());
        }
        // Resolve through our retained descriptor so a path swap after review
        // cannot redirect exec. The descriptor is closed by exec itself.
        PathBuf::from(format!("/proc/self/fd/{}", lease.as_raw_fd()))
    };
    #[cfg(windows)]
    let program = &exe.path;
    if Executable::inspect(exe.path.clone(), &guards.resolve()?)? != exe {
        return Err("Executable changed since review".into());
    }
    #[cfg(any(windows, target_os = "linux"))]
    return launch(program.as_path());
    #[cfg(not(any(windows, target_os = "linux")))]
    Err("Local tools require Windows or Linux".into())
}

pub(super) fn execute(
    exe: Executable,
    guards: crate::save_guards::Capture,
    python: Option<String>,
    request: &sdk::Request,
    stop: &AtomicBool,
) -> Result<Vec<sdk::Finding>, String> {
    verified(exe, guards, |program| {
        let bytes = serde_json::to_vec(request).map_err(|e| e.to_string())?;
        if bytes.len() > sdk::MAX_FRAME {
            return Err("Analyzer request exceeds 512 KiB".into());
        }
        let script;
        let args = if let Some(source) = python {
            script = format!("{PYTHON_SDK}\n{source}");
            vec!["-I", "-S", "-B", "-X", "utf8", "-c", &script]
        } else {
            vec![]
        };
        #[cfg(any(windows, target_os = "linux"))]
        return validate(
            request,
            &exchange(program, &args, bytes, stop).map_err(|e| e.to_string())?,
        );
        #[cfg(not(any(windows, target_os = "linux")))]
        Err("External analyzers require Windows or Linux".into())
    })
}

fn validate(request: &sdk::Request, bytes: &[u8]) -> Result<Vec<sdk::Finding>, String> {
    let output: sdk::Response = sdk::decode(bytes)?;
    let allowed: BTreeSet<_> = request.records.iter().map(|r| r.address).collect();
    if output.api_version != sdk::VERSION
        || output
            .rows
            .iter()
            .any(|r| !allowed.contains(&r.address) || r.text.trim().is_empty())
    {
        return Err("Invalid analyzer version, text or address outside the request".into());
    }
    Ok(output.rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request() -> sdk::Request {
        sdk::Request {
            api_version: 1,
            command: "tasks".into(),
            scope: Scope::Notes,
            truncated: false,
            records: vec![
                sdk::Record {
                    address: 0x1000,
                    kind: "Pre".into(),
                    text: "TODO review π".into(),
                },
                sdk::Record {
                    address: 0x1020,
                    kind: "bookmark".into(),
                    text: "mark".into(),
                },
            ],
        }
    }
    #[test]
    fn reject_oversize_foreign_addresses_unknown_fields_and_versions() {
        let r = request();
        for bad in [
            r#"{"api_version":2,"rows":[]}"#,
            r#"{"api_version":1,"rows":[{"address":4097,"text":"name"}]}"#,
            r#"{"api_version":1,"rows":[],"apply":true}"#,
        ] {
            assert!(validate(&r, bad.as_bytes()).is_err())
        }
        assert!(validate(&r, &vec![b' '; sdk::MAX_FRAME + 1]).is_err());
        let oversized =
            serde_json::json!({"api_version":1,"rows":[{"address":4096,"text":"x".repeat(513)}]});
        assert!(validate(&r, &serde_json::to_vec(&oversized).unwrap()).is_err());
    }
    #[test]
    #[ignore = "requires explicitly selected Python and built Rust example"]
    fn actual_sdk_processes_and_cancel() {
        let exe = |var| {
            Executable::inspect(
                PathBuf::from(std::env::var_os(var).unwrap()),
                &Default::default(),
            )
            .unwrap()
        };
        let stop = Arc::new(AtomicBool::new(false));
        let mut r = request();
        let rows = execute(
            exe("P6_TEST_PYTHON"),
            Default::default(),
            Some(REVIEW.into()),
            &r,
            &stop,
        )
        .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].text, "TODO review π");
        r.command = "bookmarks".into();
        let rows = execute(
            exe("P6_TEST_PYTHON"),
            Default::default(),
            Some(REVIEW.into()),
            &r,
            &stop,
        )
        .unwrap();
        assert_eq!(rows[0].address, 0x1020);
        r.scope = Scope::Strings;
        r.records[0].text = "x=y".into();
        let rows = execute(exe("P6_TEST_TOOL"), Default::default(), None, &r, &stop).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].text, "s_assignment_1000");
        let signal = stop.clone();
        let cancel = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(250));
            signal.store(true, Ordering::Relaxed)
        });
        let result = execute(
            exe("P6_TEST_PYTHON"),
            Default::default(),
            Some("import time; time.sleep(30)".into()),
            &r,
            &stop,
        );
        cancel.join().unwrap();
        assert_eq!(result.err().as_deref(), Some("Canceled"));
    }
}
