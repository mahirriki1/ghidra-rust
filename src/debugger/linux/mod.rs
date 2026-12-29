//! Linux GDB/MI supervisor.
use super::*;
use std::sync::mpsc::TryRecvError;
use std::{fs::File, io::Read};
mod inspect;
mod mapping;
mod mi;
mod records;
pub(super) use mapping::Plan;
pub use mapping::RuntimePc;
use mi::{Gdb, field};
fn registers(gdb: &mut Gdb) -> io::Result<X64Registers> {
    let names = gdb.send("-data-list-register-names 0 7 16")?;
    if !names.ends_with(r#"register-names=["rax","rsp","rip"]"#) {
        return Err(io::Error::other("Only native x86-64 targets are supported"));
    }
    let values = gdb.send("-data-list-register-values x 0 7 16")?;
    let value = |n: u8| {
        values
            .split_once(&format!("number=\"{n}\",value=\"0x"))
            .and_then(|(_, v)| v.split_once('"'))
            .and_then(|(v, _)| u64::from_str_radix(v, 16).ok())
            .ok_or_else(|| io::Error::other("Missing register value"))
    };
    Ok(X64Registers {
        rip: value(16)?,
        rsp: value(7)?,
        rax: value(0)?,
    })
}

// Linux supplies the relocated executable entry as AT_ENTRY, including for
// stripped PIEs. starti may initially stop at the interpreter's entry instead.
fn entry(pid: u32) -> io::Result<u64> {
    let mut aux = File::open(format!("/proc/{pid}/auxv"))?;
    for _ in 0..256 {
        let mut pair = [0u8; 16];
        aux.read_exact(&mut pair)?;
        let tag = u64::from_ne_bytes(pair[..8].try_into().unwrap());
        if tag == 0 {
            break;
        }
        if tag == libc::AT_ENTRY {
            return Ok(u64::from_ne_bytes(pair[8..].try_into().unwrap()));
        }
    }
    Err(io::Error::other(
        "Missing program entry in Linux auxiliary vector",
    ))
}

fn describe(stop: &str) -> String {
    let reason = field(stop, "reason").unwrap_or("stopped");
    if let Some(sig) = field(stop, "signal-name") {
        return format!("{reason} · {sig}");
    }
    if let Some(code) = field(stop, "exit-code") {
        let radix = if code.starts_with('0') { 8 } else { 10 };
        if let Ok(value) = u32::from_str_radix(code, radix) {
            return format!("Exited with status {value}");
        }
    }
    if reason == "exited-normally" {
        return "Exited with status 0".into();
    }
    reason.to_owned()
}

pub(super) fn run(
    target: Target,
    rx: Receiver<(u64, Command)>,
    shared: Shared,
    plan: Option<mapping::Plan>,
) -> io::Result<String> {
    if let (Some(plan), Target::Launch { program, .. }) = (&plan, &target)
        && !plan.matches(program)
    {
        return Err(io::Error::other(
            "Executable changed since launch. Return to setup.",
        ));
    }
    let mut gdb = Gdb::spawn(&target, shared.clone())?;
    gdb.send("-gdb-set mi-async on")?;
    match &target {
        Target::Launch { environment, .. } => {
            for entry in environment {
                gdb.send(&format!("-gdb-set environment {entry}"))?;
            }
            gdb.send("-interpreter-exec console \"starti\"")?;
        }
        Target::Attach(pid) => {
            gdb.send(&format!("-target-attach {pid}"))?;
        }
    }
    let mut stop = gdb.wait_stop()?;
    let mut entry_address = None;
    if matches!(target, Target::Launch { .. })
        && !field(&stop, "reason").is_some_and(|s| s.starts_with("exited"))
    {
        let pc = registers(&mut gdb)?.rip;
        let address = entry(
            gdb.pid
                .ok_or_else(|| io::Error::other("Missing target PID"))?,
        )?;
        entry_address = Some(address);
        if pc != address {
            let id = inspect::temporary(&mut gdb, address)?;
            gdb.send("-exec-continue")?;
            stop = gdb.wait_stop()?;
            if !field(&stop, "reason").is_some_and(|s| s.starts_with("exited")) {
                gdb.send(&format!("-break-delete {id}"))?;
            }
        }
    }
    if let Some(plan) = plan {
        plan.restore(&mut gdb)?;
    }
    let mut cursor = None;
    let mut inspector = inspect::Inspector::default();
    let mut recorder = Recorder::default();
    let mut signal_stop = false;
    gdb.stop = Some(stop);
    loop {
        if let Some(stop) = gdb.stop.take() {
            let mut message = describe(&stop);
            if field(&stop, "reason").is_some_and(|s| s.starts_with("exited")) {
                gdb.drain()?;
                return Ok(message);
            }
            let regs = registers(&mut gdb)?;
            if field(&stop, "reason") == Some("breakpoint-hit")
                && let Some(id) = field(&stop, "bkptno").and_then(|v| v.parse::<u32>().ok())
                && inspector.log_hit(id, regs.rip)
            {
                recorder.interrupt();
                let pc = regs.rip;
                shared.output(format!("Logpoint #{id} · RIP {pc:#x}\n").as_bytes());
                if !shared.state.lock().unwrap().pending {
                    match gdb.send("-exec-continue") {
                        Ok(_) => continue,
                        Err(e) => message = format!("Logpoint #{id} could not continue: {e}"),
                    }
                }
            }
            if let Some(id) = cursor.take() {
                gdb.send(&format!("-break-delete {id}"))?;
            }
            let message = if entry_address.take() == Some(regs.rip) {
                "Program entry".into()
            } else {
                message
            };
            inspector.stopped(&mut gdb, regs);
            if matches!(target, Target::Launch { .. }) && shared.restart.lock().unwrap().is_none() {
                let restart = gdb.pid.and_then(|pid| inspector.plan(pid));
                *shared.restart.lock().unwrap() = restart;
            }
            let view = inspector.view();
            signal_stop = field(&stop, "reason") == Some("signal-received");
            recorder.stopped(
                &mut gdb,
                &shared,
                regs,
                &view,
                &message,
                field(&stop, "reason") == Some("end-stepping-range"),
            );
            shared.publish(Status::Paused(regs), gdb.pid, message, Some(view));
        }
        let (rev, cmd) = match rx.try_recv() {
            Ok(request) => request,
            Err(TryRecvError::Empty) => {
                gdb.idle()?;
                continue;
            }
            Err(TryRecvError::Disconnected) => return Ok("Closed".into()),
        };
        if rev != shared.state.lock().unwrap().revision {
            continue;
        }
        if !matches!(cmd, Command::Inspect(_)) {
            inspector.cancel_preview();
        }
        recorder.command(&cmd);
        let command = match cmd {
            Command::StartRecording(_) | Command::StopRecording => {
                recorder.control(&mut gdb, &shared, cmd);
                continue;
            }
            Command::Inspect(action) => {
                let snapshot = shared.state.lock().unwrap().clone();
                let Status::Paused(regs) = snapshot.status else {
                    continue;
                };
                let editing = matches!(target, Target::Launch { .. })
                    && matches!(
                        action,
                        Inspect::BreakAt(_)
                            | Inspect::Advanced { .. }
                            | Inspect::BreakSymbol(_)
                            | Inspect::Remove(_)
                            | Inspect::Enable(..)
                    );
                let refresh_on_error = matches!(action, Inspect::Thread(_) | Inspect::Apply);
                let active = match inspector.inspect(&mut gdb, regs, action) {
                    Ok(active) => active,
                    Err(e) if refresh_on_error => {
                        // GDB may have changed threads or written part of a value before a failed
                        // refresh. Re-read the active context or end the session.
                        let current = registers(&mut gdb)?;
                        inspector.capture(&mut gdb, current);
                        inspector.warn(e.to_string());
                        current
                    }
                    Err(e) => {
                        inspector.warn(e.to_string());
                        regs
                    }
                };
                if editing {
                    let restart = gdb.pid.and_then(|pid| inspector.plan(pid));
                    *shared.restart.lock().unwrap() = restart;
                }
                shared.publish(
                    Status::Paused(active),
                    gdb.pid,
                    snapshot.message,
                    Some(inspector.view()),
                );
                continue;
            }
            Command::RunTo(pc) => {
                match inspector.run_to(&mut gdb, pc) {
                    Ok(id) => cursor = Some(id),
                    Err(e) => {
                        shared.publish(
                            Status::Paused(registers(&mut gdb)?),
                            gdb.pid,
                            e.to_string(),
                            Some(inspector.view()),
                        );
                        continue;
                    }
                }
                "-exec-continue"
            }
            Command::Step => {
                // Delivery of a pending signal can transfer control to a
                // handler before the instruction at the recorded RIP runs.
                if signal_stop {
                    recorder.interrupt();
                }
                "-exec-step-instruction"
            }
            Command::Next => "-exec-next-instruction",
            Command::Finish => "-exec-finish",
            Command::Resume => "-exec-continue",
            Command::Pause => "-exec-interrupt",
            Command::Detach | Command::Terminate => {
                if shared.state.lock().unwrap().status == Status::Running {
                    gdb.send("-exec-interrupt")?;
                    gdb.wait_stop()?;
                }
                if cmd == Command::Detach {
                    gdb.send("-target-detach")?;
                    return Ok("Detached".into());
                }
                gdb.send("-interpreter-exec console \"kill\"")?;
                return Ok("Terminated".into());
            }
        };
        match gdb.send(command) {
            Ok(_) if cmd == Command::Pause => {
                gdb.stop = Some(gdb.wait_stop()?);
            }
            Ok(_) => shared.publish(Status::Running, gdb.pid, "Running".into(), None),
            Err(e) if gdb.stop.is_none() && cmd != Command::Pause => {
                recorder.interrupt();
                if let Some(id) = cursor.take() {
                    gdb.send(&format!("-break-delete {id}"))?;
                }
                let regs = registers(&mut gdb)?;
                shared.publish(
                    Status::Paused(regs),
                    gdb.pid,
                    e.to_string(),
                    Some(inspector.view()),
                );
            }
            Err(e) if gdb.stop.is_none() => return Err(e),
            Err(_) => recorder.interrupt(),
        }
    }
}
