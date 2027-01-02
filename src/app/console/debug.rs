use super::*;

#[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
use crate::debugger::live::{Command as Control, Snapshot, Status};

impl DesktopApp {
    pub(super) fn debugger_status(&self) -> String {
        #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
        if let Some(s) = self.live_debugger.snapshot() {
            return status(&s);
        }
        "Disconnected · start a live session in Debug".into()
    }

    #[cfg(not(all(any(target_os = "linux", windows), target_arch = "x86_64")))]
    pub(super) fn debug_command(&mut self, _: &str) -> Result<Vec<Line>, String> {
        Err("Live debugging requires Windows or Linux x64".into())
    }

    #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
    pub(super) fn debug_command(&mut self, cmd: &str) -> Result<Vec<Line>, String> {
        let s = self
            .live_debugger
            .snapshot()
            .ok_or_else(|| self.debugger_status())?;
        if cmd == "status" {
            return Ok(vec![Line::note(&status(&s)).text(&s.message, theme::TEXT)]);
        }
        let control = match cmd {
            "step" => Control::Step,
            "next" => Control::Next,
            "finish" => Control::Finish,
            "pause" => Control::Pause,
            "continue" => Control::Resume,
            "where" | "registers" | "backtrace" => {
                return inspect(&s, self.live_debugger.session_epoch, cmd);
            }
            _ => return Err("Unknown debugger command. Type help.".into()),
        };
        self.live_debugger.console_control(&s, control)?;
        Ok(vec![Line::note(
            "Request sent · use status to inspect the live session",
        )])
    }
}

#[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
fn status(s: &Snapshot) -> String {
    let state = match s.status {
        Status::Starting => "Starting",
        Status::Paused(_) => "Paused",
        Status::Running => "Running",
        Status::Ended => "Disconnected",
    };
    format!(
        "{state}{}{}",
        s.pid.map_or(String::new(), |pid| format!(" · PID {pid}")),
        if s.pending { " · request pending" } else { "" }
    )
}

#[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
fn inspect(s: &Snapshot, epoch: u64, cmd: &str) -> Result<Vec<Line>, String> {
    let Status::Paused(registers) = s.status else {
        return Err("Pause the live target first".into());
    };
    if s.pending {
        return Err("Wait for the pending debugger request".into());
    }
    let view = s.view.as_deref().ok_or("No stop data available")?;
    // Only the verified live-listing path can map runtime PCs through ASLR.
    let runtime = |line: Line, address: u64| {
        if view
            .listing_runtime
            .as_ref()
            .is_some_and(|r| r.address == address)
        {
            line.address(
                address,
                Link::Runtime {
                    epoch,
                    revision: s.revision,
                    address,
                },
            )
        } else {
            line.text(&format!("{address:016X}"), theme::SYNTAX_CONSTANT)
        }
    };
    let rows: Vec<_> = match cmd {
        "where" => {
            let pc = registers.rip;
            let instruction = view.listing.iter().find(|i| i.address == pc);
            vec![
                runtime(Line::default().text("rip", theme::SYNTAX_VARIABLE), pc).text(
                    instruction.map_or("", |i| i.text.as_str()),
                    theme::SYNTAX_KEYWORD,
                ),
            ]
        }
        "registers" => view
            .registers
            .iter()
            .take(ROW_LIMIT)
            .map(|r| {
                Line::default()
                    .text(&r.name, theme::SYNTAX_VARIABLE)
                    .text(&r.value, theme::SYNTAX_CONSTANT)
            })
            .collect(),
        "backtrace" => view
            .frames
            .iter()
            .take(ROW_LIMIT)
            .map(|f| {
                let mut line = Line::note(&format!("#{}", f.level));
                if let Some(pc) = f.address {
                    line = runtime(line, pc);
                }
                line.text(&f.function, theme::BLUE)
                    .text(&f.module, theme::MUTED)
            })
            .collect(),
        _ => unreachable!(),
    };
    if rows.is_empty() {
        return Err("No rows reported at this stop".into());
    }
    Ok(rows)
}

#[cfg(all(test, any(target_os = "linux", windows), target_arch = "x86_64"))]
#[test]
fn only_stable_stop_data_can_be_inspected_and_unmapped_pcs_are_plain_text() {
    use crate::debugger::{
        X64Registers,
        live::{Frame, Register, StopView},
    };
    let mut state = Snapshot {
        pid: Some(42),
        status: Status::Paused(X64Registers {
            rip: 0x1080,
            rsp: 0x2000,
            rax: 1,
        }),
        pending: true,
        attached: false,
        message: String::new(),
        revision: 3,
        view: Some(Arc::new(StopView {
            frames: vec![Frame {
                level: 0,
                address: Some(0x1080),
                function: "entry".into(),
                module: "fixture".into(),
            }],
            registers: vec![Register {
                name: "rax".into(),
                value: "0x1".into(),
                changed: true,
            }],
            ..Default::default()
        })),
    };
    assert!(inspect(&state, 1, "where").is_err());
    state.pending = false;
    let line = &inspect(&state, 1, "where").unwrap()[0];
    assert!(line.search.contains("1080"));
    assert!(line.spans.iter().all(|s| s.link.is_none()));
    assert!(
        inspect(&state, 1, "registers").unwrap()[0]
            .search
            .contains("rax")
    );
    assert!(
        inspect(&state, 1, "backtrace").unwrap()[0]
            .search
            .contains("entry")
    );
    state.status = Status::Running;
    assert!(inspect(&state, 1, "registers").is_err());
}
