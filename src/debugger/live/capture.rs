//! Stop sampling runs on the debugger supervisor. Inspector refreshes, hidden
//! breakpoint maintenance and GUI polling never append records.
use super::*;
use crate::{
    analysis::MAX_IMAGE_BYTES,
    debugger::trace::{
        ImagePc, MAX_FRAMES, MAX_MODULES, MAX_REGISTERS, MAX_TEXT, RecordedStop, Trace,
        TraceFormat, TraceFrame, TraceHeader, TraceMemory, TraceModule, bounded_text,
    },
    model::FileIdentity,
    session::BinaryProtection,
};
use sha2::{Digest, Sha256};
use std::{
    io::Read,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Debug, Default)]
pub struct Recording {
    pub trace: Option<Arc<Trace>>,
    pub active: bool,
    pub message: Option<String>,
    // Keep the main image pinned separately from portable trace data.
    binary: Option<Arc<BinaryProtection>>,
}

impl Recording {
    pub fn binary(&self) -> Option<&BinaryProtection> {
        self.binary.as_deref()
    }

    pub(super) fn finish(&mut self) {
        if self.active {
            self.active = false;
            self.message = Some("Recording ended with session".into());
        }
    }
}

pub(super) trait Source: Access {
    fn trace_binary(&self) -> Result<BinaryProtection, String>;
    fn trace_identity(&self) -> Option<(u32, FileIdentity)>;
    fn trace_instruction(&mut self, rip: u64) -> Option<Instruction>;
}

struct Active {
    binary: Arc<BinaryProtection>,
    started: Instant,
    used: usize,
    trace: Arc<Trace>,
}

// A failed run command, edit, thread change, or internal resume breaks the
// evidence chain even if the user subsequently returns to the original thread.
#[derive(Default, PartialEq, Eq)]
enum Continuity {
    #[default]
    AtStop,
    Stepping,
    Gap,
}

#[derive(Default)]
pub(super) struct Recorder {
    active: Option<Active>,
    continuity: Continuity,
    // Preserve the real stop reason across inspector updates and command errors.
    reason: String,
}

impl Recorder {
    pub(super) fn command(&mut self, cmd: &Command) {
        if self.active.is_some() {
            match cmd {
                Command::Inspect(Inspect::Apply | Inspect::Thread(_)) => self.interrupt(),
                Command::Inspect(_) => {}
                Command::Step if self.continuity == Continuity::AtStop => {
                    self.continuity = Continuity::Stepping;
                }
                _ => self.interrupt(),
            }
        }
    }

    pub(super) fn interrupt(&mut self) {
        self.continuity = Continuity::Gap;
    }

    pub(super) fn control(&mut self, source: &mut impl Source, shared: &Shared, cmd: Command) {
        let mut state = shared.state.lock().unwrap().clone();
        match cmd {
            Command::StartRecording(config) => {
                let result = Active::start(source, shared, &state, config, &self.reason);
                match result {
                    Ok(active) => {
                        self.continuity = Continuity::AtStop;
                        self.active = Some(active);
                        self.publish(shared);
                    }
                    Err(error) => self.end(shared, format!("Cannot start recording. {error}")),
                }
            }
            Command::StopRecording => self.end(shared, "Recording stopped".into()),
            _ => unreachable!(),
        }
        // Copy any large inspector view outside the lock used by the GUI.
        // A control request neither changes the selected context nor creates a stop.
        if let Some(view) = &mut state.view
            && view.tools.preview.is_some()
        {
            Arc::make_mut(view).tools.preview = None;
        }
        shared.publish(state.status, state.pid, state.message, state.view);
    }

    pub(super) fn stopped(
        &mut self,
        source: &mut impl Source,
        shared: &Shared,
        regs: X64Registers,
        view: &StopView,
        reason: &str,
        completed_step: bool,
    ) {
        self.reason = bounded_text(if reason.is_empty() { "Paused" } else { reason });
        let stepped = completed_step && self.continuity == Continuity::Stepping;
        self.continuity = Continuity::AtStop;
        if let Some(active) = &mut self.active {
            match active.append(source, regs, view, &self.reason, stepped) {
                Ok(()) => self.publish(shared),
                Err(error) => self.end(shared, format!("Recording stopped. {error}")),
            }
        }
    }

    fn publish(&mut self, shared: &Shared) {
        let Some(active) = &self.active else { return };
        let full = active.trace.stops.len() == active.trace.header.config.max_stops;
        let recording = Recording {
            trace: Some(active.trace.clone()),
            binary: Some(active.binary.clone()),
            active: !full,
            message: full.then(|| "Recording reached the stop limit".into()),
        };
        *shared.recording.lock().unwrap() = recording;
        if full {
            self.active = None;
        }
    }

    fn end(&mut self, shared: &Shared, message: String) {
        self.active = None;
        let mut state = shared.recording.lock().unwrap();
        state.active = false;
        state.message = Some(message);
    }
}

fn fingerprint(binary: &BinaryProtection, shared: &Shared) -> io::Result<(String, u64)> {
    // Only a new, privately opened image descriptor reaches this code. Hash
    // that descriptor, never reopen the display name or allocate an image copy.
    let file = binary.retained_file();
    let metadata = file.metadata()?;
    let size = metadata.len();
    if !(1..=MAX_IMAGE_BYTES).contains(&size) {
        return Err(io::Error::other(
            "Unsupported executable size for recording",
        ));
    }
    let mut data = file.take(size + 1);
    let mut buffer = [0; 64 * 1024];
    let mut hash = Sha256::new();
    loop {
        shared.check_active()?;
        let count = data.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
    }
    let after = file.metadata()?;
    if data.limit() != 1 || after.len() != size || after.modified()? != metadata.modified()? {
        return Err(io::Error::other(
            "Executable changed during recording setup",
        ));
    }
    Ok((format!("{:x}", hash.finalize()), size))
}

impl Active {
    fn start(
        source: &mut impl Source,
        shared: &Shared,
        state: &Snapshot,
        config: TraceConfig,
        reason: &str,
    ) -> Result<Self, String> {
        let (Status::Paused(regs), Some(view), Some(pid)) = (state.status, &state.view, state.pid)
        else {
            return Err("Pause at frame zero first".into());
        };
        let binary = source.trace_binary()?;
        let (sha256, image_size) = fingerprint(&binary, shared).map_err(|e| e.to_string())?;
        let started = Instant::now();
        let started_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_millis()
            .try_into()
            .map_err(|_| "Invalid recording timestamp")?;
        let trace = Trace::new(TraceHeader {
            sha256,
            image_size,
            #[cfg(target_os = "linux")]
            format: TraceFormat::Elf,
            #[cfg(windows)]
            format: TraceFormat::Pe,
            pid,
            started_ms,
            config,
            attached: state.attached,
        })?;
        let mut active = Self {
            binary: Arc::new(binary),
            started,
            used: 0,
            trace: Arc::new(trace),
        };
        active.append(source, regs, view, reason, false)?;
        Ok(active)
    }

    fn append(
        &mut self,
        source: &mut impl Source,
        regs: X64Registers,
        view: &StopView,
        reason: &str,
        stepped: bool,
    ) -> Result<(), String> {
        let header = &self.trace.header;
        if source.trace_identity() != Some((header.pid, self.binary.file_identity())) {
            return Err("Main executable changed or unavailable".into());
        }
        if view.frame != 0 || view.thread == 0 {
            return Err("Stopped thread unavailable".into());
        }
        let elapsed_us = self
            .started
            .elapsed()
            .as_micros()
            .try_into()
            .map_err(|_| "Recording timestamp overflow")?;
        let previous = self.trace.stops.last();
        let stepped_from_previous = stepped
            && previous.is_some_and(|p| {
                p.tid == view.thread && p.stop.checked_add(1) == Some(view.stop_number)
            });
        let memory = header
            .config
            .ranges
            .iter()
            .map(|range| {
                let address = range.address.unwrap_or(regs.rsp);
                let bytes = address
                    .checked_add(range.length as u64)
                    .and_then(|_| source.read_bytes(address, range.length).ok())
                    .filter(|b| b.len() == range.length);
                TraceMemory { address, bytes }
            })
            .collect();
        let frames = view
            .frames
            .iter()
            .take(MAX_FRAMES)
            .map(|f| TraceFrame {
                level: f.level,
                address: f.address,
                function: bounded_text(&f.function),
                module: bounded_text(&f.module),
            })
            .collect();
        let (modules, modules_truncated) = modules(view);
        let rip = regs.rip;
        // The live listing may have been scrolled to an unrelated address
        // before recording started. Never use that row as RIP evidence.
        let runtime = view.runtime.as_deref().filter(|r| r.address == rip);
        let ins = view
            .listing
            .first()
            .filter(|i| i.address == rip)
            .cloned()
            .or_else(|| source.trace_instruction(rip).filter(|i| i.address == rip));
        let bytes = runtime
            .map(|r| r.bytes.clone())
            .or_else(|| ins.as_ref().map(|i| i.bytes.clone()))
            .unwrap_or_default();
        let ins = ins.filter(|i| i.bytes == bytes);
        let instruction = ins
            .as_ref()
            .map(|i| bounded_text(&i.text))
            .unwrap_or_default();
        let function_delta = runtime
            .and_then(|r| r.function_delta)
            .or_else(|| ins.and_then(|i| i.function_delta))
            .filter(|&d| d <= rip);
        let image = runtime
            .filter(|r| !bytes.is_empty() && r.identity == self.binary.file_identity())
            .and_then(|r| image_pc(r, header));
        let stop = RecordedStop {
            seq: self.trace.stops.len() as u64 + 1,
            stop: view.stop_number,
            elapsed_us,
            tid: view.thread,
            rip,
            reason: reason.to_owned(),
            registers: registers(view, regs),
            frames,
            modules,
            modules_truncated,
            memory,
            instruction,
            bytes,
            image,
            function_delta,
            stepped_from_previous,
        };
        Arc::make_mut(&mut self.trace).push(stop, &mut self.used)
    }
}

#[cfg(target_os = "linux")]
fn image_pc(r: &RuntimePc, header: &TraceHeader) -> Option<ImagePc> {
    (r.offset.checked_add(r.bytes.len() as u64)? <= header.image_size)
        .then_some(ImagePc::ElfOffset(r.offset))
}

#[cfg(windows)]
fn image_pc(r: &RuntimePc, _: &TraceHeader) -> Option<ImagePc> {
    let delta = i64::try_from(i128::from(r.address) - i128::from(r.runtime_entry)).ok()?;
    (delta.unsigned_abs() <= u64::from(u32::MAX)).then_some(ImagePc::PeEntryDelta(delta))
}

fn registers(view: &StopView, regs: X64Registers) -> Vec<(String, String)> {
    // Always use the exact stopped context for these values. They must agree
    // with the instruction and the base of any stack-relative memory sample.
    let mut out = vec![
        ("rip".into(), format!("{:#018x}", regs.rip)),
        ("rsp".into(), format!("{:#018x}", regs.rsp)),
        ("rax".into(), format!("{:#018x}", regs.rax)),
    ];
    out.extend(
        view.registers
            .iter()
            .filter(|r| {
                (1..=32).contains(&r.name.len())
                    && !matches!(r.name.as_str(), "rip" | "rsp" | "rax")
            })
            .take(MAX_REGISTERS - out.len())
            .map(|r| (bounded_text(&r.name), bounded_text(&r.value))),
    );
    out
}

fn modules(view: &StopView) -> (Vec<TraceModule>, bool) {
    #[cfg(target_os = "linux")]
    let (rows, mut truncated) = (
        view.tools
            .regions
            .iter()
            .filter(|r| r.permissions.as_bytes().get(2) == Some(&b'x') && r.name.starts_with('/'))
            .map(|r| (r.base, &r.name)),
        view.tools.regions_truncated || view.tools.regions.is_empty(),
    );
    #[cfg(windows)]
    let (rows, mut truncated) = (view.modules.iter().map(|(base, name)| (*base, name)), false);
    let mut result = Vec::new();
    for (base, name) in rows {
        if result.len() == MAX_MODULES {
            truncated = true;
            break;
        }
        truncated |= name.len() > MAX_TEXT;
        result.push(TraceModule {
            base,
            name: bounded_text(name),
        });
    }
    (result, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::debugger::trace::MemoryRange;

    struct Fixture {
        pid: u32,
        binary: BinaryProtection,
        reads: Vec<(u64, usize)>,
    }

    impl Access for Fixture {
        fn read_register(&mut self, _: &str) -> io::Result<u64> {
            panic!("capture must use the stopped register context")
        }
        fn writable(&mut self, _: u64, _: u64) -> io::Result<bool> {
            panic!("capture cannot request an edit")
        }
        fn write_value(&mut self, _: &Edit) -> io::Result<()> {
            panic!("capture cannot edit a process")
        }
        fn read_bytes(&mut self, address: u64, len: usize) -> io::Result<Vec<u8>> {
            self.reads.push((address, len));
            Ok(vec![0x41; if address == 0x2000 { len } else { len - 1 }])
        }
    }

    impl Source for Fixture {
        fn trace_binary(&self) -> Result<BinaryProtection, String> {
            Ok(self.binary.clone())
        }
        fn trace_identity(&self) -> Option<(u32, FileIdentity)> {
            Some((self.pid, self.binary.file_identity()))
        }
        fn trace_instruction(&mut self, address: u64) -> Option<Instruction> {
            Some(Instruction {
                address,
                text: "nop".into(),
                bytes: vec![0x90],
                function_delta: None,
            })
        }
    }

    #[test]
    fn sample_true_pc_and_exact_ranges_then_freeze_on_identity_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("image");
        std::fs::write(&path, [0x90; 16]).unwrap();
        let mut source = Fixture {
            pid: 42,
            binary: BinaryProtection::open(&path).unwrap(),
            reads: vec![],
        };
        let regs = X64Registers {
            rip: 0x1004,
            rsp: 0x2000,
            rax: 1,
        };
        let mut view = StopView {
            thread: 2,
            stop_number: 7,
            runtime: Some(Arc::new(RuntimePc {
                address: regs.rip,
                bytes: vec![0x90],
                identity: source.binary.file_identity(),
                function_delta: None,
                #[cfg(target_os = "linux")]
                offset: 4,
                #[cfg(windows)]
                runtime_entry: 0x1000,
            })),
            listing: vec![Instruction {
                address: 0x5000,
                bytes: vec![0xcc],
                text: "int3".into(),
                function_delta: None,
            }],
            ..Default::default()
        };
        let shared = Shared::new(true, None);
        *shared.state.lock().unwrap() = Snapshot {
            status: Status::Paused(regs),
            pid: Some(source.pid),
            attached: true,
            message: "A later command failed".into(),
            pending: true,
            view: Some(Arc::new(view.clone())),
            revision: 4,
        };
        let mut recorder = Recorder::default();
        recorder.stopped(&mut source, &shared, regs, &view, "Breakpoint", false);
        assert!(source.reads.is_empty());
        let config = TraceConfig {
            ranges: vec![
                MemoryRange {
                    address: None,
                    length: 7,
                },
                MemoryRange {
                    address: Some(0x3000),
                    length: 11,
                },
            ],
            ..Default::default()
        };
        recorder.control(&mut source, &shared, Command::StartRecording(config));
        let snapshot = || shared.recording.lock().unwrap().trace.clone().unwrap();
        let first = snapshot();
        let stop = &first.stops[0];
        assert_eq!(stop.reason, "Breakpoint");
        assert_eq!(stop.instruction, "nop");
        assert_eq!(stop.bytes, [0x90]);
        assert!(stop.image.is_some());
        assert_eq!(source.reads, [(0x2000, 7), (0x3000, 11)]);
        assert_eq!(stop.memory[0].bytes, Some(vec![0x41; 7]));
        assert_eq!(stop.memory[1].bytes, None, "short read");
        assert_eq!(
            first.header.sha256,
            crate::session::fingerprint(&path).unwrap()
        );

        recorder.command(&Command::Inspect(Inspect::Apply));
        recorder.command(&Command::Step);
        view.stop_number += 1;
        recorder.stopped(&mut source, &shared, regs, &view, "Step", true);
        assert!(!snapshot().stops[1].stepped_from_previous);
        assert_eq!(
            first.stops.len(),
            1,
            "published snapshots must be immutable"
        );

        recorder.command(&Command::Step);
        view.stop_number += 1;
        recorder.stopped(&mut source, &shared, regs, &view, "Step", true);
        let valid = snapshot();
        assert!(valid.stops[2].stepped_from_previous);
        valid.validate().unwrap();

        source.pid += 1;
        view.stop_number += 1;
        recorder.stopped(&mut source, &shared, regs, &view, "Stop", false);
        assert!(!shared.recording.lock().unwrap().active);
        assert!(Arc::ptr_eq(&valid, &snapshot()));
        assert_eq!(source.reads.len(), 6);
    }
}
