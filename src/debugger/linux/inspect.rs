use super::records::{body, fields, get, required};
use super::*;
fn hex(value: &str) -> Option<u64> {
    u64::from_str_radix(value.strip_prefix("0x")?, 16).ok()
}
fn number(value: &str) -> io::Result<u32> {
    value.parse().map_err(io::Error::other)
}
fn label(s: &str) -> String {
    s.chars()
        .take(160)
        .collect::<String>()
        .replace("\\t", "    ")
}

fn threads(gdb: &mut Gdb, view: &mut StopView) -> io::Result<()> {
    let reply = gdb.send("-thread-info")?;
    let root = fields(body(&reply)?)?;
    view.thread = number(required(&root, "current-thread-id")?)?;
    let rows = fields(required(&root, "threads")?)?;
    if rows.len() > 128 {
        view.warnings.push("Showing first 128 threads".into());
    }
    for (_, row) in rows.into_iter().take(128) {
        let f = fields(row)?;
        let frame = fields(get(&f, "frame").unwrap_or(""))?;
        view.threads.push(Thread {
            id: number(required(&f, "id")?)?,
            name: label(
                get(&f, "name")
                    .or_else(|| get(&f, "target-id"))
                    .unwrap_or("?"),
            ),
            function: label(get(&frame, "func").unwrap_or("?")),
        });
    }
    Ok(())
}

fn frames(gdb: &mut Gdb) -> io::Result<Vec<Frame>> {
    let reply = gdb.send("-stack-list-frames 0 63")?;
    fields(required(&fields(body(&reply)?)?, "stack")?)?
        .into_iter()
        .take(64)
        .map(|(_, row)| {
            let f = fields(row)?;
            Ok(Frame {
                level: number(required(&f, "level")?)?,
                address: get(&f, "addr").and_then(hex),
                function: label(get(&f, "func").unwrap_or("?")),
                module: label(get(&f, "from").or_else(|| get(&f, "file")).unwrap_or("")),
            })
        })
        .collect()
}

fn registers(
    gdb: &mut Gdb,
    thread: u32,
    frame: u32,
    previous: Option<&StopView>,
) -> io::Result<Vec<Register>> {
    let reply = gdb.send("-data-list-register-names")?;
    let names = fields(required(&fields(body(&reply)?)?, "register-names")?)?;
    // x86-64 general, segment, x87, XMM0-15 and MXCSR. Request raw values
    // so changed bits are visible even for NaNs and signed zero.
    let ids = (0..names.len().min(57))
        .filter(|&n| !names[n].1.is_empty())
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(" ");
    let reply = gdb.send(&format!(
        "-data-list-register-values --thread {thread} --frame {frame} r {ids}"
    ))?;
    let mut output = Vec::new();
    for (_, row) in fields(required(&fields(body(&reply)?)?, "register-values")?)?
        .into_iter()
        .take(57)
    {
        let f = fields(row)?;
        let index = number(required(&f, "number")?)? as usize;
        let Some(&(_, name)) = names.get(index) else {
            continue;
        };
        let raw = required(&f, "value")?;
        let value = raw
            .rsplit_once("uint128 = ")
            .map_or(raw, |(_, v)| v.trim_end_matches('}'));
        let value = label(value);
        let changed = previous.is_some_and(|p| {
            p.registers
                .iter()
                .any(|r| r.name == name && r.value != value)
        });
        output.push(Register {
            name: label(name),
            value,
            changed,
        });
    }
    Ok(output)
}

fn listing(gdb: &mut Gdb, address: u64) -> io::Result<Vec<Instruction>> {
    let end = address
        .checked_add(96)
        .ok_or_else(|| io::Error::other("Listing exceeds address space"))?;
    let reply = gdb.send(&format!(
        "-data-disassemble -s 0x{address:x} -e 0x{end:x} -- 2"
    ))?;
    let mut rows = Vec::new();
    for (_, row) in fields(required(&fields(body(&reply)?)?, "asm_insns")?)?
        .into_iter()
        .take(96)
    {
        let f = fields(row)?;
        if let Some(pc) = get(&f, "address")
            .and_then(hex)
            .filter(|pc| (address..end).contains(pc))
        {
            let bytes = get(&f, "opcodes")
                .and_then(|s| {
                    s.split_ascii_whitespace()
                        .take(16)
                        .map(|byte| u8::from_str_radix(byte, 16).ok())
                        .collect::<Option<Vec<_>>>()
                })
                .filter(|v| v.len() <= 15)
                .unwrap_or_default();
            rows.push(Instruction {
                bytes,
                function_delta: get(&f, "offset").and_then(|s| s.parse().ok()),
                address: pc,
                text: label(required(&f, "inst")?),
            });
        }
    }
    Ok(rows)
}

// GDB omits exhausted ignore counts and doesn't know about log-only
// actions. Keep the original rule for each active advanced point.
type Rules = std::collections::BTreeMap<u32, (u64, BreakRule)>;

fn breakpoints(gdb: &mut Gdb, rules: &mut Rules) -> io::Result<Vec<Breakpoint>> {
    let reply = gdb.send("-break-list")?;
    let table = fields(required(&fields(body(&reply)?)?, "BreakpointTable")?)?;
    let mut result = Vec::new();
    for (_, row) in fields(required(&table, "body")?)? {
        let f = fields(row)?;
        let id = number(required(&f, "number")?)?;
        let rule = rules.get(&id);
        result.push(Breakpoint {
            id,
            rule: rule.map(|(_, rule)| rule.clone()),
            address: rule
                .map(|(a, _)| *a)
                .or_else(|| get(&f, "addr").and_then(hex)),
            enabled: get(&f, "enabled") == Some("y"),
            hits: get(&f, "times").and_then(|s| s.parse().ok()).unwrap_or(0),
            pending: get(&f, "pending").is_some() || get(&f, "addr") == Some("<PENDING>"),
            location: label(get(&f, "original-location").unwrap_or("?")),
        });
    }
    rules.retain(|id, _| result.iter().any(|bp| bp.id == *id));
    Ok(result)
}

fn insertion(reply: &str) -> io::Result<(u32, Option<u64>)> {
    let rows = fields(body(reply)?)?;
    let (_, row) = rows
        .iter()
        .find(|(name, _)| matches!(*name, "bkpt" | "wpt" | "hw-awpt" | "hw-rwpt"))
        .ok_or_else(bad)?;
    let f = fields(row)?;
    Ok((
        number(required(&f, "number")?)?,
        get(&f, "addr").and_then(hex),
    ))
}

// A GDB -t survives unrelated stops. The supervisor explicitly removes
// this point on interruption or a failed resume, as well as on a hit.
pub(super) fn temporary(gdb: &mut Gdb, pc: u64) -> io::Result<u32> {
    Ok(insertion(&gdb.send(&format!("-break-insert *0x{pc:x}"))?)?.0)
}

fn duplicate() -> io::Error {
    io::Error::other("A breakpoint or watchpoint already exists at this location")
}

fn check_insert(points: &[Breakpoint], address: Option<u64>) -> io::Result<()> {
    if points.len() >= MAX_BREAKPOINTS {
        return Err(io::Error::other("64 breakpoint limit reached"));
    }
    if address.is_some() && points.iter().any(|b| b.address == address) {
        return Err(duplicate());
    }
    Ok(())
}

fn decode_memory(page: &mut Memory, reply: &str) -> io::Result<()> {
    let bad = || io::Error::other("Invalid GDB memory range");
    for (_, row) in fields(required(&fields(body(reply)?)?, "memory")?)? {
        let f = fields(row)?;
        let start = hex(required(&f, "begin")?).ok_or_else(bad)?;
        let data = required(&f, "contents")?;
        let end = hex(required(&f, "end")?).ok_or_else(bad)?;
        let offset = start.checked_sub(page.address).ok_or_else(bad)? as usize;
        if !data.is_ascii()
            || !data.len().is_multiple_of(2)
            || end.checked_sub(start) != Some((data.len() / 2) as u64)
            || offset > PAGE
            || data.len() / 2 > PAGE - offset
        {
            return Err(bad());
        }
        for i in 0..data.len() / 2 {
            page.bytes[offset + i] =
                Some(u8::from_str_radix(&data[i * 2..i * 2 + 2], 16).map_err(|_| bad())?);
        }
    }
    Ok(())
}

fn memory(gdb: &mut Gdb, address: u64, follow_stack: bool, previous: Option<&StopView>) -> Memory {
    let mut page = Memory {
        address,
        follow_stack,
        bytes: [None; PAGE],
        changed: [false; PAGE],
    };
    let size = PAGE.min(u64::MAX.saturating_sub(address) as usize);
    if size > 0
        && let Ok(reply) = gdb.send(&format!("-data-read-memory-bytes 0x{address:x} {size}"))
        && decode_memory(&mut page, &reply).is_err()
    {
        page.bytes.fill(None);
    }
    if let Some(old) = previous.and_then(|v| v.memory.as_ref()) {
        for (i, byte) in page.bytes.iter().enumerate() {
            if let Some(j) = address
                .checked_add(i as u64)
                .and_then(|a| a.checked_sub(old.address))
                && let Some(Some(before)) = old.bytes.get(j as usize)
            {
                page.changed[i] = byte.is_some_and(|b| b != *before);
            }
        }
    }
    page
}

#[derive(Default)]
pub(super) struct Inspector {
    tools: Tools,
    rules: Rules,
    points_available: bool,
    current: Arc<StopView>,
    previous: Option<Arc<StopView>>,
    pinned: Option<u64>,
    stop_number: u64,
}
impl Inspector {
    pub(super) fn plan(&self, pid: u32) -> Option<Plan> {
        if !self.points_available || !self.rules.is_empty() {
            return None;
        }
        Plan::save(pid, &self.current.breakpoints)
    }

    pub(super) fn cancel_preview(&mut self) {
        if self.tools.preview.take().is_some() {
            Arc::make_mut(&mut self.current).tools.preview = None;
        }
    }

    pub(super) fn log_hit(&mut self, id: u32, pc: u64) -> bool {
        let Some((address, rule)) = self.rules.get(&id) else {
            return false;
        };
        let log = *address == pc && rule.log;
        if rule.once {
            self.rules.remove(&id);
        }
        log
    }

    pub(super) fn run_to(&mut self, gdb: &mut Gdb, pc: u64) -> io::Result<u32> {
        if super::registers(gdb)?.rip == pc {
            return Err(io::Error::other("Already at the selected instruction"));
        }
        check_insert(&breakpoints(gdb, &mut self.rules)?, Some(pc))?;
        temporary(gdb, pc)
    }

    pub fn warn(&mut self, message: String) {
        Arc::make_mut(&mut self.current).warnings.push(message);
    }

    pub fn view(&self) -> Arc<StopView> {
        self.current.clone()
    }

    pub fn stopped(&mut self, gdb: &mut Gdb, regs: X64Registers) {
        self.tools.preview = None;
        self.stop_number = self.stop_number.saturating_add(1);
        self.previous = Some(self.current.clone());
        self.capture(gdb, regs);
    }

    pub(super) fn capture(&mut self, gdb: &mut Gdb, regs: X64Registers) {
        let mut view = StopView::default();
        let (regions, truncated) = gdb
            .pid
            .and_then(|pid| regions(pid).ok())
            .unwrap_or_default();
        self.tools.regions = regions.into();
        self.tools.regions_truncated = truncated;
        if self.tools.regions.is_empty() {
            view.warnings.push("Memory map unavailable".into())
        }
        if let Err(e) = threads(gdb, &mut view) {
            view.warnings.push(format!("Threads: {e}"));
        }
        view.frames = frames(gdb).unwrap_or_else(|e| {
            view.warnings.push(format!("Call stack: {e}"));
            Vec::new()
        });
        self.points_available = true;
        view.breakpoints = breakpoints(gdb, &mut self.rules).unwrap_or_else(|e| {
            self.points_available = false;
            view.warnings.push(format!("Breakpoints: {e}"));
            Vec::new()
        });
        self.current = Arc::new(view);
        self.select_frame(gdb, regs, 0);
        let view = Arc::make_mut(&mut self.current);
        view.stop_number = self.stop_number;
        view.runtime = gdb
            .pid
            .zip(view.listing.first())
            .and_then(|(pid, ins)| super::RuntimePc::capture(pid, regs.rip, ins))
            .map(Arc::new);
    }

    fn select_frame(&mut self, gdb: &mut Gdb, regs: X64Registers, level: u32) {
        let view = Arc::make_mut(&mut self.current);
        view.listing_runtime = None;
        view.frame = level;
        let previous = self
            .previous
            .as_deref()
            .filter(|p| p.thread != 0 && p.thread == view.thread && p.frame == level);
        view.registers = registers(gdb, view.thread, level, previous).unwrap_or_else(|e| {
            view.warnings.push(format!("Registers: {e}"));
            Vec::new()
        });
        let pc = if level == 0 {
            Some(regs.rip)
        } else {
            view.frames
                .iter()
                .find(|f| f.level == level)
                .and_then(|f| f.address)
        };
        view.listing = pc
            .map(|a| {
                listing(gdb, a).unwrap_or_else(|e| {
                    view.warnings.push(format!("Listing: {e}"));
                    Vec::new()
                })
            })
            .unwrap_or_default();
        let sp = if level == 0 {
            Some(regs.rsp)
        } else {
            view.registers
                .iter()
                .find(|r| r.name == "rsp")
                .and_then(|r| hex(&r.value))
        };
        view.memory = self
            .pinned
            .or(sp)
            .map(|a| memory(gdb, a, self.pinned.is_none(), previous));
        self.tools.refresh(view, gdb);
    }

    pub fn inspect(
        &mut self,
        gdb: &mut Gdb,
        regs: X64Registers,
        action: Inspect,
    ) -> io::Result<X64Registers> {
        let view = Arc::make_mut(&mut self.current);
        view.warnings.clear();
        let invalid = || io::Error::other("Invalid debugger selection");
        if !matches!(action, Inspect::Apply) {
            self.tools.preview = None;
            view.tools.preview = None;
        }
        match action {
            Inspect::Preview(_)
            | Inspect::Apply
            | Inspect::Cancel
            | Inspect::Watch(_)
            | Inspect::Unwatch(_) => {
                let apply = action == Inspect::Apply;
                view.tools.preview = None;
                if matches!(action, Inspect::Preview(_) | Inspect::Apply)
                    && let Err(e) = check_edit_context(gdb, view)
                {
                    self.tools.preview = None;
                    return Err(e);
                }
                self.tools.action(view, action, gdb)?;
                if apply {
                    let active = super::registers(gdb)?;
                    self.capture(gdb, active);
                    return Ok(active);
                }
                self.tools.refresh(view, gdb);
            }
            Inspect::Advanced {
                address,
                kind,
                condition,
                ignore,
                once,
                log,
            } => {
                let points = breakpoints(gdb, &mut self.rules)?;
                check_insert(&points, Some(address))?;
                let rule = BreakRule {
                    kind,
                    condition: condition.clone(),
                    ignore,
                    once,
                    log,
                };
                let op = match kind {
                    BreakKind::Software => "-break-insert",
                    BreakKind::Hardware => "-break-insert -h",
                    BreakKind::Read => "-break-watch -r",
                    BreakKind::Write => "-break-watch",
                    BreakKind::Access => "-break-watch -a",
                };
                let cmd = if op.starts_with("-break-watch") {
                    if condition.is_some() || ignore != 0 || once || log {
                        return Err(bad());
                    }
                    format!(r#"{op} "*(unsigned char*)0x{address:x}""#)
                } else {
                    let cond = if let Some((name, value)) = condition {
                        if !tools::REGS.contains(&name.as_str()) {
                            return Err(bad());
                        }
                        format!(r#" -c "${name}==0x{value:x}""#)
                    } else {
                        String::new()
                    };
                    let temp = if once { " -t" } else { "" };
                    let ignore = i32::try_from(ignore)
                        .map_err(|_| io::Error::other("Skip count too large"))?;
                    format!("{op}{temp}{cond} -i {ignore} *0x{address:x}")
                };
                let reply = gdb.send(&cmd)?;
                self.points_available = false;
                self.rules.insert(insertion(&reply)?.0, (address, rule));
                view.breakpoints.clear();
                view.breakpoints = breakpoints(gdb, &mut self.rules)?;
                self.points_available = true;
            }
            Inspect::Thread(id) => {
                if !view.threads.iter().any(|t| t.id == id) {
                    return Err(invalid());
                }
                gdb.send(&format!("-thread-select {id}"))?;
                let active = super::registers(gdb)?;
                self.capture(gdb, active);
                return Ok(active);
            }
            Inspect::Frame(level) => {
                if !view.frames.iter().any(|f| f.level == level) {
                    return Err(invalid());
                }
                self.select_frame(gdb, regs, level);
            }
            Inspect::Memory(address) => {
                let base = address
                    .or_else(|| {
                        if view.frame == 0 {
                            Some(regs.rsp)
                        } else {
                            view.registers
                                .iter()
                                .find(|r| r.name == "rsp")
                                .and_then(|r| hex(&r.value))
                        }
                    })
                    .ok_or_else(invalid)?;
                self.pinned = address;
                let old = self
                    .previous
                    .as_deref()
                    .filter(|p| p.thread != 0 && p.thread == view.thread && p.frame == view.frame);
                view.memory = Some(memory(gdb, base, address.is_none(), old));
            }
            Inspect::Listing(address) => {
                view.listing.clear();
                view.listing_runtime = None;
                view.listing = listing(gdb, address)?;
                view.listing_runtime = gdb
                    .pid
                    .zip(view.listing.first())
                    .and_then(|(pid, ins)| RuntimePc::capture(pid, address, ins))
                    .map(Arc::new);
            }
            action => {
                let points = breakpoints(gdb, &mut self.rules)?;
                let cmd = match action {
                    Inspect::BreakAt(address) => {
                        check_insert(&points, Some(address))?;
                        format!("-break-insert *0x{address:x}")
                    }
                    Inspect::BreakSymbol(name) => {
                        if !valid_symbol(&name) {
                            return Err(io::Error::other(
                                "Enter a hexadecimal address or a simple function name",
                            ));
                        }
                        check_insert(&points, None)?;
                        if points.iter().any(|b| b.location == name) {
                            return Err(duplicate());
                        }
                        format!("-break-insert -f {name}")
                    }
                    Inspect::Enable(id, _) | Inspect::Remove(id) => {
                        if !points.iter().any(|b| b.id == id) {
                            return Err(invalid());
                        }
                        let op = match action {
                            Inspect::Enable(_, true) => "enable",
                            Inspect::Enable(_, false) => "disable",
                            _ => "delete",
                        };
                        format!("-break-{op} {id}")
                    }
                    _ => unreachable!(),
                };
                let reply = gdb.send(&cmd)?;
                if cmd.starts_with("-break-insert -f") {
                    let (id, address) = insertion(&reply)?;
                    if address.is_some() && points.iter().any(|b| b.address == address) {
                        gdb.send(&format!("-break-delete {id}"))?;
                        return Err(duplicate());
                    }
                }
                self.points_available = false;
                view.breakpoints.clear();
                view.breakpoints = breakpoints(gdb, &mut self.rules)?;
                self.points_available = true;
            }
        }
        Ok(regs)
    }
}

fn regions(pid: u32) -> io::Result<(Vec<Region>, bool)> {
    let mut data = vec![];
    File::open(format!("/proc/{pid}/maps"))?
        .take(2_097_153)
        .read_to_end(&mut data)?;
    let truncated = data.len() > 2_097_152;
    if truncated {
        let last = data.iter().rposition(|b| *b == b'\n').ok_or_else(bad)?;
        data.truncate(last);
    }
    let mut out = vec![];
    for line in String::from_utf8_lossy(&data).lines() {
        if out.len() == 8192 {
            return Ok((out, true));
        }
        let mut fields = line.split_ascii_whitespace();
        let (start, end) = fields
            .next()
            .and_then(|s| s.split_once('-'))
            .ok_or_else(bad)?;
        let base = u64::from_str_radix(start, 16).map_err(|_| bad())?;
        let end = u64::from_str_radix(end, 16).map_err(|_| bad())?;
        let permissions = fields.next().ok_or_else(bad)?.into();
        let name = fields
            .skip(3)
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(256)
            .collect();
        if base >= end {
            return Err(bad());
        }
        out.push(Region {
            base,
            end,
            permissions,
            name,
        });
    }
    Ok((out, truncated))
}
fn register_id(gdb: &mut Gdb, name: &str) -> io::Result<usize> {
    let reply = gdb.send("-data-list-register-names")?;
    let names = fields(required(&fields(body(&reply)?)?, "register-names")?)?;
    names.iter().position(|(_, n)| *n == name).ok_or_else(bad)
}

fn check_edit_context(gdb: &mut Gdb, view: &StopView) -> io::Result<()> {
    let reply = gdb.send("-thread-info")?;
    let root = fields(body(&reply)?)?;
    let thread = number(required(&root, "current-thread-id")?)?;
    let reply = gdb.send("-stack-info-frame")?;
    let frame = fields(required(&fields(body(&reply)?)?, "frame")?)?;
    if thread == 0
        || thread != view.thread
        || required(&frame, "level")? != "0"
        || gdb.stop.is_some()
    {
        return Err(io::Error::other("Debugger context changed. Preview again."));
    }
    Ok(())
}

impl capture::Source for Gdb {
    fn trace_binary(&self) -> Result<crate::session::BinaryProtection, String> {
        let pid = self.pid.ok_or("Missing target PID")?;
        let path = format!("/proc/{pid}/exe");
        // Opening the procfs magic link pins the running executable inode,
        // even if its original pathname was unlinked or replaced. The name
        // from read_link is only a protected destination, never read as input.
        let file = File::open(&path).map_err(|e| e.to_string())?;
        let name = std::fs::read_link(path).map_err(|e| e.to_string())?;
        crate::session::BinaryProtection::from_open_file(&name, file)
    }

    fn trace_identity(&self) -> Option<(u32, crate::model::FileIdentity)> {
        let pid = self.pid?;
        let metadata = std::fs::metadata(format!("/proc/{pid}/exe")).ok()?;
        Some((pid, crate::model::FileIdentity::from_metadata(&metadata)?))
    }

    fn trace_instruction(&mut self, rip: u64) -> Option<Instruction> {
        listing(self, rip).ok()?.into_iter().next()
    }
}

impl Access for Gdb {
    fn read_register(&mut self, name: &str) -> io::Result<u64> {
        let id = register_id(self, name)?;
        let reply = self.send(&format!("-data-list-register-values r {id}"))?;
        let values = fields(required(&fields(body(&reply)?)?, "register-values")?)?;
        let [(_, row)] = values.as_slice() else {
            return Err(bad());
        };
        let value = fields(row)?;
        if number(required(&value, "number")?)? as usize != id {
            return Err(bad());
        }
        hex(required(&value, "value")?).ok_or_else(bad)
    }
    fn writable(&mut self, address: u64, end: u64) -> io::Result<bool> {
        Ok(regions(self.pid.ok_or_else(bad)?)?
            .0
            .iter()
            .any(|r| r.base <= address && end <= r.end && r.permissions == "rw-p"))
    }
    fn read_bytes(&mut self, address: u64, n: usize) -> io::Result<Vec<u8>> {
        let reply = self.send(&format!("-data-read-memory-bytes 0x{address:x} {n}"))?;
        let mut page = Memory {
            address,
            follow_stack: false,
            bytes: [None; PAGE],
            changed: [false; PAGE],
        };
        decode_memory(&mut page, &reply)?;
        page.bytes
            .get(..n)
            .ok_or_else(bad)?
            .iter()
            .copied()
            .collect::<Option<_>>()
            .ok_or_else(bad)
    }
    fn write_value(&mut self, e: &Edit) -> io::Result<()> {
        match e {
            Edit::Register(name, value) => {
                let id = register_id(self, name)?;
                self.send(&format!("-data-write-register-values x {id} 0x{value:x}"))?;
            }
            Edit::Memory(address, bytes) => {
                let data = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
                self.send(&format!("-data-write-memory-bytes 0x{address:x} {data}"))?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn partial_memory_keeps_holes_and_rejects_overflow() {
        let mut page = Memory {
            address: 0x100,
            follow_stack: false,
            bytes: [None; PAGE],
            changed: [false; PAGE],
        };
        decode_memory(
            &mut page,
            r#"1^done,memory=[{begin="0x102",end="0x104",contents="0041"}]"#,
        )
        .unwrap();
        assert_eq!(page.bytes[..5], [None, None, Some(0), Some(65), None]);
        assert!(
            decode_memory(
                &mut page,
                r#"1^done,memory=[{begin="0x1ff",end="0x201",contents="abcd"}]"#
            )
            .is_err()
        );
    }
}
