use super::*;
use crate::{
    file_offsets::{self, FileAddress},
    model::{BinaryInfo, FileIdentity},
};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Formatter, IntelFormatter};
use windows_sys::Win32::{Storage::FileSystem::GetFinalPathNameByHandleW, System::Memory::*};

#[derive(Debug, Clone)]
pub struct RuntimePc {
    pub address: u64,
    pub identity: FileIdentity,
    pub runtime_entry: u64,
    pub bytes: Vec<u8>,
    pub function_delta: Option<u64>,
}
impl RuntimePc {
    pub fn resolve(&self, info: &BinaryInfo) -> Option<(u64, u64)> {
        // The loader can rewrite ImageBase in the mapped headers. Anchor
        // the RVA translation at AddressOfEntryPoint in both views.
        let preferred = info.entry.checked_add_signed(
            i64::try_from(i128::from(self.address) - i128::from(self.runtime_entry)).ok()?,
        )?;
        let len = self.bytes.len() as u64;
        if info.source_identity != Some(self.identity)
            || info.format != "PE"
            || info.architecture != "x86-64"
            || !(1..=15).contains(&len)
        {
            return None;
        }
        let mut rows = info
            .sections
            .iter()
            .filter(|s| s.executable && s.backs(preferred, len));
        let offset = rows.next()?.file_offset_at(preferred)?;
        if rows.next().is_some() || offset.checked_add(len)? > info.file_len {
            return None;
        }
        for i in 0..len {
            if !matches!(file_offsets::address_at(&info.sections,info.file_len,offset+i),FileAddress::One(a) if a==preferred.checked_add(i)?)
            {
                return None;
            }
        }
        Some((preferred, offset))
    }
    pub fn static_address(&self, info: &BinaryInfo) -> Option<u64> {
        self.resolve(info).map(|(pc, _)| pc)
    }
}
pub(super) struct Module {
    pub(super) stamp: Option<ImageStamp>,
    pub(super) entry: Option<u64>,
    end: u64,
    name: String,
}
fn registers(c: &CONTEXT) -> [(&'static str, u64); 18] {
    [
        ("rip", c.Rip),
        ("rsp", c.Rsp),
        ("rbp", c.Rbp),
        ("rax", c.Rax),
        ("rbx", c.Rbx),
        ("rcx", c.Rcx),
        ("rdx", c.Rdx),
        ("rsi", c.Rsi),
        ("rdi", c.Rdi),
        ("r8", c.R8),
        ("r9", c.R9),
        ("r10", c.R10),
        ("r11", c.R11),
        ("r12", c.R12),
        ("r13", c.R13),
        ("r14", c.R14),
        ("r15", c.R15),
        ("eflags", c.EFlags as u64),
    ]
}
pub(super) fn register(c: &CONTEXT, name: &str) -> Result<u64> {
    registers(c)
        .into_iter()
        .find_map(|(key, value)| (key == name).then_some(value))
        .ok_or_else(bad)
}
impl Debugger {
    fn read(&self, pc: u64, out: &mut [u8]) -> usize {
        if pc.checked_add(out.len() as u64).is_none() {
            return 0;
        }
        let mut n = 0;
        // SAFETY: only the kernel dereferences the remote address. The output
        // slice and count are writable for the entire bounded request.
        unsafe {
            ReadProcessMemory(
                self.handle(),
                pc as _,
                out.as_mut_ptr().cast(),
                out.len(),
                &mut n,
            )
        };
        n.min(out.len())
    }
    fn headers(&self, base: u64) -> Option<(u64, Option<u64>)> {
        // Only fixed loader fields from a live mapping, never a path or
        // section table. Static PE sections come from the analysis worker.
        let mut off = [0; 4];
        if self.read(base.checked_add(60)?, &mut off) != 4 {
            return None;
        }
        let nt = u32::from_le_bytes(off);
        if nt > 1024 * 1024 {
            return None;
        }
        let mut hdr = [0; 84];
        if self.read(base.checked_add(nt.into())?, &mut hdr) != hdr.len()
            || &hdr[..6] != b"PE\0\0\x64\x86"
            || hdr[24..26] != [11, 2]
        {
            return None;
        }

        let end = base.checked_add(u32::from_le_bytes(hdr[80..84].try_into().ok()?).into())?;
        let entry = base.checked_add(u32::from_le_bytes(hdr[40..44].try_into().ok()?).into())?;
        Some((end, (entry > base && entry < end).then_some(entry)))
    }
    pub(super) fn load(&mut self, base: u64, h: HANDLE) -> Result<()> {
        let file = if h.is_null() || h == INVALID_HANDLE_VALUE {
            None
        } else {
            // SAFETY: CREATE_PROCESS and LOAD_DLL transfer the file handle
            // to the debugger, unlike their borrowed thread/process handles.
            Some(unsafe { File::from_raw_handle(h) })
        };
        if self.modules.len() >= 2048 {
            return Err(io::Error::other("Module limit reached"));
        }
        let mut path = [0; 1024];
        let name = file
            .as_ref()
            .and_then(|_| {
                // SAFETY: file is live and path is a writable UTF-16 array.
                let n = unsafe {
                    GetFinalPathNameByHandleW(h, path.as_mut_ptr(), path.len() as u32, 0)
                } as usize;
                (n > 0 && n < path.len()).then(|| String::from_utf16_lossy(&path[..n]))
            })
            .unwrap_or_else(|| format!("Module {base:#x}"));
        let stamp = file.as_ref().and_then(|f| ImageStamp::read(f).ok());
        let (end, entry) = self.headers(base).unwrap_or((base, None));
        self.modules.insert(
            base,
            Module {
                stamp,
                name,
                end,
                entry,
            },
        );
        Ok(())
    }
    pub(super) fn unload(&mut self, base: u64) {
        if let Some(m) = self.modules.remove(&base) {
            let inside = |pc: &u64| (base..m.end).contains(pc);
            self.patches.retain(|pc, _| !inside(pc));
            self.points
                .retain(|b| !b.address.as_ref().is_some_and(inside));
            self.temporary = self.temporary.filter(|pc| !inside(pc));
            if self.symbols {
                // SAFETY: a session-owned symbol table and the unloaded module base.
                unsafe { SymUnloadModule64(self.handle(), base) };
            }
        }
    }
    fn module(&self, pc: u64) -> Option<(u64, &Module)> {
        let (&base, m) = self.modules.range(..=pc).next_back()?;
        (pc < m.end).then_some((base, m))
    }
    pub(super) fn debug_string(&self, s: OUTPUT_DEBUG_STRING_INFO, shared: &Shared) {
        let wide = s.fUnicode != 0;
        let mut buf =
            vec![0; (usize::from(s.nDebugStringLength) * if wide { 2 } else { 1 }).min(8192)];
        let n = self.read(s.lpDebugStringData as u64, &mut buf);
        buf.truncate(n);
        if wide {
            let text = String::from_utf16_lossy(
                &buf.as_chunks::<2>()
                    .0
                    .iter()
                    .map(|w| u16::from_le_bytes([w[0], w[1]]))
                    .take_while(|unit| *unit != 0)
                    .collect::<Vec<_>>(),
            );
            shared.output(text.as_bytes())
        } else {
            let end = buf.iter().position(|&byte| byte == 0).unwrap_or(buf.len());
            shared.output(&buf[..end])
        }
    }
    fn original(&self, pc: u64) -> Result<u8> {
        let mut region = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: region has the declared size, pc is a remote address.
        if unsafe { VirtualQueryEx(self.handle(), pc as _, &mut region, size_of_val(&region)) } == 0
            || region.State != MEM_COMMIT
            || !matches!(
                region.Protect,
                PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
            )
        {
            return Err(io::Error::other("Breakpoint needs executable memory"));
        }
        let mut b = [0];
        if self.read(pc, &mut b) != 1 || b[0] == 0xcc {
            return Err(io::Error::other("Cannot replace breakpoint byte"));
        }
        Ok(b[0])
    }
    fn write(&self, pc: u64, b: u8) -> Result<()> {
        // SAFETY: one byte at a validated stopped instruction, either INT3
        // or the byte saved for that exact address. No arbitrary write API.
        unsafe {
            ok(WriteProcessMemory(
                self.handle(),
                pc as _,
                (&b as *const u8).cast(),
                1,
                null_mut(),
            ))?;
            ok(FlushInstructionCache(self.handle(), pc as _, 1))
        }
    }
    pub(super) fn arm(&mut self) -> Result<()> {
        for pc in self
            .points
            .iter()
            .filter(|b| b.enabled)
            .filter_map(|b| b.address)
            .chain(self.temporary)
        {
            if self.patches.contains_key(&pc) {
                continue;
            }
            let b = self.original(pc)?;
            self.patches.insert(pc, b);
            self.write(pc, 0xcc)?;
        }
        Ok(())
    }
    pub(super) fn restore(&mut self) -> Result<()> {
        while let Some((&pc, &b)) = self.patches.first_key_value() {
            let mut current = [0];
            if self.read(pc, &mut current) == 1 && current[0] == 0xcc {
                self.write(pc, b)?
            }
            self.patches.remove(&pc);
        }
        Ok(())
    }
    pub(super) fn check_location(&self, pc: u64) -> Result<()> {
        if self.points.len() >= MAX_BREAKPOINTS || self.points.iter().any(|b| b.address == Some(pc))
        {
            return Err(io::Error::other("Duplicate breakpoint or limit reached"));
        }
        self.original(pc).map(|_| ())
    }
    pub(super) fn add(
        &mut self,
        pc: u64,
        location: String,
        enabled: bool,
        rule: Option<BreakRule>,
    ) -> Result<()> {
        self.check_location(pc)?;
        let id = (1..=MAX_BREAKPOINTS as u32)
            .find(|id| self.points.iter().all(|b| b.id != *id))
            .unwrap();
        self.points.push(Breakpoint {
            id,
            rule,
            location,
            address: Some(pc),
            enabled,
            hits: 0,
            pending: false,
        });
        Ok(())
    }
    fn listing(&self, pc: u64) -> Vec<Instruction> {
        let mut buf = [0; 1024];
        let n = self.read(pc, &mut buf);
        let mut decoder = Decoder::with_ip(64, &buf[..n], pc, DecoderOptions::NONE);
        let mut fmt = IntelFormatter::new();
        let mut out = vec![];
        while decoder.can_decode() && out.len() < 64 {
            let start = decoder.position();
            let i = decoder.decode();
            if i.is_invalid() {
                break;
            }
            let mut text = String::new();
            fmt.format(&i, &mut text);
            out.push(Instruction {
                address: i.ip(),
                text,
                bytes: buf[start..decoder.position()].to_vec(),
                function_delta: None,
            });
        }
        out
    }
    pub(super) fn call_return(&self, pc: u64) -> Option<u64> {
        let mut bytes = [0; 15];
        let n = self.read(pc, &mut bytes);
        let i = Decoder::with_ip(64, &bytes[..n], pc, DecoderOptions::NONE).decode();
        matches!(
            i.flow_control(),
            FlowControl::Call | FlowControl::IndirectCall
        )
        .then_some(i.next_ip())
    }
    pub(super) fn init_symbols(&mut self) {
        // SAFETY: SESSION serializes all DbgHelp calls. Supply an empty
        // search path instead of inheriting a symbol server configuration.
        self.symbols = unsafe { SymInitializeW(self.handle(), [0u16].as_ptr(), 1) } != 0;
    }
    fn symbol(&self, pc: u64) -> (String, Option<u64>) {
        if self.symbols {
            let mut pkg = SYMBOL_INFO_PACKAGEW::default();
            pkg.si.SizeOfStruct = size_of::<SYMBOL_INFOW>() as u32;
            pkg.si.MaxNameLen = 256;
            let mut delta = 0;
            // SAFETY: the package has space for 2000 extra UTF-16 units.
            // Name begins in si and continues in that contiguous storage.
            unsafe {
                if SymFromAddrW(self.handle(), pc, &mut delta, &mut pkg.si) != 0
                    && pkg.si.NameLen <= 256
                {
                    let units =
                        std::slice::from_raw_parts(pkg.si.Name.as_ptr(), pkg.si.NameLen as usize);
                    return (String::from_utf16_lossy(units), Some(delta));
                }
            }
        }
        (format!("{pc:#x}"), None)
    }
    pub(super) fn frames(&self, id: u32, context: &Aligned) -> Vec<Frame> {
        let mut c = Aligned(context.0);
        let mut frame = STACKFRAME64::default();
        for (a, v) in [
            (&mut frame.AddrPC, c.0.Rip),
            (&mut frame.AddrStack, c.0.Rsp),
            (&mut frame.AddrFrame, c.0.Rbp),
        ] {
            a.Mode = AddrModeFlat;
            a.Offset = v;
        }
        let mut out = vec![];
        let mut last = None;
        for walk in 0..=64 {
            let pc = frame.AddrPC.Offset;
            let pos = (pc, frame.AddrStack.Offset);
            if pc == 0 || out.len() == 64 || (walk > 1 && last == Some(pos)) {
                break;
            }
            // DbgHelp may first report the seed frame before advancing.
            if last != Some(pos) {
                last = Some(pos);
                out.push(Frame {
                    level: out.len() as u32,
                    address: Some(pc),
                    function: self.symbol(pc).0,
                    module: self
                        .module(pc)
                        .map(|(_, m)| m.name.rsplit('\\').next().unwrap_or("").into())
                        .unwrap_or_default(),
                });
            }
            // SAFETY: thread remains suspended and the initialized frame and
            // context are writable for StackWalk64's in-place updates.
            if !self.symbols
                || unsafe {
                    StackWalk64(
                        IMAGE_FILE_MACHINE_AMD64.into(),
                        self.handle(),
                        self.threads[&id],
                        &mut frame,
                        (&mut c.0 as *mut CONTEXT).cast(),
                        None,
                        Some(SymFunctionTableAccess64),
                        Some(SymGetModuleBase64),
                        None,
                    )
                } == 0
            {
                break;
            }
        }
        out
    }
    pub(super) fn inspect(&mut self, action: Inspect) -> Result<()> {
        if action != Inspect::Apply {
            self.tools.preview = None;
        }
        match action {
            Inspect::Preview(_)
            | Inspect::Apply
            | Inspect::Cancel
            | Inspect::Watch(_)
            | Inspect::Unwatch(_) => {
                let v = self.last.clone().ok_or_else(bad)?;
                let mut tools = std::mem::take(&mut self.tools);
                let result = tools.action(&v, action, self);
                self.tools = tools;
                result?;
            }
            Inspect::Thread(tid) => {
                self.context(tid)?;
                self.selected = tid;
                self.frame = 0;
                self.listing = None;
            }
            Inspect::Frame(level) => {
                self.listing = Some(
                    self.frames(self.selected, &self.context(self.selected)?)
                        .get(level as usize)
                        .and_then(|f| f.address)
                        .ok_or_else(|| io::Error::other("Frame unavailable"))?,
                );
                self.frame = level;
            }
            Inspect::Memory(addr) => self.memory = addr,
            Inspect::Listing(pc) => self.listing = Some(pc),
            Inspect::Enable(id, b) => {
                if let Some(p) = self.points.iter_mut().find(|p| p.id == id) {
                    p.enabled = b
                }
            }
            Inspect::Remove(id) => self.points.retain(|p| p.id != id),
            Inspect::BreakAt(pc) => self.add(pc, format!("{pc:#x}"), true, None)?,
            Inspect::Advanced {
                address,
                kind,
                condition,
                ignore,
                once,
                log,
            } => {
                if kind != BreakKind::Software {
                    return Err(io::Error::other(
                        "Windows supports only software breakpoints",
                    ));
                }
                if condition
                    .as_ref()
                    .is_some_and(|(name, _)| !tools::REGS.contains(&name.as_str()))
                {
                    return Err(io::Error::other("Unsupported condition register"));
                }
                let rule = BreakRule {
                    kind,
                    condition,
                    ignore,
                    once,
                    log,
                };
                self.add(address, format!("{address:#x}"), true, Some(rule))?;
            }
            Inspect::BreakSymbol(s) => {
                if !self.symbols || !valid_symbol(&s) {
                    return Err(io::Error::other(
                        "Use a runtime address or available symbol",
                    ));
                }
                let name = std::ffi::CString::new(s.as_str()).unwrap();
                let mut pkg = SYMBOL_INFO_PACKAGE::default();
                pkg.si.SizeOfStruct = size_of::<SYMBOL_INFO>() as u32;
                pkg.si.MaxNameLen = 256;
                // SAFETY: bounded NUL-terminated name and a full symbol package.
                ok(unsafe { SymFromName(self.handle(), name.as_ptr().cast(), &mut pkg.si) })?;
                self.add(pkg.si.Address, s, true, None)?;
            }
        }
        Ok(())
    }
    pub(super) fn plan(&self) -> Option<Plan> {
        let main = self.modules.get(&self.main)?;
        let mut points = vec![];
        for p in &self.points {
            let pc = p.address?;
            if pc >= main.end {
                return None;
            }
            points.push((pc.checked_sub(self.main)?, p.enabled, p.rule.clone()))
        }
        Some(Plan {
            stamp: main.stamp?,
            points,
        })
    }
    fn runtime_pc(&self, i: &Instruction) -> Option<Arc<RuntimePc>> {
        let (_, m) = self.module(i.address)?;
        if i.address.checked_add(i.bytes.len() as u64)? > m.end {
            return None;
        }
        Some(Arc::new(RuntimePc {
            address: i.address,
            identity: m.stamp?.identity,
            runtime_entry: m.entry?,
            bytes: i.bytes.clone(),
            function_delta: self.symbol(i.address).1,
        }))
    }
    pub(super) fn publish(
        &mut self,
        shared: &Shared,
        message: String,
        error: Option<io::Error>,
        recording: Option<(&mut Recorder, bool)>,
    ) -> Result<()> {
        let tid = self.selected;
        let context = self.context(tid)?;
        let c = &context.0;
        let mut view = StopView {
            thread: tid,
            stop_number: self.stop,
            frame: self.frame,
            frames: self.frames(tid, &context),
            breakpoints: self.points.clone(),
            listing: self.listing(self.listing.unwrap_or(c.Rip)),
            modules: self
                .modules
                .iter()
                .map(|(&base, m)| (base, m.name.clone()))
                .collect(),
            module_entries: self
                .modules
                .iter()
                .filter_map(|(&base, m)| Some((base, m.entry?)))
                .collect(),
            ..Default::default()
        };
        if let Some(err) = error {
            view.warnings.push(err.to_string())
        }
        if self.frame != 0 {
            view.warnings
                .push("Caller code selected · registers and stack show the live thread".into())
        }
        if self.threads.len() > 128 {
            view.warnings.push("Showing first 128 threads".into())
        }
        for &id in self.threads.keys().take(128) {
            let function = self
                .context(id)
                .map(|ctx| format!("{:#x}", ctx.0.Rip))
                .unwrap_or_default();
            view.threads.push(Thread {
                id,
                name: format!("Thread {id}"),
                function,
            })
        }
        let previous = self.last.as_ref().filter(|v| v.thread == tid);
        for (name, n) in registers(c) {
            let value = format!("0x{n:016x}");
            let changed = previous
                .and_then(|v| v.registers.get(view.registers.len()))
                .is_some_and(|r| r.value != value);
            view.registers.push(Register {
                name: name.into(),
                value,
                changed,
            })
        }
        let address = self.memory.unwrap_or(c.Rsp);
        let mut buf = [0; PAGE];
        let count = self.read(address, &mut buf);
        let bytes = std::array::from_fn(|i| (i < count).then_some(buf[i]));
        let old = previous
            .and_then(|v| v.memory.as_ref())
            .filter(|m| m.address == address);
        let changed = std::array::from_fn(|i| old.is_some_and(|m| m.bytes[i] != bytes[i]));
        view.memory = Some(Memory {
            address,
            bytes,
            changed,
            follow_stack: self.memory.is_none(),
        });
        view.listing_runtime = view.listing.first().and_then(|i| self.runtime_pc(i));
        view.runtime = if self.listing.unwrap_or(c.Rip) == c.Rip {
            view.listing_runtime.clone()
        } else {
            self.listing(c.Rip).first().and_then(|i| self.runtime_pc(i))
        };
        if matches!(self.process, Process::Launched(_)) {
            *shared.restart.lock().unwrap() = self.plan()
        }
        let mut tools = std::mem::take(&mut self.tools);
        tools.refresh(&mut view, self);
        self.tools = tools;
        let view = Arc::new(view);
        self.last = Some(view.clone());
        let regs = X64Registers {
            rip: c.Rip,
            rsp: c.Rsp,
            rax: c.Rax,
        };
        if let Some((recorder, step)) = recording {
            recorder.stopped(self, shared, regs, &view, &message, step);
        }
        shared.publish(Status::Paused(regs), Some(self.pid), message, Some(view));
        Ok(())
    }
}

impl Debugger {
    pub(super) fn regions(&self) -> (Vec<Region>, bool) {
        let mut base = 0u64;
        let mut rows = vec![];
        for _ in 0..32768 {
            let mut m = MEMORY_BASIC_INFORMATION::default();
            // SAFETY: kernel queries the session process and fills one writable descriptor.
            if unsafe { VirtualQueryEx(self.handle(), base as _, &mut m, size_of_val(&m)) } == 0 {
                // The address immediately past application space is a normal end.
                let err = io::Error::last_os_error();
                return (
                    rows,
                    err.raw_os_error() != Some(ERROR_INVALID_PARAMETER as i32),
                );
            }
            let Some(end) = (m.BaseAddress as u64)
                .checked_add(m.RegionSize as u64)
                .filter(|e| *e > base)
            else {
                break;
            };
            if m.State == MEM_COMMIT {
                let flags = match m.Protect {
                    PAGE_READWRITE | PAGE_WRITECOPY => "rw-",
                    PAGE_READONLY => "r--",
                    PAGE_EXECUTE_READ => "r-x",
                    PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY => "rwx",
                    PAGE_EXECUTE => "--x",
                    _ => "---",
                };
                let permissions =
                    format!("{flags}{}", if m.Type == MEM_PRIVATE { "p" } else { "s" });
                let name = self
                    .module(base)
                    .map(|(_, m)| m.name.chars().take(256).collect())
                    .unwrap_or_default();
                rows.push(Region {
                    base,
                    end,
                    permissions,
                    name,
                });
                if rows.len() == 8192 {
                    break;
                }
            }
            base = end;
        }
        (rows, true)
    }
}
impl capture::Source for Debugger {
    fn trace_binary(&self) -> std::result::Result<crate::session::BinaryProtection, String> {
        let main = self
            .modules
            .get(&self.main)
            .ok_or("Main module unavailable")?;
        let stamp = main.stamp.ok_or("Main module identity unavailable")?;
        let path = std::path::Path::new(&main.name);
        if !path.is_absolute() {
            return Err("Main module path unavailable".into());
        }
        // Require a local file with the original CREATE_PROCESS_DEBUG_EVENT
        // identity, size and timestamp. Never open a path from the listing.
        let binary = crate::session::BinaryProtection::open(path)?;
        if ImageStamp::read(binary.retained_file()).map_err(|e| e.to_string())? != stamp {
            return Err("Main module changed since launch".into());
        }
        Ok(binary)
    }

    fn trace_identity(&self) -> Option<(u32, FileIdentity)> {
        Some((self.pid, self.modules.get(&self.main)?.stamp?.identity))
    }

    fn trace_instruction(&mut self, rip: u64) -> Option<Instruction> {
        self.listing(rip).into_iter().next()
    }
}

impl Access for Debugger {
    fn read_register(&mut self, name: &str) -> Result<u64> {
        register(&self.context(self.selected)?.0, name)
    }
    fn writable(&mut self, address: u64, end: u64) -> Result<bool> {
        let mut m = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: address is remote and m is a writable descriptor of the declared size.
        if unsafe { VirtualQueryEx(self.handle(), address as _, &mut m, size_of_val(&m)) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let base = m.BaseAddress as u64;
        Ok(m.State == MEM_COMMIT
            && m.Type == MEM_PRIVATE
            && m.Protect == PAGE_READWRITE
            && base <= address
            && address < end
            && base
                .checked_add(m.RegionSize as u64)
                .is_some_and(|limit| end <= limit))
    }
    fn read_bytes(&mut self, addr: u64, n: usize) -> io::Result<Vec<u8>> {
        let mut b = vec![0; n];
        if self.read(addr, &mut b) != n {
            return Err(bad());
        }
        Ok(b)
    }
    fn write_value(&mut self, value: &Edit) -> Result<()> {
        match value {
            Edit::Memory(addr, b) => {
                let mut count = 0;
                // SAFETY: Tools validates a private writable range and compares
                // the preview while the process is paused. The slice stays live.
                let result = ok(unsafe {
                    WriteProcessMemory(
                        self.handle(),
                        *addr as _,
                        b.as_ptr().cast(),
                        b.len(),
                        &mut count,
                    )
                });
                if count != b.len() || result.is_err() {
                    let reason = result.err().map(|e| format!(" ({e})")).unwrap_or_default();
                    return Err(io::Error::other(format!(
                        "Memory write incomplete: {count} of {} bytes reported written{reason}",
                        b.len()
                    )));
                }
            }
            Edit::Register(name, value) => {
                let mut c = self.context(self.selected)?;
                let r = &mut c.0;
                match name.as_str() {
                    "rax" => r.Rax = *value,
                    "rbx" => r.Rbx = *value,
                    "rcx" => r.Rcx = *value,
                    "rdx" => r.Rdx = *value,
                    "rsi" => r.Rsi = *value,
                    "rdi" => r.Rdi = *value,
                    "rsp" => r.Rsp = *value,
                    "rbp" => r.Rbp = *value,
                    "r8" => r.R8 = *value,
                    "r9" => r.R9 = *value,
                    "r10" => r.R10 = *value,
                    "r11" => r.R11 = *value,
                    "r12" => r.R12 = *value,
                    "r13" => r.R13 = *value,
                    "r14" => r.R14 = *value,
                    "r15" => r.R15 = *value,
                    "eflags" => r.EFlags = *value as u32,
                    _ => return Err(bad()),
                }
                r.ContextFlags = CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64;
                // SAFETY: aligned, freshly read context of this suspended thread.
                ok(unsafe { SetThreadContext(self.thread(self.selected)?, r) })?;
            }
        }
        Ok(())
    }
}
