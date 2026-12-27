//! Bounded debugger expressions and compare-before-write edits. No target
//! expression is ever passed to a shell or debugger expression interpreter.
use super::*;
#[derive(Clone, Debug)]
pub struct Region {
    pub base: u64,
    pub end: u64,
    pub permissions: String,
    pub name: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Edit {
    Register(String, u64),
    Memory(u64, Vec<u8>),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub stop: u64,
    pub thread: u32,
    pub before: Edit,
    pub after: Edit,
}
#[derive(Default, Clone, Debug)]
pub struct Tools {
    // Reuse the bounded map across inspector replies at the same stop.
    pub regions: Arc<[Region]>,
    pub regions_truncated: bool,
    pub watches: Vec<(String, Option<u64>)>,
    pub preview: Option<Change>,
    pub history: VecDeque<Change>,
}
pub(super) trait Access {
    fn read_register(&mut self, name: &str) -> io::Result<u64>;
    fn writable(&mut self, address: u64, end: u64) -> io::Result<bool>;
    fn read_bytes(&mut self, address: u64, n: usize) -> io::Result<Vec<u8>>;
    fn write_value(&mut self, value: &Edit) -> io::Result<()>;
}
pub(super) fn bad() -> io::Error {
    io::Error::other("Invalid or unavailable live value")
}
pub(crate) const REGS: [&str; 17] = [
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15", "eflags",
];
fn reg(v: &StopView, name: &str) -> Option<u64> {
    let s = &v
        .registers
        .iter()
        .find(|r| r.name.eq_ignore_ascii_case(name))?
        .value;
    u64::from_str_radix(s.strip_prefix("0x")?, 16).ok()
}

fn number(s: &str) -> Option<u64> {
    if s.starts_with(['+', '-']) {
        None
    } else if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if !h.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u64::from_str_radix(h, 16).ok()
    } else {
        s.parse().ok()
    }
}
fn expression(s: &str, v: &StopView, a: &mut impl Access) -> Option<u64> {
    if !s.is_ascii() || s.len() > 96 {
        return None;
    }
    let s = s.trim();
    let deref = s.starts_with('[');
    let t = if deref {
        s.strip_prefix('[')?.strip_suffix(']')?.trim()
    } else {
        s
    };
    let (base, delta) = t.split_at(t.find(['+', '-']).unwrap_or(t.len()));
    let mut value = reg(v, base.trim()).or_else(|| number(base.trim()))?;
    if !delta.is_empty() {
        let n = number(delta[1..].trim())?;
        value = if delta.starts_with('+') {
            value.checked_add(n)?
        } else {
            value.checked_sub(n)?
        };
    }
    if deref {
        value.checked_add(8)?;
        value = u64::from_le_bytes(a.read_bytes(value, 8).ok()?.try_into().ok()?);
    }
    Some(value)
}
impl Tools {
    pub(super) fn refresh(&mut self, view: &mut StopView, a: &mut impl Access) {
        for (expr, value) in &mut self.watches {
            *value = expression(expr, view, a)
        }
        view.tools = self.clone();
    }
    fn original(&self, v: &StopView, e: &Edit, a: &mut impl Access) -> io::Result<Edit> {
        if v.frame != 0 {
            return Err(io::Error::other("Select frame 0 to edit"));
        }
        match e {
            Edit::Register(name, new) if REGS.contains(&name.as_str()) => {
                let old = a.read_register(name)?;
                if name == "eflags" && (old ^ new) & !0x8d5 != 0 {
                    return Err(io::Error::other(
                        "Only CF, PF, AF, ZF, SF and OF can change",
                    ));
                }
                Ok(Edit::Register(name.clone(), old))
            }
            Edit::Memory(addr, b) if (1..=32).contains(&b.len()) => {
                let end = addr.checked_add(b.len() as u64).ok_or_else(bad)?;
                if !self
                    .regions
                    .iter()
                    .any(|r| r.base <= *addr && end <= r.end && r.permissions == "rw-p")
                    || !a.writable(*addr, end)?
                {
                    return Err(io::Error::other(
                        "Choose private writable non-executable memory",
                    ));
                }
                let bytes = a.read_bytes(*addr, b.len())?;
                if bytes.len() != b.len() {
                    return Err(io::Error::other("Incomplete memory read"));
                }
                Ok(Edit::Memory(*addr, bytes))
            }
            _ => Err(bad()),
        }
    }
    pub(super) fn action(
        &mut self,
        v: &StopView,
        cmd: Inspect,
        a: &mut impl Access,
    ) -> io::Result<()> {
        let prior = self.preview.take();
        match cmd {
            Inspect::Watch(s) => {
                if self.watches.len() >= 16
                    || s.trim().is_empty()
                    || s.len() > 96
                    || !s.is_ascii()
                    || self.watches.iter().any(|(t, _)| *t == s)
                {
                    return Err(io::Error::other(
                        "Use up to 16 distinct expressions of 96 ASCII characters",
                    ));
                }
                self.watches.push((s, None));
            }
            Inspect::Unwatch(i) if i < self.watches.len() => {
                self.watches.remove(i);
            }
            Inspect::Preview(after) => {
                self.preview = Some(Change {
                    stop: v.stop_number,
                    thread: v.thread,
                    before: self.original(v, &after, a)?,
                    after,
                });
            }
            Inspect::Cancel => {}
            Inspect::Apply => {
                let c = prior.ok_or_else(bad)?;
                if c.stop != v.stop_number
                    || c.thread != v.thread
                    || self.original(v, &c.after, a)? != c.before
                {
                    return Err(io::Error::other("Value changed. Preview again."));
                }
                a.write_value(&c.after).map_err(|e| {
                    io::Error::other(format!(
                        "Write failed or partial. Check the live value. {e}"
                    ))
                })?;
                // Never record an accepted request as a successful edit until
                // the stopped process confirms the entire value.
                let actual = self.original(v, &c.after, a).map_err(|e| {
                    io::Error::other(format!("Write attempted but verification failed. {e}"))
                })?;
                if actual != c.after {
                    return Err(io::Error::other(
                        "Write incomplete. Readback differs from preview.",
                    ));
                }
                if self.history.len() == 64 {
                    self.history.pop_front();
                }
                self.history.push_back(c);
            }
            _ => return Err(bad()),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Process {
        flags: u64,
        writes: usize,
        protected: bool,
        bytes: [u8; 2],
    }
    impl Access for Process {
        fn read_register(&mut self, name: &str) -> io::Result<u64> {
            assert_eq!(name, "eflags");
            Ok(self.flags)
        }
        fn writable(&mut self, address: u64, end: u64) -> io::Result<bool> {
            assert_eq!((address, end), (100, 102));
            Ok(!self.protected)
        }
        fn read_bytes(&mut self, address: u64, n: usize) -> io::Result<Vec<u8>> {
            assert_eq!((address, n), (100, 2));
            Ok(self.bytes.to_vec())
        }
        fn write_value(&mut self, value: &Edit) -> io::Result<()> {
            self.writes += 1;
            match value {
                Edit::Register(_, value) => self.flags = *value,
                // Simulate a backend that only managed the first byte.
                Edit::Memory(_, bytes) => self.bytes[0] = bytes[0],
            }
            Ok(())
        }
    }

    #[test]
    fn preview_is_single_use_and_bound_to_live_value_and_context() {
        let mut tools = Tools::default();
        let mut process = Process {
            flags: 0x202,
            ..Default::default()
        };
        let mut view = StopView::default();
        let preview = Inspect::Preview(Edit::Register("eflags".into(), 0x203));
        for change in 0..5 {
            tools.action(&view, preview.clone(), &mut process).unwrap();
            match change {
                0 => view.thread += 1,
                1 => view.stop_number += 1,
                2 => view.frame = 1,
                3 => process.flags ^= 0x40,
                _ => tools.action(&view, Inspect::Cancel, &mut process).unwrap(),
            }
            assert!(tools.action(&view, Inspect::Apply, &mut process).is_err());
            view.frame = 0;
            assert!(tools.preview.is_none());
        }
        assert_eq!(process.writes, 0);
        assert!(tools.history.is_empty());
        tools.action(&view, preview, &mut process).unwrap();
        tools.action(&view, Inspect::Apply, &mut process).unwrap();
        assert_eq!(process.flags, 0x203);
        assert!(tools.action(&view, Inspect::Apply, &mut process).is_err());
        assert_eq!(process.writes, 1);
    }

    #[test]
    fn forbidden_targets_and_incomplete_writes_never_enter_history() {
        let mut tools = Tools {
            regions: Arc::from([Region {
                base: 100,
                end: 102,
                permissions: "rw-p".into(),
                name: String::new(),
            }]),
            ..Default::default()
        };
        let mut p = Process::default();
        let v = StopView::default();
        for edit in [
            Edit::Register("rip".into(), 1),
            Edit::Register("eflags".into(), 0x100),
            Edit::Register("eflags".into(), 1 << 32),
            Edit::Memory(u64::MAX, vec![1]),
            Edit::Memory(101, vec![1, 2]),
            Edit::Memory(100, vec![]),
            Edit::Memory(100, vec![0; 33]),
        ] {
            assert!(tools.action(&v, Inspect::Preview(edit), &mut p).is_err());
        }
        let preview = Inspect::Preview(Edit::Memory(100, vec![1, 2]));
        tools.action(&v, preview.clone(), &mut p).unwrap();
        p.protected = true;
        assert!(tools.action(&v, Inspect::Apply, &mut p).is_err());
        assert_eq!(p.writes, 0);
        p.protected = false;
        tools.action(&v, preview, &mut p).unwrap();
        assert!(tools.action(&v, Inspect::Apply, &mut p).is_err());
        assert_eq!(p.bytes, [1, 0]);
        assert!(tools.history.is_empty());
        assert!(tools.preview.is_none());
    }

    #[test]
    fn invalid_watches_cannot_wrap_or_trigger_reads() {
        let v = StopView::default();
        let mut p = Process::default();
        for expr in [
            "[0 - 1]",
            "[0xffffffffffffffff]",
            "[1++1]",
            "[[1]]",
            "1 - 1 + 1",
            "[ß]",
        ] {
            assert_eq!(expression(expr, &v, &mut p), None);
        }
        assert_eq!(expression("0X20 - 16", &v, &mut p), Some(16));
    }
}
