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
    pub regions: Vec<Region>,
    pub watches: Vec<(String, Option<u64>)>,
    pub preview: Option<Change>,
    pub history: VecDeque<Change>,
}
pub(super) trait Access {
    fn read_bytes(&mut self, address: u64, n: usize) -> io::Result<Vec<u8>>;
    fn write_value(&mut self, value: &Edit) -> io::Result<()>;
}
pub(super) fn bad() -> io::Error {
    io::Error::other("Invalid or unavailable live value")
}
pub(super) const REGS: [&str; 17] = [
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
    if let Some(h) = s.strip_prefix("0x") {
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
                let old = reg(v, name).ok_or_else(bad)?;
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
                {
                    return Err(io::Error::other(
                        "Choose private writable non-executable memory",
                    ));
                }
                Ok(Edit::Memory(*addr, a.read_bytes(*addr, b.len())?))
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
                    || s.is_empty()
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
                a.write_value(&c.after)?;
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
