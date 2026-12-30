//! Fixed, deterministic semantics of the original arithmetic routine only.
//! Trace fields are observations to verify. None drive execution.
use ghidra_rust::debugger::trace::{ImagePc, RecordedStop, Trace, TraceFormat};

pub(super) const STOPS: usize = 14;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct State {
    pub pc: u64,
    pub sum: u32,
    pub counter: u32,
}

impl State {
    const START: Self = Self {
        pc: 0,
        sum: 7,
        counter: 4,
    };

    // Only print trusted fixture semantics. A recording's disassembly text
    // is display data and cannot name an operation or select a branch.
    fn instruction(self) -> (&'static [u8], &'static str) {
        match self.pc {
            0 => (&[0x01, 0xc8], "add eax, ecx"),
            2 => (&[0xff, 0xc9], "dec ecx"),
            4 if self.counter == 0 => (&[0x75, 0xfa], "jne loop (fall through)"),
            4 => (&[0x75, 0xfa], "jne loop (taken)"),
            6 => (&[0x83, 0xc0, 0x19], "add eax, 25"),
            9 => (&[0xc3], "ret"),
            _ => unreachable!("fixed fixture program counter"),
        }
    }

    pub(super) fn operation(self) -> &'static str {
        self.instruction().1
    }

    fn advance(&mut self) {
        match self.pc {
            0 => {
                self.sum += self.counter;
                self.pc = 2;
            }
            2 => {
                self.counter -= 1;
                self.pc = 4;
            }
            4 => self.pc = if self.counter == 0 { 6 } else { 0 },
            6 => {
                self.sum += 25;
                self.pc = 9;
            }
            _ => unreachable!("no transition after the last observation"),
        }
    }
}

fn register(stop: &RecordedStop, key: &str) -> Option<u64> {
    let (_, text) = stop.registers.iter().find(|(name, _)| name == key)?;
    u64::from_str_radix(text.strip_prefix("0x")?, 16).ok()
}

pub(super) fn check(trace: &Trace) -> Result<[State; STOPS], String> {
    if trace.header.format != TraceFormat::Pe
        || trace.header.attached
        || !trace.header.config.ranges.is_empty()
        || trace.stops.len() != STOPS
    {
        return Err(
            "Expected a complete local fixture recording with 14 stops and no sampled memory"
                .into(),
        );
    }
    trace.validate()?;
    let first = &trace.stops[0];
    let Some(ImagePc::PeEntryDelta(origin)) = first.image else {
        return Err("Missing fixture image location".into());
    };
    let mut states = [State::START; STOPS];
    let mut expected = State::START;
    for (i, stop) in trace.stops.iter().enumerate() {
        if stop.tid != first.tid
            || stop.stepped_from_previous != (i != 0)
            || first.rip.checked_add(expected.pc) != Some(stop.rip)
            || origin
                .checked_add(expected.pc as i64)
                .map(ImagePc::PeEntryDelta)
                != stop.image
            || stop.bytes != expected.instruction().0
            || register(stop, "rip") != Some(stop.rip)
            || register(stop, "rax") != Some(u64::from(expected.sum))
            || register(stop, "rcx") != Some(u64::from(expected.counter))
        {
            return Err(format!(
                "Arithmetic fixture diverged at stop {} (expected +{:#x}, eax={}, ecx={})",
                i + 1,
                expected.pc,
                expected.sum,
                expected.counter
            ));
        }
        states[i] = expected;
        if i + 1 < STOPS {
            expected.advance();
        }
    }
    Ok(states)
}

/// Index by stop number, since successive iterations revisit the same PC.
/// Checking the entire run prevents a valid prefix masking an invalid tail.
pub(super) fn transition(trace: &Trace, stop: usize) -> Result<(State, Option<State>), String> {
    if !(1..=STOPS).contains(&stop) {
        return Err(format!("Choose a stop from 1 to {STOPS}"));
    }
    let states = check(trace)?;
    Ok((states[stop - 1], states.get(stop).copied()))
}

pub(super) fn compare(a: &Trace, b: &Trace) -> Result<(), String> {
    if !a.header.same_image(&b.header) {
        return Err("Captures require the same built fixture executable".into());
    }
    if check(a)? != check(b)? || a.stops[0].image != b.stops[0].image {
        return Err("Fixture states or entry-relative locations differ".into());
    }
    Ok(())
}
