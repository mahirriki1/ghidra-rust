//! DBI module-local CodeView procedure records. OMAP, incremental thunks,
//! ID-based procedure references and ambiguous addresses supply no prototype.
use super::{MAX_PROCEDURES, MAX_SYMBOL_BYTES, Msf, Reader, msf::Modules, u16_at, u32_at};
use crate::model::{BinaryInfo, function_at};
use object::{Object, ObjectSection};
use std::collections::BTreeMap;

const S_END: u16 = 0x0006;
const S_FRAMEPROC: u16 = 0x1012;
const S_REGREL32: u16 = 0x1111;
const CV_AMD64_RSP: u16 = 335;
const S_LPROC32: u16 = 0x110f;
const S_GPROC32: u16 = 0x1110;
const S_LOCAL: u16 = 0x113e;
const S_PUB32: u16 = 0x110e;
const MAX_SYMBOLS: usize = 500_000;
const MAX_MODULES: usize = 16_384;

#[derive(Debug)]
pub(super) struct Procedure {
    pub name: String,
    pub ty: u32,
    pub parameters: Vec<(u32, String)>,
    pub homes: BTreeMap<usize, Option<(u32, String)>>,
}

// Older MSVC debug builds often use S_REGREL32 instead of S_LOCAL. Use
// only unambiguous AMD64 home slots above a fixed frame and return address.
// These are *name* candidates. The procedure's TPI argument list must also
// agree with every slot index and type before these names can be used.
fn home(frame: u32, offset: u32, register: u16) -> Option<usize> {
    if register != CV_AMD64_RSP || offset > i32::MAX as u32 || !frame.is_multiple_of(8) {
        return None;
    }
    let relative = offset.checked_sub(frame)?.checked_sub(8)?;
    let slot = (relative / 8) as usize;
    (relative.is_multiple_of(8) && slot < crate::signatures::MAX_PARAMETERS).then_some(slot)
}

struct Symbols<'a> {
    info: &'a BinaryInfo,
    sections: BTreeMap<u16, (u64, u64)>,
    records: BTreeMap<u64, Option<Procedure>>,
    bytes: usize,
    remaining: usize,
}

pub(super) fn parse(
    dbi: &[u8],
    msf: &Msf<'_>,
    binary: &[u8],
    info: &BinaryInfo,
    partial: &mut bool,
) -> Option<BTreeMap<u64, Procedure>> {
    if u32_at(dbi, 4)? < 19990903 {
        return None;
    }
    let module_size = u32_at(dbi, 24)? as usize;
    let mut mods = Reader(dbi.get(64..64usize.checked_add(module_size)?)?);
    let mut debug = 64usize;
    for offset in [24, 28, 32, 36, 40, 52] {
        debug = debug.checked_add(u32_at(dbi, offset)? as usize)?;
    }
    let length = u32_at(dbi, 48)? as usize;
    if debug.checked_add(length)? != dbi.len() || !length.is_multiple_of(2) {
        return None;
    }
    let optional = dbi.get(debug..)?;
    // A producer may have folded or reordered code after compilation.
    // Mapping through current PE sections is unsafe when OMAP is present.
    if [3, 4]
        .iter()
        .any(|&i| u16_at(optional, i * 2).is_some_and(|n| n != u16::MAX))
    {
        return None;
    }
    let object = object::File::parse(binary).ok()?;
    let mut sections = BTreeMap::new();
    for section in object.sections() {
        let Some((_, size)) = section.file_range() else {
            continue;
        };
        sections.insert(
            u16::try_from(section.index().0).ok()?,
            (section.address(), size.min(section.size())),
        );
    }
    let mut symbols = Symbols {
        info,
        sections,
        records: BTreeMap::new(),
        bytes: 0,
        remaining: MAX_SYMBOLS,
    };
    let mut streams = Modules::default();
    let mut count = 0;
    let mut complete_modules = true;
    while !mods.0.is_empty() {
        count += 1;
        if count > MAX_MODULES || symbols.full() {
            complete_modules = false;
            break;
        }
        let before = mods.0.len();
        let fixed = mods.take(64)?;
        let index = u16_at(fixed, 34)?;
        let size = u32_at(fixed, 36)? as usize;
        // Module and object paths are opaque bytes, never lookup hints.
        mods.cstr(4096)?;
        mods.cstr(4096)?;
        mods.take((before - mods.0.len()).wrapping_neg() & 3)?;
        if size == 0 {
            continue;
        }
        if streams
            .read(msf, index, size)
            .and_then(|bytes| symbols.module(&bytes))
            .is_none()
        {
            complete_modules = false;
        }
    }
    *partial |= !complete_modules;
    let publics = u16_at(dbi, 20)?;
    if publics != u16::MAX && !symbols.full() {
        let result = msf
            .stream(publics, 16 * 1024 * 1024)
            .and_then(|bytes| symbols.publics(&bytes));
        *partial |= result.is_none();
    }
    *partial |= symbols.full();
    // Skipped or damaged module records could hide another procedure with
    // the same entry (e.g. identical code folding). Complete records can
    // still supply display names, but cannot prove a unique signature.
    Some(symbols.finish(complete_modules))
}

impl Symbols<'_> {
    fn finish(self, complete_modules: bool) -> BTreeMap<u64, Procedure> {
        self.records
            .into_iter()
            .filter_map(|(entry, proc)| {
                let mut proc = proc?;
                if !complete_modules {
                    proc.ty = 0;
                    proc.parameters.clear();
                    proc.homes.clear();
                }
                Some((entry, proc))
            })
            .collect()
    }

    fn full(&self) -> bool {
        self.records.len() >= MAX_PROCEDURES
            || self.bytes >= MAX_SYMBOL_BYTES
            || self.remaining == 0
    }

    fn address(&self, segment: u16, offset: u32, size: u32) -> Option<u64> {
        let &(base, bytes) = self.sections.get(&segment)?;
        if size == 0 || u64::from(offset) + u64::from(size) > bytes {
            return None;
        }
        let address = base.checked_add(u64::from(offset))?;
        let sections = &self.info.sections;
        let i = sections
            .partition_point(|s| s.address <= address)
            .checked_sub(1)?;
        if !crate::call_analysis::code_address(self.info, address)
            || !sections[i].backs(address, u64::from(size))
            || function_at(&self.info.functions, address).is_none()
        {
            return None;
        }
        Some(address)
    }

    fn next<'a>(&mut self, stream: &mut Reader<'a>) -> Option<(u16, Reader<'a>)> {
        if self.full() {
            return None;
        }
        self.remaining -= 1;
        let size = usize::from(stream.u16()?);
        if size % 4 != 2 {
            return None;
        }
        let mut record = Reader(stream.take(size)?);
        Some((record.u16()?, record))
    }

    fn module(&mut self, data: &[u8]) -> Option<()> {
        let mut stream = Reader(data);
        if stream.u32()? != 4 {
            return None;
        }
        let mut active: Option<(u64, usize, Procedure)> = None;
        let mut frame = None;
        let mut saw_frame = false;
        while !stream.0.is_empty() {
            let position = data.len() - stream.0.len();
            let (kind, mut record) = self.next(&mut stream)?;
            if let Some((_, end, _)) = active.as_ref() {
                if position > *end || (position == *end && (kind != S_END || !record.0.is_empty()))
                {
                    return None;
                }
                if position == *end {
                    let (address, _, proc) = active.take()?;
                    self.records
                        .entry(address)
                        .and_modify(|v| *v = None)
                        .or_insert(Some(proc));
                    continue;
                }
            }
            match kind {
                S_LPROC32 | S_GPROC32 => {
                    if active.is_some() {
                        return None;
                    }
                    record.take(4)?;
                    let end = record.u32()? as usize;
                    record.take(4)?;
                    let size = record.u32()?;
                    record.take(8)?;
                    let ty = record.u32()?;
                    let offset = record.u32()?;
                    let section = record.u16()?;
                    record.take(1)?;
                    let Some(address) = self.address(section, offset, size) else {
                        continue;
                    };
                    let Some(name) = record.name().filter(|s| !s.trim().is_empty()) else {
                        self.records.insert(address, None);
                        continue;
                    };
                    if end < data.len() - stream.0.len() || end >= data.len() {
                        return None;
                    }
                    self.bytes += name.len();
                    frame = None;
                    saw_frame = false;
                    active = Some((
                        address,
                        end,
                        Procedure {
                            ty,
                            name: name.into(),
                            parameters: vec![],
                            homes: BTreeMap::new(),
                        },
                    ));
                }
                S_FRAMEPROC if self.info.architecture == "x86-64" => {
                    let Some((_, _, proc)) = &mut active else {
                        continue;
                    };
                    let size = record.u32()?;
                    record.take(18)?;
                    let flags = record.u32()?;
                    // Dynamic frames, inline assembler, naked, inlined or
                    // optimized procedures and non-RSP bases are ineligible.
                    frame = (!saw_frame && flags & 0x0010_0889 == 0 && (flags >> 16 & 3) <= 1)
                        .then_some(size);
                    saw_frame = true;
                    proc.homes.clear();
                }
                S_REGREL32 => {
                    let (Some(frame), Some((_, _, proc))) = (frame, &mut active) else {
                        continue;
                    };
                    let offset = record.u32()?;
                    let ty = record.u32()?;
                    let Some(slot) = home(frame, offset, record.u16()?) else {
                        continue;
                    };
                    let Some(name) = record
                        .name()
                        .filter(|n| crate::semantic::validate_name(n).is_ok())
                    else {
                        continue;
                    };
                    self.bytes += name.len() + 32;
                    proc.homes
                        .entry(slot)
                        .and_modify(|v| *v = None)
                        .or_insert_with(|| Some((ty, name.into())));
                }
                S_LOCAL => {
                    let Some((_, _, proc)) = &mut active else {
                        continue;
                    };
                    let ty = record.u32()?;
                    if record.u16()? & 1 == 0 {
                        continue;
                    }
                    if proc.parameters.len() >= crate::signatures::MAX_PARAMETERS {
                        proc.ty = 0;
                        continue;
                    }
                    let name = record
                        .name()
                        .filter(|name| crate::semantic::validate_name(name).is_ok())
                        .unwrap_or_default();
                    self.bytes += name.len() + 32;
                    proc.parameters.push((ty, name.to_owned()));
                }
                _ => (),
            }
        }
        active.is_none().then_some(())
    }

    fn publics(&mut self, data: &[u8]) -> Option<()> {
        let mut stream = Reader(data);
        while !stream.0.is_empty() {
            let (kind, mut record) = self.next(&mut stream)?;
            if kind != S_PUB32 || record.u32()? & 2 == 0 {
                continue;
            }
            let offset = record.u32()?;
            let section = record.u16()?;
            let Some(address) = self.address(section, offset, 1) else {
                continue;
            };
            let Some(name) = record.name().filter(|s| !s.trim().is_empty()) else {
                continue;
            };
            // Prefer the module spelling to a decorated public. Conflicting
            // public-only names for an entry have no preferred spelling.
            if let Some(existing) = self.records.get_mut(&address) {
                if existing
                    .as_ref()
                    .is_some_and(|p| p.ty == 0 && p.name != name)
                {
                    *existing = None;
                }
                continue;
            }
            self.bytes += name.len();
            self.records.insert(
                address,
                Some(Procedure {
                    ty: 0,
                    name: name.into(),
                    parameters: vec![],
                    homes: BTreeMap::new(),
                }),
            );
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_frame_home_slots_exclude_locals_return_addresses_and_other_registers() {
        assert_eq!(home(56, 64, CV_AMD64_RSP), Some(0));
        assert_eq!(home(56, 72, CV_AMD64_RSP), Some(1));
        for offset in [0, 32, 56, 63, 65, u32::MAX] {
            assert_eq!(home(56, offset, CV_AMD64_RSP), None);
        }
        assert_eq!(home(56, 64, 334), None);
        assert_eq!(home(0, 8, CV_AMD64_RSP), Some(0));
    }
}
