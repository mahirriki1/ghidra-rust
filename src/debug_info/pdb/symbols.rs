//! DBI module-local CodeView procedure records. OMAP, incremental thunks,
//! ID-based procedure references and ambiguous addresses supply no prototype.
use super::{MAX_PROCEDURES, MAX_SYMBOL_BYTES, Msf, Reader, msf::Modules, u16_at, u32_at};
use crate::model::{BinaryInfo, function_at};
use object::{Object, ObjectSection};
use std::collections::BTreeMap;

const S_END: u16 = 0x0006;
const S_FRAMEPROC: u16 = 0x1012;
const S_THUNK32: u16 = 0x1102;
const S_BLOCK32: u16 = 0x1103;
const S_REGREL32: u16 = 0x1111;
const CV_AMD64_RSP: u16 = 335;
const S_LPROC32: u16 = 0x110f;
const S_GPROC32: u16 = 0x1110;
const S_SEPCODE: u16 = 0x1132;
const S_LOCAL: u16 = 0x113e;
const S_PUB32: u16 = 0x110e;
const S_LPROC32_ID: u16 = 0x1146;
const S_GPROC32_ID: u16 = 0x1147;
const S_INLINESITE: u16 = 0x114d;
const S_INLINESITE_END: u16 = 0x114e;
const S_PROC_ID_END: u16 = 0x114f;
const S_INLINESITE2: u16 = 0x115d;
const MAX_SYMBOLS: usize = 500_000;
const MAX_MODULES: usize = 16_384;
const MAX_SCOPES: usize = 64;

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

    fn charge(&mut self, bytes: usize) -> Option<()> {
        if bytes > MAX_SYMBOL_BYTES.checked_sub(self.bytes)? {
            self.bytes = MAX_SYMBOL_BYTES;
            return None;
        }
        self.bytes += bytes;
        Some(())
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
        let mut active: Option<(u64, Procedure)> = None;
        let mut scopes = Vec::new();
        let mut frame = None;
        let mut saw_frame = false;
        while !stream.0.is_empty() {
            let position = data.len() - stream.0.len();
            let (kind, mut record) = self.next(&mut stream)?;
            if let Some(&(end, terminator)) = scopes.last() {
                if position > end
                    || (position == end && (kind != terminator || !record.0.is_empty()))
                {
                    return None;
                }
                if position == end {
                    scopes.pop();
                    if scopes.is_empty()
                        && let Some((address, proc)) = active.take()
                    {
                        self.records
                            .entry(address)
                            .and_modify(|v| *v = None)
                            .or_insert(Some(proc));
                    }
                    continue;
                }
                // S_LOCAL's parameter bit belongs to its enclosing scope. It
                // can describe the parameters of an inlined callee, including
                // a callee with exactly the same types as its caller.
                match kind {
                    S_BLOCK32 | S_THUNK32 | S_SEPCODE | S_INLINESITE | S_INLINESITE2 => {
                        let nested = u32_at(record.0, 4)? as usize;
                        if scopes.len() >= MAX_SCOPES
                            || nested < data.len() - stream.0.len()
                            || nested >= end
                        {
                            return None;
                        }
                        let terminator = if matches!(kind, S_INLINESITE | S_INLINESITE2) {
                            S_INLINESITE_END
                        } else {
                            S_END
                        };
                        scopes.push((nested, terminator));
                        continue;
                    }
                    S_END | S_PROC_ID_END | S_INLINESITE_END | S_LPROC32 | S_GPROC32
                    | S_LPROC32_ID | S_GPROC32_ID => return None,
                    _ if scopes.len() > 1 => continue,
                    _ => (),
                }
            }
            match kind {
                S_LPROC32 | S_GPROC32 | S_LPROC32_ID | S_GPROC32_ID => {
                    let id_based = matches!(kind, S_LPROC32_ID | S_GPROC32_ID);
                    record.take(4)?;
                    let end = record.u32()? as usize;
                    record.take(4)?;
                    let size = record.u32()?;
                    record.take(8)?;
                    let ty = record.u32()?;
                    let offset = record.u32()?;
                    let section = record.u16()?;
                    record.take(1)?;
                    // Even a function missing from the code inventory has a
                    // scope. A damaged end can hide a folded procedure or
                    // make an inline parameter look like caller evidence.
                    if end < data.len() - stream.0.len() || end >= data.len() {
                        return None;
                    }
                    frame = None;
                    saw_frame = false;
                    scopes.push((end, if id_based { S_PROC_ID_END } else { S_END }));
                    let Some(address) = self.address(section, offset, size) else {
                        continue;
                    };
                    let Some(name) = record.name().filter(|s| !s.trim().is_empty()) else {
                        self.records.insert(address, None);
                        continue;
                    };
                    self.charge(name.len())?;
                    active = Some((
                        address,
                        Procedure {
                            // A function ID indexes IPI, not TPI. It can
                            // contribute a name or reveal a folded address.
                            ty: if id_based { 0 } else { ty },
                            name: name.into(),
                            parameters: vec![],
                            homes: BTreeMap::new(),
                        },
                    ));
                }
                S_FRAMEPROC if self.info.architecture == "x86-64" => {
                    let Some((_, proc)) = &mut active else {
                        continue;
                    };
                    let size = record.u32()?;
                    record.take(18)?;
                    let flags = record.u32()?;
                    // Require the explicit RSP parameter base and exclude
                    // alloca, inline assembly, naked and inlined procedures.
                    // MSVC sets the speed preference (bit 20) even at /Od.
                    frame = (!saw_frame && flags & 0x0889 == 0 && (flags >> 16 & 3) == 1)
                        .then_some(size);
                    saw_frame = true;
                    proc.homes.clear();
                }
                S_REGREL32 => {
                    let (Some(frame), Some((_, proc))) = (frame, &mut active) else {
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
                    self.charge(name.len() + 32)?;
                    proc.homes
                        .entry(slot)
                        .and_modify(|v| *v = None)
                        .or_insert_with(|| Some((ty, name.into())));
                }
                S_LOCAL => {
                    let Some((_, proc)) = &mut active else {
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
                    self.charge(name.len() + 32)?;
                    proc.parameters.push((ty, name.to_owned()));
                }
                _ => (),
            }
        }
        (scopes.is_empty() && active.is_none()).then_some(())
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
            self.charge(name.len())?;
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
    use crate::model::{FunctionInfo, SectionInfo};

    fn record(data: &mut Vec<u8>, kind: u16, body: &[u8]) -> usize {
        let start = data.len();
        data.extend_from_slice(&[0, 0]);
        data.extend_from_slice(&kind.to_le_bytes());
        data.extend_from_slice(body);
        data.resize(data.len().next_multiple_of(4), 0);
        let len = (data.len() - start - 2) as u16;
        data[start..start + 2].copy_from_slice(&len.to_le_bytes());
        start
    }

    fn close(data: &mut Vec<u8>, start: usize, kind: u16) {
        let end = record(data, kind, &[]) as u32;
        data[start + 8..start + 12].copy_from_slice(&end.to_le_bytes());
    }

    fn begin_function(data: &mut Vec<u8>, kind: u16) -> usize {
        let mut body = vec![0; 35];
        body[12] = 16;
        body[24..28].copy_from_slice(&0x1007_u32.to_le_bytes());
        body[32] = 1;
        body.extend_from_slice(b"compute\0");
        record(data, kind, &body)
    }

    fn image() -> BinaryInfo {
        BinaryInfo {
            loader: Default::default(),
            path: "sample.dll".into(),
            architecture: "x86-64".into(),
            format: "PE".into(),
            entry: 0x1000,
            file_len: 0x800,
            source_identity: None,
            sha256: "0".repeat(64),
            sections: vec![SectionInfo {
                arm_mode: None,
                name: ".text".into(),
                address: 0x1000,
                size: 0x400,
                file_offset: 0x400,
                file_size: 0x400,
                executable: true,
            }],
            functions: vec![FunctionInfo {
                address: 0x1000,
                name: "compute".into(),
            }],
            functions_truncated: false,
            warnings: vec![],
        }
    }

    fn symbols(info: &BinaryInfo) -> Symbols<'_> {
        Symbols {
            info,
            sections: BTreeMap::from([(1, (0x1000, 0x400))]),
            records: BTreeMap::new(),
            bytes: 0,
            remaining: MAX_SYMBOLS,
        }
    }

    fn read(data: &[u8]) -> Option<BTreeMap<u64, Procedure>> {
        let info = image();
        let mut symbols = symbols(&info);
        symbols.module(data)?;
        Some(symbols.finish(true))
    }

    #[test]
    fn public_aliases_require_an_exact_function_and_room_for_the_whole_name() {
        let info = image();
        let mut stream = Vec::new();
        for (flags, offset, section) in [(0, 0, 1), (2, 1, 1), (2, 0, 2), (2, 0, 1)] {
            let mut data = vec![flags, 0, 0, 0, offset, 0, 0, 0, section, 0];
            data.extend_from_slice(b"calculation\0");
            record(&mut stream, S_PUB32, &data);
        }
        let mut tight = symbols(&info);
        tight.bytes = MAX_SYMBOL_BYTES - "calculation".len() + 1;
        assert!(tight.publics(&stream).is_none());
        assert!(tight.finish(true).is_empty());
        let mut exact = symbols(&info);
        exact.bytes = MAX_SYMBOL_BYTES - "calculation".len();
        exact.publics(&stream).unwrap();
        let names = exact.finish(true);
        assert_eq!(names.len(), 1);
        assert_eq!(names[&0x1000].name, "calculation");
        assert_eq!(names[&0x1000].ty, 0);
    }

    #[test]
    fn inline_parameters_are_not_caller_evidence_and_scopes_have_checked_ends() {
        let mut data = 4_u32.to_le_bytes().to_vec();
        let outer = begin_function(&mut data, S_GPROC32);
        let block = record(&mut data, S_BLOCK32, &[0; 20]);
        let inline = record(&mut data, S_INLINESITE, &[0; 12]);
        record(&mut data, S_LOCAL, b"\x74\0\0\0\x01\0callee\0");
        let terminator = data.len();
        close(&mut data, inline, S_INLINESITE_END);
        close(&mut data, block, S_END);
        record(&mut data, S_LOCAL, b"\x74\0\0\0\x01\0caller\0");
        close(&mut data, outer, S_END);
        let parsed = read(&data).unwrap();
        assert_eq!(parsed[&0x1000].parameters, [(0x74, "caller".into())]);
        let mut crossing = data.clone();
        crossing[inline + 8..inline + 12].copy_from_slice(&data[outer + 8..outer + 12]);
        assert!(read(&crossing).is_none());
        data[terminator + 2..terminator + 4].copy_from_slice(&S_END.to_le_bytes());
        assert!(read(&data).is_none());
    }

    #[test]
    fn procedures_outside_the_inventory_still_have_checked_scopes() {
        let mut data = 4_u32.to_le_bytes().to_vec();
        let known = begin_function(&mut data, S_GPROC32);
        close(&mut data, known, S_END);
        let skipped = begin_function(&mut data, S_LPROC32);
        data[skipped + 32] = 16;
        let end = data.len();
        close(&mut data, skipped, S_END);
        assert_eq!(read(&data).unwrap().len(), 1);
        data[end + 2..end + 4].copy_from_slice(&S_INLINESITE_END.to_le_bytes());
        assert!(read(&data).is_none());
    }

    #[test]
    fn regrel_candidates_require_an_explicit_fixed_rsp_base_even_with_a_speed_hint() {
        for flags in [0x114200_u32, 0x104200, 0x124200, 0x114201, 0x114a00] {
            let mut data = 4_u32.to_le_bytes().to_vec();
            let outer = begin_function(&mut data, S_GPROC32);
            let mut frame = [0; 26];
            frame[22..].copy_from_slice(&flags.to_le_bytes());
            record(&mut data, S_FRAMEPROC, &frame);
            record(
                &mut data,
                S_REGREL32,
                b"\x08\0\0\0\x74\0\0\0\x4f\x01count\0",
            );
            close(&mut data, outer, S_END);
            let parsed = read(&data).unwrap();
            let homes = &parsed[&0x1000].homes;
            if flags == 0x114200 {
                assert_eq!(homes[&0], Some((0x74, "count".into())));
            } else {
                assert!(homes.is_empty(), "{flags:x}");
            }
        }
    }

    #[test]
    fn function_ids_supply_only_names_and_veto_ambiguous_tpi_procedures() {
        let mut data = 4_u32.to_le_bytes().to_vec();
        let id = begin_function(&mut data, S_LPROC32_ID);
        close(&mut data, id, S_PROC_ID_END);
        let parsed = read(&data).unwrap();
        assert_eq!(parsed[&0x1000].name, "compute");
        assert_eq!(parsed[&0x1000].ty, 0);
        let ordinary = begin_function(&mut data, S_GPROC32);
        close(&mut data, ordinary, S_END);
        assert!(read(&data).unwrap().is_empty());
    }

    #[test]
    fn excessive_inline_nesting_discards_the_procedure() {
        let mut data = 4_u32.to_le_bytes().to_vec();
        let outer = begin_function(&mut data, S_GPROC32);
        let starts: Vec<_> = (0..MAX_SCOPES)
            .map(|_| record(&mut data, S_INLINESITE2, &[0; 16]))
            .collect();
        for start in starts.into_iter().rev() {
            close(&mut data, start, S_INLINESITE_END);
        }
        close(&mut data, outer, S_END);
        assert!(read(&data).is_none());
    }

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
