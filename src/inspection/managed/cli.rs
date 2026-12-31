//! ECMA-335 managed PE inspection. Resolve RVAs through unique, file-backed
//! section ranges. The OS loader, the CLR and referenced libraries are unused.
use super::*;
use object::LittleEndian as LE;
use tables::Tables;

mod signatures;
mod tables;

pub(super) fn directory(file: &object::File<'_>) -> Option<(u32, u32)> {
    let dirs = match file {
        object::File::Pe32(p) => p.data_directories(),
        object::File::Pe64(p) => p.data_directories(),
        _ => return None,
    };
    let dir = dirs
        .iter()
        .nth(object::pe::IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR)?;
    let rva = dir.virtual_address.get(LE);
    let size = dir.size.get(LE);
    (rva != 0 || size != 0).then_some((rva, size))
}

struct Region<'a> {
    rva: u32,
    offset: usize,
    data: &'a [u8],
}

struct Image<'a>(Vec<Region<'a>>);

impl<'a> Image<'a> {
    fn new(bytes: &'a [u8], file: &object::File<'_>) -> Result<Self> {
        let table = match file {
            object::File::Pe32(p) => p.section_table(),
            object::File::Pe64(p) => p.section_table(),
            _ => return Err("Expected managed PE".into()),
        };
        let mut mapped = Vec::new();
        let mut files = Vec::new();
        for (i, s) in table.iter().enumerate() {
            if i >= crate::model::MAX_SECTIONS {
                return Err("Too many CLI image sections".into());
            }
            let (rva, size) = s.pe_address_range();
            if size == 0 {
                continue;
            }
            rva.checked_add(size)
                .ok_or("CLI section address overflow")?;
            let (offset, count) = s.pe_file_range();
            let end = offset
                .checked_add(count)
                .ok_or("CLI section file range overflow")?;
            let data = if count == 0 {
                &[][..]
            } else {
                files.push((offset, end));
                bytes
                    .get(offset as usize..end as usize)
                    .ok_or("Truncated CLI image section")?
            };
            mapped.push((
                Region {
                    rva,
                    offset: offset as usize,
                    data,
                },
                rva + size,
            ));
        }
        files.sort_unstable();
        mapped.sort_unstable_by_key(|(region, _)| region.rva);
        if files.windows(2).any(|p| p[0].1 > p[1].0)
            || mapped.windows(2).any(|p| p[0].1 > p[1].0.rva)
        {
            return Err("Overlapping CLI sections".into());
        }
        Ok(Self(mapped.into_iter().map(|(r, _)| r).collect()))
    }

    fn at(&self, rva: u32) -> Result<(usize, &'a [u8])> {
        let i = self.0.partition_point(|region| region.rva <= rva);
        let region = &self.0[i.checked_sub(1).ok_or("Unmapped CLI RVA")?];
        let delta = (rva - region.rva) as usize;
        let bytes = region
            .data
            .get(delta..)
            .filter(|s| !s.is_empty())
            .ok_or("Unbacked CLI RVA")?;
        Ok((region.offset + delta, bytes))
    }

    fn range(&self, rva: u32, len: u32) -> Result<(usize, &'a [u8])> {
        if rva == 0 || len == 0 {
            return Err("Invalid CLI directory range".into());
        }
        let (offset, bytes) = self.at(rva)?;
        Ok((
            offset,
            bytes
                .get(..len as usize)
                .ok_or("CLI directory crosses a section boundary")?,
        ))
    }
}

fn handlers(r: &mut Reader<'_>, budget: &mut Budget, tables: &Tables<'_>) -> Result<Vec<Handler>> {
    let mut handlers = Vec::new();
    for _ in 0..64 {
        r.skip((4 - r.at % 4) % 4)?;
        let flags = r.byte()?;
        if flags & 63 != 1 {
            return Err("Unsupported extra CLI method section".into());
        }
        let fat = flags & 64 != 0;
        let mut size = r.byte()? as usize;
        let high = r.le16()? as usize;
        if fat {
            size |= high << 8;
        } else if high != 0 {
            return Err("Invalid small exception section".into());
        }
        let stride = if fat { 24 } else { 12 };
        if size <= 4 || !(size - 4).is_multiple_of(stride) {
            return Err("Invalid CLI exception table size".into());
        }
        let count = (size - 4) / stride;
        charge(&mut budget.handlers, count, MAX_HANDLERS)?;
        for _ in 0..count {
            let word = |r: &mut Reader<'_>| {
                if fat {
                    r.le32()
                } else {
                    r.le16().map(u32::from)
                }
            };
            let length = |r: &mut Reader<'_>| {
                if fat {
                    r.le32()
                } else {
                    r.byte().map(u32::from)
                }
            };
            let kind = word(r)?;
            let start = word(r)?;
            let end = start
                .checked_add(length(r)?)
                .ok_or("CLI exception range overflow")?;
            let handler = word(r)?;
            let handler_end = handler
                .checked_add(length(r)?)
                .ok_or("CLI handler range overflow")?;
            let payload = r.le32()?;
            let (filter, catch) = match kind {
                0 => {
                    tables.token(payload, &[1, 2, 27])?;
                    (None, Some(payload))
                }
                1 => (Some(payload), None),
                2 | 4 if payload == 0 => (None, None),
                _ => return Err("Invalid CLI exception clause flags".into()),
            };
            handlers.push(Handler {
                start,
                end,
                handler,
                handler_end: Some(handler_end),
                filter,
                catch,
            });
        }
        if flags & 128 == 0 {
            return Ok(handlers);
        }
    }
    Err("Too many chained CLI exception sections".into())
}

pub(super) fn parse(
    bytes: &[u8],
    file: &object::File<'_>,
    directory: (u32, u32),
) -> Result<Managed> {
    let image = Image::new(bytes, file)?;
    let (header_offset, header) = image.range(directory.0, directory.1)?;
    let mut r = Reader::new(header);
    let cb = r.le32()?;
    if cb < 72 || cb > directory.1 {
        return Err("Invalid CLI header size".into());
    }
    r.skip(4)?;
    let (metadata_offset, metadata) = image.range(r.le32()?, r.le32()?)?;
    if metadata.len() > MAX_METADATA {
        return Err("CLI metadata exceeds the inspection budget".into());
    }
    let flags = r.le32()?;
    let entry = r.le32()?;
    r.skip(40)?;
    if flags & 1 == 0 || flags & 0x10 != 0 || r.le64()? != 0 {
        return Err("Mixed-mode, native-entry and precompiled CLI images are unsupported".into());
    }
    let (version, tables) = Tables::parse(metadata)?;
    if entry != 0 {
        tables.token(entry, &[6, 38])?;
    }
    let mut budget = Budget::default();
    let module = tables.module()?;
    budget.label(&version)?;
    budget.label(&module)?;
    let owners = tables.owners()?;
    let mut methods = Vec::with_capacity(owners.len());
    let mut ranges = vec![
        (header_offset, header_offset + header.len()),
        (metadata_offset, metadata_offset + metadata.len()),
    ];
    for (index, &owner) in owners.iter().enumerate() {
        let n = index + 1;
        let def = tables.definition(n)?;
        let name = format!("{}.{}", tables.type_name(2, owner)?, def.name);
        let signature = signatures::method(&tables, def.signature)?;
        budget.label(&name)?;
        budget.label(&signature)?;
        let mut method = Method {
            id: 0x06000000 | n as u32,
            name,
            signature,
            flags: def.flags,
            file_offset: None,
            length: 0,
            max_stack: 0,
            instructions: Vec::new(),
            handlers: Vec::new(),
        };
        // Abstract, P/Invoke and runtime-supplied methods have metadata only.
        if def.rva == 0 {
            if def.flags & 0x2400 == 0 && def.implementation & 0x1003 == 0 {
                return Err("Missing managed method body".into());
            }
            methods.push(method);
            continue;
        }
        if def.implementation & 7 != 0 || def.flags & 0x2400 != 0 {
            return Err("Unexpected non-IL MethodDef body".into());
        }
        let (offset, body) = image.at(def.rva)?;
        let mut r = Reader::new(body);
        let first = r.byte()?;
        let mut more = false;
        match first & 3 {
            2 => {
                method.length = u32::from(first >> 2);
                method.max_stack = 8;
            }
            3 => {
                let word = u16::from_le_bytes([first, r.byte()?]);
                if !def.rva.is_multiple_of(4) || word >> 12 != 3 || word & 0x0fe4 != 0 {
                    return Err("Unsupported fat CLI method header".into());
                }
                more = word & 8 != 0;
                method.max_stack = r.le16()?;
                method.length = r.le32()?;
                let locals = r.le32()?;
                if locals != 0 {
                    tables.token(locals, &[17])?;
                }
            }
            _ => return Err("Invalid CLI method header".into()),
        }
        method.file_offset = Some((offset + r.at) as u64);
        let data = r.take(method.length as usize)?;
        method.instructions = code::decode(data, Runtime::Dotnet, &mut budget, |op| {
            tables.resolve(op, &owners)
        })?;
        if more {
            method.handlers = handlers(&mut r, &mut budget, &tables)?;
        }
        ranges.push((offset, offset + r.at));
        methods.push(method);
    }
    ranges.sort_unstable();
    if ranges.windows(2).any(|p| p[0].1 > p[1].0) {
        return Err("Overlapping CLI methods or metadata".into());
    }
    Ok(Managed {
        runtime: Runtime::Dotnet,
        version,
        module,
        methods,
    })
}
