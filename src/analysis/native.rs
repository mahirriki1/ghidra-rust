//! Read-only image facts used by indirect-call and class recovery. This
//! code runs in the worker, never from saved project metadata alone.
use super::*;
use crate::pe_symbols::mapped_bytes;

mod classes;
mod indirect;
#[cfg(test)]
mod tests;
pub(super) use indirect::Trace;

#[derive(Default)]
pub(super) struct Image {
    read_only: Vec<(u64, u64)>,
    pe_base: Option<u64>,
}

impl Image {
    pub(super) fn new(bytes: &[u8], info: &BinaryInfo, pe: Option<&crate::pe::PeMetadata>) -> Self {
        match info.format.as_str() {
            "PE" => pe.and_then(|metadata| Self::pe(bytes, info, metadata)),
            "ELF" if !crate::architecture::big_endian(&info.architecture) => Self::elf(bytes, info),
            _ => None,
        }
        .unwrap_or_default()
    }

    fn pe(bytes: &[u8], info: &BinaryInfo, pe: &crate::pe::PeMetadata) -> Option<Self> {
        use object::pe::{IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE};
        let file = object::File::parse(bytes).ok()?;
        if file.format() != object::BinaryFormat::Pe {
            return None;
        }
        let mut read_only = Vec::new();
        for (n, section) in file.sections().enumerate() {
            if n >= MAX_SECTIONS {
                return None;
            }
            let SectionFlags::Coff { characteristics } = section.flags() else {
                continue;
            };
            if characteristics & (IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)
                != IMAGE_SCN_MEM_READ
            {
                continue;
            }
            let start = section.address();
            let Some((offset, size)) = section.file_range() else {
                continue;
            };
            let size = size.min(section.size());
            if size == 0 {
                continue;
            }
            let Some(data) = mapped_bytes(bytes, &info.sections, start, size, false) else {
                continue;
            };
            if std::ptr::eq(
                data.as_ptr(),
                bytes.get(usize::try_from(offset).ok()?..)?.as_ptr(),
            ) {
                read_only.push((start, start.checked_add(size)?));
            }
        }
        read_only.sort_unstable();
        if read_only.windows(2).any(|p| p[0].1 > p[1].0) {
            return None;
        }
        Some(Self {
            read_only: pe.import_writes.exclude(&read_only),
            pe_base: Some(file.relative_address_base()),
        })
    }

    fn elf(bytes: &[u8], info: &BinaryInfo) -> Option<Self> {
        use object::elf::{PF_R, PF_W, PF_X, PT_GNU_RELRO, PT_LOAD};
        use object::read::elf::ProgramHeader;
        let file = crate::code_pointers::elf64(bytes)?;
        let endian = file.endian();
        let headers = file.elf_program_headers();
        if headers.len() > MAX_SECTIONS {
            return None;
        }
        let mut loads = Vec::new();
        let mut end = 0;
        for header in headers.iter().filter(|p| p.p_type(endian) == PT_LOAD) {
            let start = header.p_vaddr(endian);
            if start < end || header.p_filesz(endian) > header.p_memsz(endian) {
                return None;
            }
            end = start.checked_add(header.p_memsz(endian))?;
            if header.p_flags(endian) & (PF_R | PF_X) == PF_R {
                loads.push((
                    start,
                    header.data(endian, bytes).ok()?,
                    header.p_flags(endian) & PF_W != 0,
                ));
            }
        }
        let load = |at: u64, size: u64| {
            let index = loads.partition_point(|(start, ..)| *start <= at);
            let &(start, data, writable) = loads.get(index.checked_sub(1)?)?;
            let offset = usize::try_from(at - start).ok()?;
            Some((
                data.get(offset..offset.checked_add(usize::try_from(size).ok()?)?)?,
                writable,
            ))
        };
        let mut relro = None;
        for header in headers.iter().filter(|p| p.p_type(endian) == PT_GNU_RELRO) {
            let base = header.p_vaddr(endian);
            let size = header.p_filesz(endian);
            if relro.is_some()
                || size > header.p_memsz(endian)
                || !std::ptr::eq(header.data(endian, bytes).ok()?, load(base, size)?.0)
            {
                return None;
            }
            let high =
                (base.checked_add(header.p_memsz(endian))? & !0xfff).min(base.checked_add(size)?);
            relro = Some((base, high));
        }
        let mut read_only = Vec::new();
        for section in &info.sections {
            let start = section.address;
            let size = section.file_size.min(section.size);
            if section.executable || size == 0 {
                continue;
            }
            let Some((loaded, writable)) = load(start, size) else {
                continue;
            };
            let end = start.checked_add(size)?;
            if writable && !relro.is_some_and(|(a, b)| a <= start && end <= b) {
                continue;
            }
            if std::ptr::eq(
                loaded,
                mapped_bytes(bytes, &info.sections, start, size, false)?,
            ) {
                read_only.push((start, end));
            }
        }
        Some(Self {
            read_only,
            pe_base: None,
        })
    }

    fn read_only(&self, address: u64, size: u64) -> bool {
        let index = self
            .read_only
            .partition_point(|&(start, _)| start <= address);
        index != 0
            && size != 0
            && address
                .checked_add(size)
                .is_some_and(|end| end <= self.read_only[index - 1].1)
    }
}

impl LoadedProgram {
    fn data_bytes(&self, address: u64, size: u64) -> Option<&[u8]> {
        mapped_bytes(&self.snapshot, &self.info.sections, address, size, false)
    }

    fn read_only_pointer(&self, slot: u64) -> Option<u64> {
        let width = self.target.pointer_bytes as u64;
        if !slot.is_multiple_of(width) || !self.native.read_only(slot, width) {
            return None;
        }
        if self.native.pe_base.is_some() {
            if self.pe_imports.contains_key(&slot) {
                return None;
            }
            let bytes = self.data_bytes(slot, width)?;
            return Some(match width {
                4 => u64::from(u32::from_le_bytes(bytes.try_into().ok()?)),
                8 => u64::from_le_bytes(bytes.try_into().ok()?),
                _ => return None,
            });
        }
        // Use the relocation-aware reader. A failed parse produces an empty
        // pointer index, which must never fall back to unrelocated raw bytes.
        let pointers = &self.pointers.as_ref()?.pointers;
        if pointers.ranges.is_empty() {
            return None;
        }
        pointers
            .pointer(&self.snapshot, &self.info.sections, slot)
            .map(|(value, _)| value)
    }
}
