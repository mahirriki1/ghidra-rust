//! x86-64 ELF calls through eagerly relocated, read-only import slots.
//! Read the loader's tables directly. Never infer an import from raw bytes,
//! a section name, or the contents of a writable pointer.
use super::{Container, MAX_ENTRIES};
use crate::code_pointers::elf64;
use crate::model::{BinaryInfo, FunctionInfo, MAX_METADATA_RECORDS, function_at};
use crate::pe_symbols::mapped_bytes;
use object::elf::*;
use object::read::elf::{Dyn, ProgramHeader, Rela, SectionHeader, Sym};
use object::{Endianness, pod};
use std::collections::BTreeMap;

impl super::NoReturnIndex {
    pub(crate) fn needs_elf_call_marks(&self, functions: &[FunctionInfo]) -> bool {
        !self.elf_slots.is_empty()
            || self
                .wrappers
                .keys()
                .any(|&target| function_at(functions, target).is_none())
    }

    /// An indirect import or an undiscovered wrapper has no callee prototype
    /// to mark. Apply the no-return effect to the exact decoded call instead.
    /// Only the requested caller can be materialized here.
    pub(crate) fn mark_elf_calls(
        &self,
        program: &mut super::Program,
        entry: u64,
        functions: &[FunctionInfo],
        calls: &[(crate::model::CallSite, u64)],
    ) {
        use super::NoReturnEvidence;
        use ghidra_decompiler::{address::Address, fspec::FuncProto};
        let mut marked = self.marked_calls.lock().unwrap_or_else(|e| e.into_inner());
        let sites = calls
            .iter()
            .filter_map(|(call, _)| {
                if marked.contains(&(entry, call.address))
                    || call
                        .target
                        .is_some_and(|target| function_at(functions, target).is_some())
                {
                    return None;
                }
                match call.no_return? {
                    NoReturnEvidence::ImportSlot { slot } if self.elf_slots.contains(&slot) => {
                        Some(call.address)
                    }
                    NoReturnEvidence::InferredWrapper { .. } => Some(call.address),
                    _ => None,
                }
            })
            .take(MAX_ENTRIES - marked.len())
            .collect::<Vec<_>>();
        if sites.is_empty() {
            return;
        }
        let arch = program.architecture();
        let (Some(space), Some(model)) = (arch.manager.get_default_code_space(), arch.defaultfp)
        else {
            return;
        };
        let address = Address::new(space.clone(), entry);
        let lookup = |program: &mut super::Program| {
            let db = program.architecture().symboltab_ref().ok()?;
            Some(db.scope_query_function(db.get_global_scope()?, &address))
        };
        let Some(existing) = lookup(program) else {
            return;
        };
        let Some(symbol) = existing.or_else(|| {
            // Before discovery, Program::decompile would create this exact
            // requested function after the override pass. Use the same
            // default-name path now. Never reset an existing symbol.
            program.set_function_name(entry, "").ok()?;
            lookup(program)?
        }) else {
            return;
        };
        let _ = program
            .architecture()
            .with_function(symbol, |function, arch| {
                if function.get_address() != &address {
                    return Ok(());
                }
                let void = arch.types_mut()?.get_type_void()?;
                for pc in sites {
                    let mut proto = Box::new(FuncProto::new());
                    proto.set_internal(model, void, arch);
                    proto.set_no_return(true);
                    function
                        .get_override()
                        .insert_proto_override(&Address::new(space.clone(), pc), proto);
                    marked.insert((entry, pc));
                }
                Ok(())
            });
    }
}

/// Slot -> whether the import is also a terminal wrapper destination.
pub(super) fn imports(bytes: &[u8], info: &BinaryInfo) -> Option<BTreeMap<u64, bool>> {
    let file = elf64(bytes)?;
    let endian = file.endian();
    // RELRO commonly spans .init_array, .dynamic and .got. Validate it
    // against a load segment, then compare individual slots and tables with
    // the worker's section mappings. Reject overlapping or unordered loads.
    let headers = file.elf_program_headers();
    if headers.len() > crate::model::MAX_SECTIONS {
        return None;
    }
    let mut loads = Vec::new();
    let mut end = 0;
    for load in headers.iter().filter(|p| p.p_type(endian) == PT_LOAD) {
        let start = load.p_vaddr(endian);
        if start < end || load.p_filesz(endian) > load.p_memsz(endian) {
            return None;
        }
        end = start.checked_add(load.p_memsz(endian))?;
        if load.p_flags(endian) & (PF_R | PF_X) == PF_R {
            loads.push((start, load.data(endian, bytes).ok()?));
        }
    }
    let loaded = |address: u64, size: u64| {
        let index = loads.partition_point(|(start, _)| *start <= address);
        let &(start, data) = loads.get(index.checked_sub(1)?)?;
        let offset = usize::try_from(address - start).ok()?;
        data.get(offset..offset.checked_add(usize::try_from(size).ok()?)?)
    };
    let mapped = |address, size| {
        let data = mapped_bytes(bytes, &info.sections, address, size, false)?;
        std::ptr::eq(data, loaded(address, size)?).then_some(data)
    };
    let segment = |kind| {
        let mut matches = headers.iter().filter(|s| s.p_type(endian) == kind);
        let first = matches.next()?;
        matches.next().is_none().then_some(first)
    };
    // Both program headers must describe the actual file-backed mapping.
    // A forged RELRO address alone must not establish a constant slot.
    let checked_segment = |kind| {
        let header = segment(kind)?;
        let size = header.p_filesz(endian);
        if size == 0
            || size > header.p_memsz(endian)
            || !std::ptr::eq(
                header.data(endian, bytes).ok()?,
                loaded(header.p_vaddr(endian), size)?,
            )
        {
            return None;
        }
        Some(header)
    };
    let relro = checked_segment(PT_GNU_RELRO)?;
    let low = relro.p_vaddr(endian);
    // The last partial page can remain writable.
    let high = (low.checked_add(relro.p_memsz(endian))? & !0xfff)
        .min(low.checked_add(relro.p_filesz(endian))?);
    let dynamic = checked_segment(PT_DYNAMIC)?;
    mapped(dynamic.p_vaddr(endian), dynamic.p_filesz(endian))?;
    let records = dynamic.dynamic(endian, bytes).ok()??;
    if records.len() > MAX_METADATA_RECORDS {
        return None;
    }
    let mut tags = BTreeMap::new();
    let mut terminated = false;
    for record in records {
        let key = u32::try_from(record.d_tag(endian)).ok()?;
        match key {
            DT_NULL => {
                terminated = true;
                break;
            }
            // REL, RELR or Android packed relocations could alias a slot.
            DT_REL | DT_RELSZ | DT_RELENT | 35..=37 | 0x6000_000f..=0x6000_0012 => return None,
            DT_SYMTAB | DT_SYMENT | DT_STRTAB | DT_STRSZ | DT_RELA | DT_RELASZ | DT_RELAENT
            | DT_RELACOUNT | DT_JMPREL | DT_PLTRELSZ | DT_PLTREL => {}
            _ => continue,
        }
        if tags.insert(key, record.d_val(endian)).is_some() {
            return None;
        }
    }
    let tag = |key| tags.get(&key).copied();
    if !terminated || tag(DT_SYMENT)? != 24 || tag(DT_RELAENT)? != 24 {
        return None;
    }
    let mut symbols = file
        .elf_section_table()
        .iter()
        .filter(|s| s.sh_type(endian) == SHT_DYNSYM);
    let section = symbols.next()?;
    if symbols.next().is_some()
        || section.sh_addr(endian) != tag(DT_SYMTAB)?
        || section.sh_flags(endian) & u64::from(SHF_ALLOC | SHF_COMPRESSED) != u64::from(SHF_ALLOC)
        || section.sh_entsize(endian) != 24
    {
        return None;
    }
    let raw = mapped(section.sh_addr(endian), section.sh_size(endian))?;
    if !std::ptr::eq(raw, section.data(endian, bytes).ok()?) {
        return None;
    }
    let symbols = pod::slice_from_all_bytes::<Sym64<Endianness>>(raw).ok()?;
    let strings = mapped(tag(DT_STRTAB)?, tag(DT_STRSZ)?)?;
    let relas =
        |addr, size| pod::slice_from_all_bytes::<Rela64<Endianness>>(mapped(addr, size)?).ok();
    let ordinary = relas(tag(DT_RELA)?, tag(DT_RELASZ)?)?;
    let plt = match (tag(DT_JMPREL), tag(DT_PLTRELSZ), tag(DT_PLTREL)) {
        (None, None, None) => &[][..],
        (Some(addr), Some(size), Some(kind)) if kind == u64::from(DT_RELA) => relas(addr, size)?,
        _ => return None,
    };
    let relative = usize::try_from(tag(DT_RELACOUNT).unwrap_or(0)).ok()?;
    if ordinary.len().checked_add(plt.len())? > MAX_METADATA_RECORDS - records.len()
        || relative > ordinary.len()
    {
        return None;
    }
    let mut slots = BTreeMap::new();
    let mut writes = Vec::new();
    for (i, record) in ordinary.iter().chain(plt).enumerate() {
        let slot = record.r_offset(endian);
        let kind = record.r_type(endian, false);
        if (i < relative && kind != R_X86_64_RELATIVE)
            || (i >= ordinary.len() && kind != R_X86_64_JUMP_SLOT)
        {
            return None;
        }
        let symbol = || symbols.get(record.r_sym(endian, false) as usize);
        let size = match kind {
            R_X86_64_NONE => continue,
            R_X86_64_COPY => symbol()?.st_size(endian),
            R_X86_64_64 | R_X86_64_RELATIVE | R_X86_64_GLOB_DAT | R_X86_64_JUMP_SLOT
            | R_X86_64_IRELATIVE | R_X86_64_DTPMOD64 | R_X86_64_DTPOFF64 | R_X86_64_TPOFF64 => 8,
            _ => return None,
        };
        let end = slot.checked_add(size)?;
        if size == 0 || slot >= high || end <= low {
            continue;
        }
        writes.push((slot, end));
        if kind != R_X86_64_GLOB_DAT
            || record.r_addend(endian) != 0
            || slot < low
            || end > high
            || !slot.is_multiple_of(8)
            || mapped(slot, 8).is_none()
        {
            continue;
        }
        let sym = symbol()?;
        if sym.st_shndx(endian) != SHN_UNDEF
            || sym.st_type() != STT_FUNC
            || sym.st_bind() != STB_GLOBAL
            || sym.st_visibility() != STV_DEFAULT
            || sym.st_value(endian) != 0
        {
            continue;
        }
        let bytes = strings.get(sym.st_name(endian) as usize..)?;
        let Some(n) = bytes.iter().take(64).position(|b| *b == 0) else {
            continue;
        };
        let Some(name) = std::str::from_utf8(&bytes[..n]).ok() else {
            continue;
        };
        let wrapper = matches!(
            name,
            "exit" | "_exit" | "abort" | "__stack_chk_fail" | "__assert_fail" | "__fortify_fail"
        );
        if (wrapper || matches!(name, "__cxa_throw" | "_Unwind_Resume"))
            && Container::Elf.matches(name, true)
        {
            if slots.len() == MAX_ENTRIES {
                return None;
            }
            slots.insert(slot, wrapper);
        }
    }
    // A second write may overlap only part of an otherwise valid slot.
    writes.sort_unstable();
    (!writes.windows(2).any(|pair| pair[0].1 > pair[1].0)).then_some(slots)
}
