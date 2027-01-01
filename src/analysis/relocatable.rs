//! Map relocatable inputs in section-table order. Collect every patch before
//! applying any of them. An undefined symbol never becomes a local call to
//! the next instruction just because the assembler emitted a zero addend.
mod arm64;
mod riscv;

use super::*;
use crate::architecture::Target;
use crate::linkage::{ExportTarget, ImportKind, LinkageTable};
use object::read::elf::{ElfFile, FileHeader, SectionHeader};
use object::{ObjectSymbol, Relocation, RelocationFlags, RelocationTarget, SymbolKind};

const MAX_RECORDS: usize = 65_536;
const MAX_NAMES: usize = 4 * 1024 * 1024;

pub(super) struct Plan {
    patches: Vec<Patch>,
    pub names: BTreeMap<u64, String>,
    pub linkage: LinkageTable,
}

struct Patch {
    file: usize,
    size: usize,
    value: u64,
}

impl Plan {
    pub fn apply(&self, bytes: &mut [u8]) -> Result<(), String> {
        for patch in &self.patches {
            let span = bytes
                .get_mut(patch.file..patch.file + patch.size)
                .ok_or("Object relocation exceeds the input")?;
            span.copy_from_slice(&patch.value.to_le_bytes()[..patch.size]);
        }
        Ok(())
    }
}

// object::ObjectSection::relocations silently skips malformed tables.
// Independently require the raw headers, link and complete table first.
fn elf_tables<'a, H: FileHeader>(file: &ElfFile<'a, H>, bytes: &'a [u8]) -> Result<(), String> {
    use object::elf::*;
    let endian = file.endian();
    let sections = file.elf_section_table();
    let symbols = file.elf_symbol_table();
    if sections.len() > MAX_SECTIONS || symbols.len() > MAX_RECORDS {
        return Err("Object section or symbol limit exceeded".into());
    }
    let mut count = 0usize;
    for (index, header) in sections.iter().enumerate() {
        if index == 0 && header.sh_type(endian) != SHT_NULL {
            return Err("Invalid ELF null section".into());
        }
        if header.sh_type(endian) == SHT_SYMTAB {
            let step = std::mem::size_of::<H::Sym>();
            if symbols.section().0 != index
                || header.sh_entsize(endian).into() != step as u64
                || header.sh_size(endian).into() != (symbols.len() * step) as u64
            {
                return Err("Invalid ELF object symbol table".into());
            }
        }
        let width = match header.sh_type(endian) {
            SHT_REL => std::mem::size_of::<H::Rel>(),
            SHT_RELA => std::mem::size_of::<H::Rela>(),
            SHT_CREL | SHT_RELR => {
                return Err("Compressed object relocations are unsupported".into());
            }
            _ => continue,
        };
        // Check the typed record view too. The generic iterator converts a
        // failing table read to an empty iterator.
        let rows = if header.sh_type(endian) == SHT_RELA {
            header
                .rela(endian, bytes)
                .map_err(|e| e.to_string())?
                .map(|(rows, _)| rows.len())
        } else {
            header
                .rel(endian, bytes)
                .map_err(|e| e.to_string())?
                .map(|(rows, _)| rows.len())
        }
        .ok_or("Missing ELF relocation records")?;
        if header.sh_entsize(endian).into() != width as u64
            || header.sh_size(endian).into() != (rows * width) as u64
            || header.link(endian) != symbols.section()
            || symbols.section().0 == 0
            || header.info_link(endian).0 == 0
            || header.info_link(endian).0 >= sections.len()
        {
            return Err("Invalid ELF object relocation table".into());
        }
        count += rows;
        if count > MAX_RECORDS {
            return Err("Object relocation limit exceeded".into());
        }
    }
    Ok(())
}

fn validate_tables(file: &object::File<'_>, bytes: &[u8]) -> Result<(), String> {
    match file {
        object::File::Elf32(elf) => elf_tables(elf, bytes),
        object::File::Elf64(elf) => elf_tables(elf, bytes),
        object::File::Coff(coff) => {
            use object::read::coff::{CoffHeader, ImageSymbol};
            let header = coff.coff_header();
            let symbols = coff.coff_symbol_table();
            // Count auxiliary records even though Object::symbols skips
            // them. A null table pointer can otherwise hide a nonzero count.
            if symbols.len() > MAX_RECORDS
                || symbols.len() != header.number_of_symbols() as usize
                || symbols
                    .iter()
                    .any(|(i, s)| i.0 + 1 + usize::from(s.number_of_aux_symbols()) > symbols.len())
            {
                return Err("Invalid COFF symbol or auxiliary record count".into());
            }
            let offset = header.pointer_to_symbol_table() as usize;
            if offset != 0 {
                let strings = offset
                    .checked_add(symbols.len() * std::mem::size_of::<object::pe::ImageSymbol>())
                    .and_then(|start| bytes.get(start..))
                    .ok_or("Invalid COFF string table offset")?;
                let length = strings
                    .first_chunk::<4>()
                    .map(|b| u32::from_le_bytes(*b) as usize);
                if length.is_none_or(|n| n < 4 || n > strings.len()) {
                    return Err("Invalid COFF string table length".into());
                }
            }
            let mut count = 0;
            for (i, section) in coff.sections().enumerate() {
                if i >= MAX_SECTIONS {
                    return Err("Too many COFF object sections".into());
                }
                count += section.coff_relocations().map_err(|e| e.to_string())?.len();
                if count > MAX_RECORDS {
                    return Err("Object relocation limit exceeded".into());
                }
            }
            Ok(())
        }
        _ => Err("Only standard COFF and ELF relocatable objects are supported".into()),
    }
}

type Sections = BTreeMap<usize, SectionInfo>;

fn layout(file: &object::File<'_>, bytes: &[u8], target: Target) -> Result<Sections, String> {
    use object::{elf, pe};
    let mut sections = Sections::new();
    let mut next = 0x10000u64;
    let mut ranges = Vec::new();
    let mut name_budget = MAX_NAMES;
    for section in file.sections() {
        let executable = match section.flags() {
            SectionFlags::Elf { sh_flags } if sh_flags & u64::from(elf::SHF_ALLOC) != 0 => {
                if sh_flags & u64::from(elf::SHF_TLS | elf::SHF_COMPRESSED) != 0 {
                    return Err(
                        "TLS or compressed allocated object sections are unsupported".into(),
                    );
                }
                sh_flags & u64::from(elf::SHF_EXECINSTR) != 0
            }
            SectionFlags::Coff { characteristics }
                if characteristics
                    & (pe::IMAGE_SCN_LNK_REMOVE
                        | pe::IMAGE_SCN_MEM_DISCARDABLE
                        | pe::IMAGE_SCN_LNK_INFO)
                    == 0
                    && characteristics
                        & (pe::IMAGE_SCN_CNT_CODE
                            | pe::IMAGE_SCN_CNT_INITIALIZED_DATA
                            | pe::IMAGE_SCN_CNT_UNINITIALIZED_DATA)
                        != 0 =>
            {
                characteristics & pe::IMAGE_SCN_MEM_EXECUTE != 0
            }
            _ => continue,
        };
        let size = section.size();
        if size == 0 {
            continue;
        }
        let align = section.align().max(1);
        if section.address() != 0 || !align.is_power_of_two() || align > 1 << 24 {
            return Err("Unsupported section address or alignment in relocatable object".into());
        }
        let address = next
            .checked_next_multiple_of(align.max(4096))
            .ok_or("Object layout overflow")?;
        next = address
            .checked_add(size)
            .filter(|&end| end <= 1 << 32)
            .ok_or("Relocatable layout exceeds 4 GiB")?;
        let (file_offset, file_size) = section.file_range().unwrap_or_default();
        let end = file_offset
            .checked_add(file_size)
            .filter(|&n| n <= bytes.len() as u64)
            .ok_or("Object section exceeds input")?;
        if file_size > size
            || (executable
                && (file_size != size || !size.is_multiple_of(target.instruction_alignment)))
        {
            return Err("Invalid executable object section span".into());
        }
        if file_size != 0 {
            ranges.push((file_offset, end));
        }
        let name = section.name_bytes().map_err(|e| e.to_string())?;
        name_budget = name_budget
            .checked_sub(name.len())
            .ok_or("Object section names exceed budget")?;
        sections.insert(
            section.index().0,
            SectionInfo {
                address,
                size,
                file_offset,
                file_size,
                executable,
                arm_mode: None,
                name: String::from_utf8_lossy(&name[..name.len().min(256)]).into_owned(),
            },
        );
    }
    ranges.sort_unstable();
    if ranges.windows(2).any(|p| p[0].1 > p[1].0) {
        return Err("Overlapping file ranges in relocatable object".into());
    }
    Ok(sections)
}

#[derive(Clone, Copy)]
enum Fixup {
    Pc32,
    Abs32,
    Signed32,
    Abs64,
    Instruction(arm64::Field),
    Riscv(riscv::Field, bool),
}

fn fixup(cpu: &str, flags: RelocationFlags) -> Result<Fixup, String> {
    use Fixup::*;
    use object::{elf::*, pe::*};
    let unknown = || format!("Unsupported object relocation for {cpu}: {flags:?}");
    if crate::architecture::is_riscv(cpu)
        && let RelocationFlags::Elf { r_type } = flags
    {
        return Ok(match r_type {
            R_RISCV_32 => Abs32,
            R_RISCV_64 => Abs64,
            R_RISCV_32_PCREL => Pc32,
            _ => Riscv(
                riscv::Field::from_type(r_type).ok_or_else(unknown)?,
                cpu == crate::architecture::RV32,
            ),
        });
    }
    if cpu == "AArch64"
        && let Some(field) = arm64::Field::from_flags(flags)
    {
        return Ok(Instruction(field));
    }
    Ok(match flags {
        RelocationFlags::Elf { r_type } => match (cpu, r_type) {
            ("x86-64", R_X86_64_PC32 | R_X86_64_PLT32)
            | ("x86", R_386_PC32 | R_386_PLT32)
            | ("AArch64", R_AARCH64_PREL32) => Pc32,
            ("x86-64", R_X86_64_64) | ("AArch64", R_AARCH64_ABS64) => Abs64,
            ("x86-64", R_X86_64_32) | ("x86", R_386_32) | ("AArch64", R_AARCH64_ABS32) => Abs32,
            ("x86-64", R_X86_64_32S) => Signed32,
            _ => return Err(unknown()),
        },
        RelocationFlags::Coff { typ } => match (cpu, typ) {
            ("x86-64", IMAGE_REL_AMD64_REL32..=IMAGE_REL_AMD64_REL32_5)
            | ("x86", IMAGE_REL_I386_REL32)
            | ("AArch64", IMAGE_REL_ARM64_REL32) => Pc32,
            ("x86-64", IMAGE_REL_AMD64_ADDR64) | ("AArch64", IMAGE_REL_ARM64_ADDR64) => Abs64,
            ("x86-64", IMAGE_REL_AMD64_ADDR32 | IMAGE_REL_AMD64_ADDR32NB)
            | ("x86", IMAGE_REL_I386_DIR32 | IMAGE_REL_I386_DIR32NB)
            | ("AArch64", IMAGE_REL_ARM64_ADDR32 | IMAGE_REL_ARM64_ADDR32NB) => Abs32,
            _ => return Err(unknown()),
        },
        _ => return Err(unknown()),
    })
}

impl Fixup {
    fn width(self) -> usize {
        match self {
            Self::Abs64 => 8,
            Self::Riscv(field, _) => field.width(),
            _ => 4,
        }
    }

    fn value(
        self,
        place: u64,
        target: u64,
        original: &[u8],
        reloc: &Relocation,
    ) -> Result<u64, String> {
        let mut value = i128::from(target) + i128::from(reloc.addend());
        if reloc.has_implicit_addend() {
            value += match self {
                Self::Abs64 => i128::from(i64::from_le_bytes(original.try_into().unwrap())),
                Self::Instruction(_) => 0,
                Self::Riscv(_, _) => return Err("RISC-V instruction requires RELA".into()),
                _ => i128::from(i32::from_le_bytes(original.try_into().unwrap())),
            };
        }
        let overflow = "Object relocation overflows its encoded field";
        Ok(match self {
            Self::Abs64 => u64::try_from(value).map_err(|_| overflow)?,
            Self::Abs32 => u64::from(u32::try_from(value).map_err(|_| overflow)?),
            Self::Signed32 => u64::from(i32::try_from(value).map_err(|_| overflow)? as u32),
            Self::Pc32 => {
                u64::from(i32::try_from(value - i128::from(place)).map_err(|_| overflow)? as u32)
            }
            Self::Riscv(field, rv32) => field.encode(original, place, value, rv32)?,
            Self::Instruction(field) => {
                let word = u32::from_le_bytes(original.try_into().unwrap());
                u64::from(field.encode(word, place, value, reloc.has_implicit_addend())?)
            }
        })
    }
}

fn symbols(
    file: &object::File<'_>,
    sections: &Sections,
) -> Result<BTreeMap<usize, Option<u64>>, String> {
    let mut addresses = BTreeMap::new();
    for (i, symbol) in file.symbols().enumerate() {
        if i >= MAX_RECORDS {
            return Err("Object symbol limit exceeded".into());
        }
        let address = match symbol.section_index().and_then(|s| sections.get(&s.0)) {
            Some(section) => {
                let offset = symbol.address();
                if offset > section.size {
                    return Err("Object symbol is outside its section".into());
                }
                Some(section.address + offset)
            }
            None => None,
        };
        addresses.insert(symbol.index().0, address);
    }
    Ok(addresses)
}

fn fragment(section: &SectionInfo, start: u64, end: u64) -> SectionInfo {
    let size = end - start;
    SectionInfo {
        address: section.address + start,
        size,
        file_offset: section.file_offset + start.min(section.file_size),
        file_size: section.file_size.saturating_sub(start).min(size),
        ..section.clone()
    }
}

fn relocate(
    file: &object::File<'_>,
    bytes: &[u8],
    sections: &Sections,
    addresses: &BTreeMap<usize, Option<u64>>,
    info: &mut BinaryInfo,
) -> Result<Vec<Patch>, String> {
    let mut patches = Vec::new();
    let mut unresolved = 0usize;
    for section in file.sections() {
        let Some(mapped) = sections.get(&section.index().0) else {
            continue;
        };
        let mut fields = BTreeMap::new();
        let rv = crate::architecture::is_riscv(&info.architecture);
        let pairs = if rv {
            riscv::Pairs::collect(section.relocations(), mapped.address, addresses)?
        } else {
            riscv::Pairs::default()
        };
        for (offset, relocation) in section.relocations() {
            if rv
                && matches!(
                    relocation.flags(),
                    RelocationFlags::Elf {
                        r_type: object::elf::R_RISCV_RELAX
                    }
                )
            {
                // Already checked against the preceding fixup. Do not shorten
                // instructions or move any original labels.
                continue;
            }
            if patches.len() + unresolved >= MAX_RECORDS {
                return Err("Object relocation limit exceeded".into());
            }
            let kind = fixup(&info.architecture, relocation.flags())?;
            if matches!(kind, Fixup::Instruction(_))
                && (!offset.is_multiple_of(4)
                    || (matches!(relocation.flags(), RelocationFlags::Elf { .. })
                        && relocation.has_implicit_addend()))
            {
                return Err(
                    "AArch64 instruction relocations require aligned fields and ELF RELA or COFF"
                        .into(),
                );
            }
            if matches!(kind, Fixup::Riscv(_, _)) && (!mapped.executable || offset & 1 != 0) {
                return Err("RISC-V fixup needs a halfword-aligned instruction".into());
            }
            let size = kind.width();
            let end = offset
                .checked_add(size as u64)
                .filter(|&n| n <= mapped.file_size)
                .ok_or("Object relocation extends beyond its file-backed section")?;
            let address = match relocation.target() {
                RelocationTarget::Symbol(index) => *addresses
                    .get(&index.0)
                    .ok_or("Object relocation has an invalid symbol index")?,
                RelocationTarget::Section(index) => sections.get(&index.0).map(|s| s.address),
                _ => return Err("Unsupported object relocation target".into()),
            };
            let address = if matches!(
                kind,
                Fixup::Riscv(riscv::Field::Low { relative: true, .. }, _)
            ) {
                // A section-end symbol can share the synthetic address
                // of the next section. A PCREL_LO12 label must actually
                // belong to the section containing its matching AUIPC.
                let RelocationTarget::Symbol(index) = relocation.target() else {
                    return Err("RISC-V low relocation needs a local label".into());
                };
                let label = file.symbol_by_index(index).map_err(|e| e.to_string())?;
                if label.section_index() != Some(section.index()) {
                    return Err("RISC-V low relocation label crosses a section boundary".into());
                }
                pairs.low(address, relocation.addend())?
            } else {
                address
            };
            if fields.insert(offset, (end, address.is_none())).is_some() {
                return Err("Duplicate object relocation".into());
            }
            if let Some(target) = address {
                let file = (mapped.file_offset + offset) as usize;
                let value = kind.value(
                    mapped.address + offset,
                    target,
                    &bytes[file..file + size],
                    &relocation,
                )?;
                patches.push(Patch { file, size, value });
            } else {
                unresolved += 1;
            }
        }
        let mut start = 0;
        let mut last = 0;
        for (offset, (end, missing)) in fields {
            if offset < last {
                return Err("Overlapping object relocation fields".into());
            }
            last = end;
            if missing {
                // A gap blocks interpretation of the whole containing
                // instruction. It also blocks reads of unbound data pointers.
                if start < offset {
                    info.sections.push(fragment(mapped, start, offset));
                }
                start = end;
            }
            if info.sections.len() >= MAX_SECTIONS {
                return Err("Too many object fragments".into());
            }
        }
        if start < mapped.size {
            info.sections.push(fragment(mapped, start, mapped.size));
        }
        if info.sections.len() > MAX_SECTIONS {
            return Err("Too many object fragments".into());
        }
    }
    warning(
        &mut info.warnings,
        format!(
            "Relocatable input. Synthetic section addresses start at 0x10000. Applied {} local relocations to the analysis copy. {} unresolved fields are unmapped. No external symbols were linked.",
            patches.len(),
            unresolved
        ),
    );
    Ok(patches)
}

pub(super) fn prepare(
    path: &Path,
    bytes: &[u8],
    file: &object::File<'_>,
    plan: &mut Option<Plan>,
) -> Result<(BinaryInfo, Target, Option<MachoLegacySections>), String> {
    let format = match file.format() {
        object::BinaryFormat::Elf => "ELF object",
        object::BinaryFormat::Coff => "COFF object",
        _ => return Err("Only ELF and COFF relocatable objects are supported".into()),
    };
    let target = Target::for_image(file)?;
    if !crate::architecture::object_supported(target.name, format) || !file.is_little_endian() {
        return Err("Unsupported relocatable object processor or byte order".into());
    }
    validate_tables(file, bytes)?;
    let sections = layout(file, bytes, target)?;
    let addresses = symbols(file, &sections)?;
    let mut info = BinaryInfo {
        loader: Default::default(),
        path: path.to_string_lossy().into_owned(),
        architecture: target.name.into(),
        format: format.into(),
        sha256: format!("{:x}", Sha256::digest(bytes)),
        source_identity: None,
        entry: 0,
        file_len: bytes.len() as u64,
        sections: Vec::new(),
        functions: Vec::new(),
        functions_truncated: false,
        warnings: Vec::new(),
    };
    let patches = relocate(file, bytes, &sections, &addresses, &mut info)?;
    let mut names = BTreeMap::new();
    let mut name_budget = MAX_NAMES;
    let mut builder = linkage::Builder::default();
    for symbol in file.symbols() {
        if symbol.kind() != SymbolKind::Text && !symbol.is_global() {
            continue;
        }
        let raw = symbol.name_bytes().map_err(|e| e.to_string())?;
        name_budget = name_budget
            .checked_sub(raw.len())
            .ok_or("Object symbol names exceed budget")?;
        if raw.is_empty() {
            continue;
        }
        if symbol.is_undefined() || symbol.is_common() {
            if symbol.is_global() && builder.scan(1) {
                builder.import(linkage::ImportSpec {
                    raw: Some(raw),
                    ordinal: None,
                    library: None,
                    scope: None,
                    version: None,
                    kind: ImportKind::Normal,
                    weak: symbol.is_weak(),
                    slot: None,
                });
            }
            continue;
        }
        let Some(address) = addresses.get(&symbol.index().0).copied().flatten() else {
            continue;
        };
        let code = symbol.kind() == SymbolKind::Text
            && symbol
                .section_index()
                .and_then(|s| sections.get(&s.0))
                .is_some_and(|s| s.executable && symbol.address() < s.file_size)
            && crate::call_analysis::code_address(&info, address);
        if code
            && raw.len() <= MAX_SYMBOL_RAW_BYTES
            && let Ok(name) = std::str::from_utf8(raw)
            && !name.chars().any(char::is_control)
            && !name.trim().is_empty()
        {
            names.entry(address).or_insert_with(|| name.to_owned());
        }
        if symbol.is_global() && builder.scan(1) {
            let target = if code {
                ExportTarget::Code { address }
            } else if symbol.kind() == SymbolKind::Data {
                ExportTarget::Data { address }
            } else {
                ExportTarget::Unresolved
            };
            builder.export(linkage::ExportSpec {
                raw: Some(raw),
                ordinal: None,
                version: None,
                target,
            });
        }
    }
    // Relocatable objects have no process entry. Seed only from an exact
    // function symbol, never from section padding or a data export.
    info.entry = names.keys().next().copied().unwrap_or_default();
    if !info
        .sections
        .iter()
        .any(|s| s.executable && s.file_size > 0)
    {
        return Err("Object has no remaining file-backed code".into());
    }
    let linkage = builder.finish(&info, symbol_format(format));
    *plan = Some(Plan {
        patches,
        names,
        linkage,
    });
    Ok((info, target, None))
}
