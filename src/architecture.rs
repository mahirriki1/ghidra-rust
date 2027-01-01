//! The desktop's supported instruction sets and container-specific ABIs.
//! Keep this narrower than the engine's embedded processor catalog.
use crate::model::{ArmMode, BinaryInfo, SectionInfo};
use object::read::macho::MachHeader;
use object::{Architecture, BinaryFormat, Object, ObjectSection};

pub(crate) const ARM64_V8: &str = "Apple arm64v8";
pub(crate) const ARM64E: &str = "Apple arm64e";

pub(crate) fn apple_variant(name: &str) -> bool {
    matches!(name, ARM64_V8 | ARM64E)
}

pub(crate) const PPC32_BE: &str = "PowerPC32 BE (SysV)";
const PPC32_BE_LANGUAGE: &str = "PowerPC:BE:32:default:default";
pub(crate) const PPC64_LE: &str = "PowerPC64 LE (ELFv2)";
const PPC64_LE_LANGUAGE: &str = "PowerPC:LE:64:default:default";

pub(crate) fn is_powerpc(name: &str) -> bool {
    matches!(name, PPC64_LE | PPC32_BE)
}

fn powerpc_target(image: &object::File<'_>) -> Result<(&'static str, &'static str), String> {
    let object::FileFlags::Elf { e_flags, .. } = image.flags() else {
        return Err("PowerPC requires ELF".into());
    };
    match (
        image.architecture(),
        image.is_little_endian(),
        image.is_64(),
        e_flags,
    ) {
        // ELFv1 symbols can point at descriptors. Do not interpret them
        // as ELFv2 global entry points even if the bytes happen to decode.
        (Architecture::PowerPc, false, false, 0) => Ok((PPC32_BE, PPC32_BE_LANGUAGE)),
        (Architecture::PowerPc64, true, true, 2) => Ok((PPC64_LE, PPC64_LE_LANGUAGE)),
        _ => Err(format!(
            "Expected PowerPC64 LE ELFv2 or PowerPC32 BE SysV, found flags {e_flags:#x}"
        )),
    }
}

pub(crate) const MIPS_BE: &str = "MIPS32 BE (O32)";
const MIPS_BE_LANGUAGE: &str = "MIPS:BE:32:default:default";
pub(crate) const MIPS_LE: &str = "MIPS32 LE (O32)";
const MIPS_LE_LANGUAGE: &str = "MIPS:LE:32:default:default";

pub(crate) fn is_mips(name: &str) -> bool {
    matches!(name, MIPS_LE | MIPS_BE)
}

pub(crate) fn big_endian(name: &str) -> bool {
    matches!(name, MIPS_BE | PPC32_BE)
}

fn mips_target(image: &object::File<'_>) -> Result<(&'static str, &'static str), String> {
    use object::elf::*;
    let object::FileFlags::Elf { e_flags, .. } = image.flags() else {
        return Err("MIPS requires ELF32 O32".into());
    };
    let recognized = EF_MIPS_ARCH | EF_MIPS_ABI | EF_MIPS_NOREORDER | EF_MIPS_PIC | EF_MIPS_CPIC;
    if image.is_64()
        || !matches!(e_flags & EF_MIPS_ARCH, EF_MIPS_ARCH_32 | EF_MIPS_ARCH_32R2)
        || e_flags & EF_MIPS_ABI != EF_MIPS_ABI_O32
        || e_flags & !recognized != 0
    {
        return Err(format!(
            "Expected MIPS32 or MIPS32r2 O32, found flags {e_flags:#x}"
        ));
    }
    // Inspect both headers. An ABI supplement can survive removal or
    // renaming of the conventional section, and neither header can veto
    // a conflicting ABI in the other.
    use object::read::elf::{ProgramHeader, SectionHeader};
    const SHT_MIPS_ABIFLAGS: u32 = 0x7000_002a;
    let object::File::Elf32(elf) = image else {
        return Err("MIPS requires ELF32 O32".into());
    };
    if elf.elf_section_table().len() > crate::model::MAX_SECTIONS
        || elf.elf_program_headers().len() > crate::model::MAX_SECTIONS
    {
        return Err("MIPS32 header limit exceeded".into());
    }
    let mut supplement = None;
    for section in elf.sections() {
        let header = section.elf_section_header();
        if header.sh_type(elf.endian()) == SHT_MIPS_ABIFLAGS
            || section.name_bytes().ok() == Some(b".MIPS.abiflags".as_slice())
        {
            if supplement.is_some() {
                return Err("Duplicate MIPS32 ABI supplement".into());
            }
            supplement = Some(section.data().map_err(|e| e.to_string())?);
        }
    }
    let mut seen_segment = false;
    for segment in elf.elf_program_headers() {
        if segment.p_type(elf.endian()) != PT_MIPS_ABIFLAGS {
            continue;
        }
        let data = segment
            .data(elf.endian(), elf.data())
            .map_err(|_| "Invalid MIPS32 ABI segment")?;
        if seen_segment || data.len() != 24 || supplement.is_some_and(|old| old != data) {
            return Err("Conflicting MIPS32 ABI supplement".into());
        }
        seen_segment = true;
        supplement = Some(data);
    }
    if let Some(flags) = supplement {
        // AFL_FLAGS1_ODDSPREG is the sole defined flags1 bit.
        let odd = if image.is_little_endian() {
            1u32.to_le_bytes()
        } else {
            1u32.to_be_bytes()
        };
        if flags.len() != 24
            || flags[..2] != [0, 0]
            || flags[2] != 32
            || !matches!(flags[3], 1 | 2)
            || flags[4] != 1
            || flags[5] != 1
            || flags[6] != 0
            || !matches!(flags[7], 1 | 5)
            || flags[8..16] != [0; 8]
            || flags[16..20] != [0; 4] && flags[16..20] != odd
            || flags[20..] != [0; 4]
        {
            return Err("Unsupported MIPS32 ISA extension or floating-point ABI".into());
        }
    }
    Ok(if image.is_little_endian() {
        (MIPS_LE, MIPS_LE_LANGUAGE)
    } else {
        (MIPS_BE, MIPS_BE_LANGUAGE)
    })
}

pub(crate) const ARM: &str = "ARM32";
pub(crate) const ARM_HF: &str = "ARM32 hard-float";
const ARM_LANGUAGE: &str = "ARM:LE:32:v8:default";

pub(crate) fn is_arm(name: &str) -> bool {
    matches!(name, ARM | ARM_HF)
}

fn arm_target(image: &object::File<'_>) -> Result<(&'static str, &'static str), String> {
    use object::elf::{EF_ARM_ABI_FLOAT_HARD, EF_ARM_ABI_FLOAT_SOFT, EF_ARM_EABI_VER5};
    let object::FileFlags::Elf { e_flags, .. } = image.flags() else {
        return Err("ARM/Thumb requires a 32-bit EABI5 ELF image".into());
    };
    if image.is_64()
        || e_flags & !(EF_ARM_ABI_FLOAT_HARD | EF_ARM_ABI_FLOAT_SOFT) != EF_ARM_EABI_VER5
    {
        return Err(format!(
            "ARM/Thumb requires EABI5 without unsupported flags (found {e_flags:#x})"
        ));
    }
    match e_flags & (EF_ARM_ABI_FLOAT_HARD | EF_ARM_ABI_FLOAT_SOFT) {
        EF_ARM_ABI_FLOAT_HARD => Ok((ARM_HF, ARM_LANGUAGE)),
        EF_ARM_ABI_FLOAT_SOFT | 0 => Ok((ARM, ARM_LANGUAGE)),
        _ => Err("ARM/Thumb ELF declares conflicting float ABIs".into()),
    }
}

pub(crate) fn section_at(sections: &[SectionInfo], pc: u64) -> Option<&SectionInfo> {
    let index = sections
        .partition_point(|section| section.address <= pc)
        .checked_sub(1)?;
    let section = &sections[index];
    (pc - section.address < section.size).then_some(section)
}

/// ARM and Thumb may share an ELF text section. Use the loader's proven
/// state for the exact address, including for cached and manual instructions.
pub(crate) fn alignment_at(info: &BinaryInfo, pc: u64) -> Option<u64> {
    if is_arm(&info.architecture) {
        return Some(section_at(&info.sections, pc)?.arm_mode?.alignment());
    }
    properties(&info.architecture).map(|(_, alignment)| alignment)
}

pub(crate) fn valid_encoding(info: &BinaryInfo, pc: u64, bytes: &[u8]) -> bool {
    if is_arm(&info.architecture) {
        return section_at(&info.sections, pc).is_some_and(|section| {
            section.backs(pc, bytes.len() as u64) && arm_instruction(section.arm_mode, pc, bytes)
        });
    }
    if properties(&info.architecture).is_some_and(|(_, n)| n == 4) {
        return pc.is_multiple_of(4) && bytes.len() == 4;
    }
    !is_riscv(&info.architecture) || rv_instruction(bytes)
}

pub(crate) fn arm_instruction(mode: Option<ArmMode>, pc: u64, bytes: &[u8]) -> bool {
    match mode {
        Some(ArmMode::Arm) => pc.is_multiple_of(4) && bytes.len() == 4,
        Some(ArmMode::Thumb) if pc.is_multiple_of(2) && bytes.len() >= 2 => {
            // Thumb-2 encodes a wide instruction with 11101, 11110 or 11111.
            let wide = bytes[1] >> 3 >= 0b11101;
            bytes.len() == if wide { 4 } else { 2 }
        }
        _ => false,
    }
}

pub(crate) fn is_object(info: &BinaryInfo) -> bool {
    matches!(info.format.as_str(), "ELF object" | "COFF object")
}

pub(crate) fn object_supported(architecture: &str, format: &str) -> bool {
    match format {
        "ELF object" => matches!(architecture, "x86" | "x86-64" | "AArch64" | RV32 | RV64),
        "COFF object" => matches!(architecture, "x86" | "x86-64" | "AArch64"),
        _ => false,
    }
}

pub(crate) fn expanded(info: &BinaryInfo) -> bool {
    is_arm(&info.architecture)
        || is_mips(&info.architecture)
        || is_powerpc(&info.architecture)
        || apple_variant(&info.architecture)
        || !info.loader.automatic()
        || is_object(info)
}

/// Only ELF with RVC and the ILP32D or LP64D ABI is admitted. These
/// names are also used by validated worker and project metadata.
pub(crate) const RV32: &str = "RISC-V 32";
pub(crate) const RV64: &str = "RISC-V 64";
const RV32_LANGUAGE: &str = "RISCV:LE:32:default:gcc";
const RV64_LANGUAGE: &str = "RISCV:LE:64:default:gcc";

pub(crate) fn is_riscv(name: &str) -> bool {
    matches!(name, RV32 | RV64)
}

fn riscv_target(image: &object::File<'_>) -> Result<(&'static str, &'static str), String> {
    let (name, language, abi) = match (image.architecture(), image.is_64()) {
        (Architecture::Riscv32, false) => (RV32, RV32_LANGUAGE, "ILP32D"),
        (Architecture::Riscv64, true) => (RV64, RV64_LANGUAGE, "LP64D"),
        _ => return Err("Inconsistent RISC-V container and pointer size".into()),
    };
    let object::FileFlags::Elf { e_flags, .. } = image.flags() else {
        return Err("Unsupported architecture variant: RISC-V requires ELF".into());
    };
    if e_flags != (object::elf::EF_RISCV_FLOAT_ABI_DOUBLE | object::elf::EF_RISCV_RVC) {
        return Err(format!(
            "Unsupported architecture variant: {name} requires {abi} ELF with RVC and no additional flags (found {e_flags:#x})."
        ));
    }
    Ok((name, language))
}

/// The worker and project reader must agree on the address span before
/// admitting code. An exclusive end of 2^32 still fits an RV32 image.
pub(crate) fn section_end(name: &str, address: u64, size: u64) -> Result<u64, &'static str> {
    let end = address
        .checked_add(size)
        .ok_or("Section address overflows")?;
    if name == RV32 && end > 1 << 32 {
        return Err("RV32 section exceeds the 32-bit address space");
    }
    if name == PPC32_BE && end > 1 << 32 {
        return Err("PowerPC32 section exceeds the 32-bit address space");
    }
    if is_mips(name) && end > 1 << 32 {
        return Err("MIPS section exceeds the 32-bit address space");
    }
    if is_arm(name) && end > 1 << 32 {
        return Err("ARM section exceeds the 32-bit address space");
    }
    Ok(end)
}

/// Check the length prefix even on cached and worker-supplied encodings.
/// Encodings of 48 bits or longer are outside the supported subset.
pub(crate) fn rv_instruction(bytes: &[u8]) -> bool {
    match bytes {
        [first, _] => first & 3 != 3 && bytes != [0, 0],
        [first, _, _, _] => first & 3 == 3 && first & 31 != 31,
        _ => false,
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Target {
    pub name: &'static str,
    pub language: &'static str,
    pub pointer_bytes: i32,
    pub instruction_alignment: u64,
    pub format: BinaryFormat,
}

impl Target {
    /// Raw targets explicitly select the ELF/SysV family of compiler models.
    /// This is an ABI choice only. Never run an ELF parser for firmware.
    pub(crate) fn raw(key: &str) -> Result<Self, String> {
        let (name, language) = match key {
            "x86" => ("x86", "x86:LE:32:default:gcc"),
            "x86-64" => ("x86-64", "x86:LE:64:default:gcc"),
            "aarch64" => ("AArch64", "AARCH64:LE:64:v8A:default"),
            "arm" => (ARM, ARM_LANGUAGE),
            "armhf" => (ARM_HF, ARM_LANGUAGE),
            "rv32d" => (RV32, RV32_LANGUAGE),
            "rv64d" => (RV64, RV64_LANGUAGE),
            "mips" => (MIPS_BE, MIPS_BE_LANGUAGE),
            "ppc" => (PPC32_BE, PPC32_BE_LANGUAGE),
            "mipsel" => (MIPS_LE, MIPS_LE_LANGUAGE),
            "ppc64le" => (PPC64_LE, PPC64_LE_LANGUAGE),
            _ => {
                return Err(format!(
                    "Unknown firmware architecture. Choose {}",
                    crate::loader::RAW_TARGETS.join(", ")
                ));
            }
        };
        let (width, instruction_alignment) = properties(name).ok_or("Unknown firmware CPU")?;
        Ok(Self {
            name,
            language,
            pointer_bytes: width as i32,
            instruction_alignment,
            format: BinaryFormat::Elf,
        })
    }

    pub fn for_image(image: &object::File<'_>) -> Result<Self, String> {
        if !image.is_little_endian()
            && !matches!(
                image.architecture(),
                Architecture::Mips | Architecture::PowerPc
            )
        {
            return Err("Only little-endian images are supported for this architecture.".into());
        }
        // object 0.37 reports arm64e only for the unadorned value.
        // Read the full subtype to reject unsupported capability bits,
        // kernel ABIs and future versions of pointer authentication.
        let aarch64 = if image.architecture() == Architecture::Aarch64
            && let object::File::MachO64(macho) = image
        {
            match macho.macho_header().cpusubtype(macho.endian()) {
                object::macho::CPU_SUBTYPE_ARM64_ALL => "AArch64",
                object::macho::CPU_SUBTYPE_ARM64_V8 => ARM64_V8,
                object::macho::CPU_SUBTYPE_ARM64E | 0x8000_0002 => ARM64E,
                other => {
                    return Err(format!(
                        "Unsupported Mach-O ARM64 subtype or pointer authentication ABI {other:#x}"
                    ));
                }
            }
        } else {
            if let Some(sub) = image.sub_architecture() {
                return Err(format!("Unsupported architecture variant {sub:?}"));
            }
            "AArch64"
        };
        let pe = matches!(image.format(), BinaryFormat::Pe | BinaryFormat::Coff);
        let (name, language) = match image.architecture() {
            Architecture::I386 => {
                let language = if pe {
                    "x86:LE:32:default:windows"
                } else {
                    "x86:LE:32:default:gcc"
                };
                ("x86", language)
            }
            Architecture::X86_64 => {
                let language = if pe {
                    "x86:LE:64:default:windows"
                } else {
                    "x86:LE:64:default:gcc"
                };
                ("x86-64", language)
            }
            Architecture::Aarch64 if image.is_64() || image.format() == BinaryFormat::Coff => {
                let language = match image.format() {
                    BinaryFormat::Pe | BinaryFormat::Coff => "AARCH64:LE:64:v8A:windows",
                    BinaryFormat::MachO => "AARCH64:LE:64:AppleSilicon:default",
                    _ => "AARCH64:LE:64:v8A:default",
                };
                (aarch64, language)
            }
            Architecture::Riscv32 | Architecture::Riscv64 => riscv_target(image)?,
            Architecture::Arm => arm_target(image)?,
            Architecture::Mips => mips_target(image)?,
            Architecture::PowerPc | Architecture::PowerPc64 => powerpc_target(image)?,
            other => {
                return Err(format!(
                    "Unsupported architecture {other:?} for this image class and ABI."
                ));
            }
        };
        let (pointer_bytes, instruction_alignment) = properties(name).expect("supported name");
        Ok(Self {
            name,
            language,
            pointer_bytes: pointer_bytes as i32,
            instruction_alignment,
            format: if pe { BinaryFormat::Pe } else { image.format() },
        })
    }

    /// The type-layout ABI for this binary's architecture and container.
    /// Containers share engine languages (i386 ELF and Mach-O), so the
    /// layout is chosen from the container, never from the language.
    #[allow(dead_code)] // Used once types are installed (data types T1).
    pub fn type_abi(&self) -> Result<crate::type_store::Abi, String> {
        crate::type_store::Abi::for_container(self.name, self.format)
    }
}

/// Pointer width and instruction alignment of a supported architecture, by
/// the display name `BinaryInfo::architecture` reports.
pub(crate) fn properties(name: &str) -> Option<(u64, u64)> {
    match name {
        "x86" => Some((4, 1)),
        "x86-64" => Some((8, 1)),
        "AArch64" | ARM64_V8 | ARM64E => Some((8, 4)),
        ARM | ARM_HF => Some((4, 2)),
        MIPS_LE | MIPS_BE | PPC32_BE => Some((4, 4)),
        PPC64_LE => Some((8, 4)),
        RV32 => Some((4, 2)),
        RV64 => Some((8, 2)),
        _ => None,
    }
}

/// The worker and desktop must agree which targets can use DWARF recovery.
pub(crate) fn debug_supported(info: &BinaryInfo) -> bool {
    info.loader.automatic() && !is_object(info) && supports_debug_info(&info.architecture)
}

pub(crate) fn supports_debug_info(name: &str) -> bool {
    matches!(name, "x86" | "x86-64" | "AArch64" | RV32 | RV64)
}

pub(crate) fn instruction_alignment(language: &str) -> u64 {
    if language.starts_with("AARCH64:")
        || language.starts_with("MIPS:")
        || language.starts_with("PowerPC:")
    {
        4
    } else if matches!(language, RV32_LANGUAGE | RV64_LANGUAGE | ARM_LANGUAGE) {
        2
    } else {
        1
    }
}

#[cfg(test)]
#[path = "../tests/common/mod.rs"]
pub(crate) mod fixtures;

#[cfg(test)]
mod tests {
    use super::*;

    fn target(bytes: &[u8]) -> Result<Target, String> {
        Target::for_image(&object::File::parse(bytes).unwrap())
    }

    #[test]
    fn aarch64_uses_container_specific_abis() {
        for ((bytes, _), language) in [
            (fixtures::elf(true), "AARCH64:LE:64:v8A:default"),
            (fixtures::pe(), "AARCH64:LE:64:v8A:windows"),
            (fixtures::arm64_pe_metadata(), "AARCH64:LE:64:v8A:windows"),
            (fixtures::macho(), "AARCH64:LE:64:AppleSilicon:default"),
        ] {
            let target = target(&bytes).unwrap();
            assert_eq!(target.language, language);
            assert_eq!(target.pointer_bytes, 8);
            assert_eq!(target.instruction_alignment, 4);
        }
    }

    /// A minimal i386 ELF or Mach-O header; enough for target selection.
    fn i386(macho: bool) -> Vec<u8> {
        if macho {
            let mut bytes = vec![0; 28];
            bytes[0..4].copy_from_slice(&0xfeed_faceu32.to_le_bytes());
            bytes[4..8].copy_from_slice(&7u32.to_le_bytes()); // CPU_TYPE_X86
            bytes[8..12].copy_from_slice(&3u32.to_le_bytes()); // CPU_SUBTYPE_I386_ALL
            bytes[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
            bytes
        } else {
            let mut bytes = vec![0; 52];
            bytes[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 1, 1, 1]);
            bytes[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
            bytes[18..20].copy_from_slice(&3u16.to_le_bytes()); // EM_386
            bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
            bytes[40..42].copy_from_slice(&52u16.to_le_bytes());
            bytes
        }
    }

    #[test]
    fn type_layouts_follow_the_container_not_the_language() {
        use crate::type_store::Abi;
        let elf = target(&i386(false)).unwrap();
        let macho = target(&i386(true)).unwrap();
        assert_eq!(elf.language, macho.language, "one engine language");
        assert_eq!(elf.type_abi(), Ok(Abi::X86Gcc));
        assert_eq!(macho.type_abi(), Ok(Abi::X86Darwin));
        for ((bytes, _), abi) in [
            (fixtures::elf(true), Abi::Aarch64Default),
            (fixtures::pe(), Abi::Aarch64Windows),
            (fixtures::macho(), Abi::Aarch64Apple),
        ] {
            let target = target(&bytes).unwrap();
            assert_eq!(target.type_abi(), Ok(abi));
            assert_eq!(target.language, abi.language());
        }
        for abi in [Abi::X86Gcc, Abi::X86Darwin] {
            assert_eq!(abi.language(), elf.language);
        }
        let (mut bytes, _) = fixtures::macho();
        bytes[4..8].copy_from_slice(&object::macho::CPU_TYPE_X86_64.to_le_bytes());
        bytes[8..12].copy_from_slice(&object::macho::CPU_SUBTYPE_X86_64_ALL.to_le_bytes());
        let x64 = target(&bytes).unwrap();
        assert_eq!(x64.type_abi(), Ok(Abi::X64Darwin));
        assert_eq!(x64.language, Abi::X64Gcc.language());
        assert_eq!(x64.pointer_bytes, 8);
        assert_eq!(
            Abi::for_container("x86-64", BinaryFormat::Elf),
            Ok(Abi::X64Gcc)
        );
        assert!(Abi::for_container("x86", BinaryFormat::Coff).is_err());
    }

    #[test]
    fn rv32_elf_requires_ilp32d_and_a_non_wrapping_32_bit_address_space() {
        let (mut bytes, _) = fixtures::rv32_elf(true);
        let selected = target(&bytes).unwrap();
        assert_eq!(selected.language, "RISCV:LE:32:default:gcc");
        assert_eq!(selected.pointer_bytes, 4);
        assert_eq!(selected.instruction_alignment, 2);
        assert_eq!(selected.type_abi().unwrap().language(), selected.language);
        for flags in [0u32, 1, 3, 4, 7, 13, 21, 37, 0x8000_0005] {
            bytes[36..40].copy_from_slice(&flags.to_le_bytes());
            assert!(target(&bytes).unwrap_err().contains("ILP32D"));
        }
        assert_eq!(section_end(RV32, 0xffff_fffe, 2), Ok(1 << 32));
        assert!(section_end(RV32, 0xffff_fffe, 4).is_err());
        assert_eq!(section_end(RV64, 0xffff_fffe, 4), Ok(0x1_0000_0002));
        assert!(section_end(RV64, u64::MAX, 2).is_err());
    }

    #[test]
    fn rv64_requires_exact_lp64d_rvc_flags_and_rejects_unsupported_widths() {
        let (mut bytes, _) = fixtures::rv64_elf(true);
        let selected = target(&bytes).unwrap();
        assert_eq!(selected.language, "RISCV:LE:64:default:gcc");
        assert_eq!(selected.instruction_alignment, 2);
        assert_eq!(selected.pointer_bytes, 8);
        assert_eq!(selected.type_abi().unwrap().language(), selected.language);
        for flags in [0u32, 1, 3, 4, 7, 13, 21, 37, 0x8000_0005] {
            bytes[48..52].copy_from_slice(&flags.to_le_bytes());
            assert!(target(&bytes).unwrap_err().contains("LP64D"));
        }
        assert!(rv_instruction(&[0x82, 0x80]));
        assert!(rv_instruction(&[0x67, 0x80, 0, 0]));
        for unsupported in [
            &[][..],
            &[0, 0],
            &[0x67, 0x80],
            &[0x82, 0x80, 0, 0],
            &[0x1f, 0, 0, 0],
            &[0x1f, 0, 0, 0, 0, 0],
        ] {
            assert!(!rv_instruction(unsupported));
        }
    }

    #[test]
    fn apple_subtypes_preserve_abi_and_reject_kernel_unknown_and_arm64ec() {
        let (mut pe, _) = fixtures::pe();
        pe[0x84..0x86].copy_from_slice(&0xa641u16.to_le_bytes());
        assert!(target(&pe).unwrap_err().contains("Arm64EC"));
        let (mut macho, _) = fixtures::macho();
        for (subtype, name) in [(2u32, ARM64E), (0x80000002, ARM64E), (1, ARM64_V8)] {
            macho[8..12].copy_from_slice(&subtype.to_le_bytes());
            let selected = target(&macho).unwrap();
            assert_eq!(selected.name, name);
            assert_eq!(
                selected.type_abi(),
                Ok(crate::type_store::Abi::Aarch64Apple)
            );
        }
        for subtype in [0x82000002u32, 0xc0000002, 0x80000001, 3] {
            macho[8..12].copy_from_slice(&subtype.to_le_bytes());
            assert!(target(&macho).unwrap_err().contains("subtype"));
        }
    }

    #[test]
    fn rejects_aarch64_endian_and_width_mismatches_and_missing_elf_abi_flags() {
        // Minimal ELF headers need no cross compiler or executable sections to
        // exercise architecture/ABI selection before the engine is initialized.
        for (class, little, machine, message) in [
            (2, false, 183u16, "little-endian"),
            (1, true, 183, "Unsupported architecture"),
            (1, true, 40, "ARM/Thumb"),
            (2, true, 243, "Unsupported architecture"),
        ] {
            let mut bytes = vec![0; 64];
            bytes[..7].copy_from_slice(&[
                0x7f,
                b'E',
                b'L',
                b'F',
                class,
                if little { 1 } else { 2 },
                1,
            ]);
            let machine = if little {
                machine.to_le_bytes()
            } else {
                machine.to_be_bytes()
            };
            bytes[18..20].copy_from_slice(&machine);
            assert!(target(&bytes).unwrap_err().contains(message));
        }
    }
}

#[cfg(test)]
mod compiler_models {
    use super::*;
    use ghidra_decompiler::{
        fspec::{PrototypePieces, assign_storage_glb},
        program::Program,
        types::TypeMetatype,
    };

    #[test]
    fn compiler_registers_match_freestanding_integer_and_floating_point_fixtures() {
        // Inspect the public model allocator, independently of display
        // names and of inferred or optimized-away decompiler parameters.
        for (key, name, result, left, right) in [
            ("arm", "__stdcall_softfp", "r0", "r0", "r1"),
            ("armhf", "__stdcall", "r0", "r0", "r1"),
            ("mips", "__stdcall", "v0", "a0", "a1"),
            ("ppc", "__stdcall", "r3", "r3", "r4"),
            ("mipsel", "__stdcall", "v0", "a0", "a1"),
            ("ppc64le", "__stdcall", "r3", "r3", "r4"),
            ("rv32d", "__stdcall", "a0", "a0", "a1"),
            ("rv64d", "__stdcall", "a0", "a0", "a1"),
        ] {
            let target = Target::raw(key).unwrap();
            let mut program =
                Program::from_raw_bytes(vec![0; 16], target.language, 0x10000).unwrap();
            let arch = program.architecture();
            let model = arch
                .get_model(name)
                .unwrap_or_else(|| panic!("Missing {key} model {name}"));
            if key != "arm" {
                assert_eq!(Some(model), arch.defaultfp, "{key}");
            }
            // The separately compiled second_measurement returns its second
            // argument. ARM uses float to exercise both register banks.
            let (size, fp) = match key {
                "arm" => (4, ["r0", "r0", "r1"]),
                "armhf" => (4, ["s0", "s0", "s1"]),
                "mips" | "mipsel" => (8, ["f0_1", "f12_13", "f14_15"]),
                "ppc" | "ppc64le" => (8, ["f1", "f1", "f2"]),
                "rv32d" | "rv64d" => (8, ["fa0", "fa0", "fa1"]),
                _ => unreachable!(),
            };
            for (kind, size, expected_regs) in [
                (
                    TypeMetatype::Int,
                    target.pointer_bytes,
                    [result, left, right],
                ),
                (TypeMetatype::Float, size, fp),
            ] {
                let ty = arch
                    .types_mut()
                    .unwrap()
                    .get_base_no_char(size, kind)
                    .unwrap();
                let proto = PrototypePieces {
                    model: Some(model),
                    outtype: Some(ty),
                    intypes: vec![ty; 2],
                    first_var_arg_slot: -1,
                    ..Default::default()
                };
                let mut locations = Vec::new();
                assign_storage_glb(model, &proto, &mut locations, false, arch).unwrap();
                let translate = arch.translator().unwrap();
                assert_eq!(locations.len(), 3);
                for (piece, expected) in locations.into_iter().zip(expected_regs) {
                    let reg = translate.get_register(expected).unwrap();
                    assert_eq!(piece.addr, reg.get_addr(), "{key} {expected}");
                }
            }
        }
    }
}
