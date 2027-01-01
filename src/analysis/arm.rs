//! Derive A32/T32 state exclusively from ELF entry and symbol evidence.
//! The worker never guesses Thumb from a successful trial disassembly.
use super::*;
use object::{ObjectSymbol, SymbolKind};

fn function(value: u64) -> (u64, ArmMode) {
    (
        value & !1,
        if value & 1 == 0 {
            ArmMode::Arm
        } else {
            ArmMode::Thumb
        },
    )
}

fn mapping(name: &[u8]) -> Option<Option<ArmMode>> {
    if name.len() != 2 && name.get(2) != Some(&b'.') {
        return None;
    }
    match name.get(..2)? {
        b"$a" => Some(Some(ArmMode::Arm)),
        b"$t" => Some(Some(ArmMode::Thumb)),
        b"$d" => Some(None),
        _ => None,
    }
}

pub(super) fn ranges(object: &object::File<'_>, info: &mut BinaryInfo) -> Result<(), String> {
    let mut markers = BTreeMap::new();
    let mut mark = |pc: u64, mode: Option<ArmMode>| -> Result<(), String> {
        if mode.is_some_and(|m| !pc.is_multiple_of(m.alignment())) {
            return Err(format!("Misaligned ARM mode marker at {pc:#x}"));
        }
        if markers.insert(pc, mode).is_some_and(|old| old != mode) {
            return Err(format!("Conflicting ARM mode evidence at {pc:#x}"));
        }
        if markers.len() > MAX_FUNCTIONS {
            return Err("Too many ARM mode markers".into());
        }
        Ok(())
    };
    let (entry, mode) = function(info.entry);
    if info.entry != 0
        && crate::architecture::section_at(&info.sections, entry)
            .is_some_and(|s| s.executable && s.backs(entry, 1))
    {
        mark(entry, Some(mode))?;
    }
    info.entry = entry;
    let mut text = BTreeMap::new();
    for section in object.sections() {
        if let SectionFlags::Elf { sh_flags } = section.flags()
            && sh_flags & u64::from(object::elf::SHF_EXECINSTR | object::elf::SHF_ALLOC)
                == u64::from(object::elf::SHF_EXECINSTR | object::elf::SHF_ALLOC)
            && section.size() != 0
        {
            text.insert(section.index().0, section.address());
        }
    }
    for (index, symbol) in object.symbols().chain(object.dynamic_symbols()).enumerate() {
        if index >= MAX_FUNCTIONS * 2 {
            return Err("Too many ELF symbols to determine ARM instruction modes".into());
        }
        let Some(&base) = symbol.section_index().and_then(|i| text.get(&i.0)) else {
            continue;
        };
        let (pc, mode) = if symbol.kind() == SymbolKind::Text {
            let (pc, mode) = function(symbol.address());
            (pc, Some(mode))
        } else if let Some(mode) = symbol.name_bytes().ok().and_then(mapping) {
            (symbol.address(), mode)
        } else {
            continue;
        };
        if crate::architecture::section_at(&info.sections, pc)
            .is_some_and(|s| s.address == base && s.executable && s.backs(pc, 1))
        {
            mark(pc, mode)?;
        }
    }
    split(info, &markers)
}

fn split(info: &mut BinaryInfo, markers: &BTreeMap<u64, Option<ArmMode>>) -> Result<(), String> {
    let mut sections = Vec::new();
    let mut omitted = false;
    for section in &info.sections {
        if !section.executable || section.file_size == 0 {
            let mut data = section.clone();
            data.executable = false;
            sections.push(data);
        } else {
            let mut start = section.address;
            let end = section
                .address
                .checked_add(section.size)
                .ok_or("ARM section overflow")?;
            let mut mode = None;
            let mut known = false;
            for (pc, next) in markers
                .range(start..end)
                .map(|(&pc, &m)| (pc, m))
                .chain(std::iter::once((end, None)))
            {
                if known && mode == next && pc != end {
                    continue;
                }
                if pc > start {
                    omitted |= !known;
                    let offset = (start - section.address).min(section.file_size);
                    sections.push(SectionInfo {
                        arm_mode: mode,
                        name: section.name.clone(),
                        address: start,
                        size: pc - start,
                        file_offset: section
                            .file_offset
                            .checked_add(offset)
                            .ok_or("ARM offset overflow")?,
                        file_size: (section.file_size - offset).min(pc - start),
                        executable: mode.is_some(),
                    });
                    if sections.len() > MAX_SECTIONS {
                        return Err("Too many ARM instruction-mode regions".into());
                    }
                }
                start = pc;
                mode = next;
                known = true;
            }
        }
    }
    if sections.len() > MAX_SECTIONS {
        return Err("Too many ARM instruction-mode regions".into());
    }
    if !sections
        .iter()
        .any(|s| s.arm_mode.is_some_and(|m| s.file_size >= m.alignment()))
    {
        return Err("No file-backed ARM or Thumb code has an established mode".into());
    }
    if omitted {
        warning(
            &mut info.warnings,
            "ARM text without entry or mapping evidence is shown as data.",
        );
    }
    info.sections = sections;
    Ok(())
}

/// Install the half-open ranges before the first decode. The engine's ELF
/// loader normalizes STT_FUNC bit zero but does not set the TMode context.
pub(super) fn install(program: &mut Program, info: &BinaryInfo) -> Result<(), String> {
    let arch = program.architecture();
    let model = if info.architecture == crate::architecture::ARM_HF {
        "__stdcall"
    } else {
        "__stdcall_softfp"
    };
    let id = arch
        .get_model(model)
        .ok_or("Missing ARM EABI compiler model")?;
    arch.set_default_model(id);
    let code = arch
        .manager
        .get_default_code_space()
        .ok_or("Missing ARM code space")?;
    let mut context = arch
        .context
        .as_ref()
        .ok_or("Missing ARM context")?
        .lock()
        .map_err(|_| "Unavailable ARM context")?;
    for section in &info.sections {
        let Some(mode) = section.arm_mode else {
            continue;
        };
        let first = Address::new(code.clone(), section.address);
        let end = section
            .address
            .checked_add(section.file_size)
            .ok_or("ARM context overflow")?;
        let last = if end == 1 << 32 {
            Address::invalid()
        } else {
            Address::new(code.clone(), end)
        };
        let value = u32::from(mode == ArmMode::Thumb);
        context
            .set_variable_region("TMode", &first, &last, value)
            .map_err(engine_error)?;
        if context
            .get_variable_value("TMode", &first)
            .map_err(engine_error)?
            != value
        {
            return Err("ARM translator rejected the selected instruction mode".into());
        }
    }
    Ok(())
}

/// A valid PC alone cannot establish valid interworking. Never follow a
/// same-state branch into the other mode, or a BLX immediate back into
/// the current mode. Let SLEIGH supply all destinations, including the
/// PC adjustment and sign extension. We only distinguish the exchange bit.
pub(super) fn translate(
    original: &dyn ghidra_decompiler::translate::Translate,
    emit: &mut dyn ghidra_decompiler::translate::PcodeEmit,
    address: &Address,
    sections: &[SectionInfo],
    mode: ArmMode,
) -> ghidra_decompiler::error::Result<i32> {
    use ghidra_decompiler::{
        error::{Error, Result},
        opcodes::OpCode,
        pcoderaw::VarnodeData,
        translate::PcodeEmit,
    };

    struct Guard<'a> {
        emit: &'a mut dyn PcodeEmit,
        sections: &'a [SectionInfo],
        mode: ArmMode,
        loader: &'a dyn ghidra_decompiler::loadimage::LoadImage,
        stops: bool,
    }

    impl Guard<'_> {
        fn check(&self, dest: u64, exchange: bool) -> Result<()> {
            if let Some(other) =
                crate::architecture::section_at(self.sections, dest).and_then(|s| s.arm_mode)
                && (self.mode != other) != exchange
            {
                // Stop before a contradictory transfer can produce evidence.
                // A low-level failure also aborts a partially emitted function.
                return Err(Error::Lowlevel(format!(
                    "ARM flow conflicts with the selected instruction mode at {dest:#x}"
                )));
            }
            Ok(())
        }

        fn exchange(&self, pc: &Address) -> Result<bool> {
            let mut bytes = [0u8; 4];
            self.loader.load_fill(&mut bytes, pc)?;
            let word = u32::from_le_bytes(bytes);
            Ok(match self.mode {
                ArmMode::Arm => word & 0xfe00_0000 == 0xfa00_0000,
                // First halfword 11110, second halfword 11x0.
                ArmMode::Thumb => word & 0xd001_f800 == 0xc000_f000,
            })
        }
    }

    impl PcodeEmit for Guard<'_> {
        fn dump(
            &mut self,
            pc: &Address,
            opcode: OpCode,
            output: Option<&VarnodeData>,
            inputs: &[VarnodeData],
        ) -> Result<()> {
            self.stops = matches!(opcode, OpCode::Branchind | OpCode::Return);
            if matches!(opcode, OpCode::Branch | OpCode::Cbranch | OpCode::Call)
                && let Some(to) = inputs.first()
                && to.space.as_ref().is_some_and(|s| s.get_name() == "ram")
            {
                self.check(to.offset, opcode == OpCode::Call && self.exchange(pc)?)?;
                self.stops = opcode == OpCode::Branch;
            }
            self.emit.dump(pc, opcode, output, inputs)
        }
    }

    let mut guard = Guard {
        emit,
        sections,
        mode,
        loader: original
            .as_sleigh()
            .ok_or_else(|| Error::Lowlevel("Missing ARM translator".into()))?
            .loader()
            .as_ref(),
        stops: false,
    };
    let len = original.one_instruction(&mut guard, address)?;
    if !guard.stops && len > 0 {
        guard.check(address.add(i64::from(len)).get_offset(), false)?;
    }
    Ok(len)
}

/// The Apple Silicon spec hides PAC by default. Retain the opaque
/// operations and their writes instead of treating a signed value as plain.
pub(super) fn show_pac(program: &mut Program, info: &BinaryInfo) -> Result<(), String> {
    let arch = program.architecture();
    let code = arch
        .manager
        .get_default_code_space()
        .ok_or("Missing Apple code space")?;
    let mut context = arch
        .context
        .as_ref()
        .ok_or("Missing Apple translator context")?
        .lock()
        .map_err(|_| "Unavailable Apple translator context")?;
    for section in info
        .sections
        .iter()
        .filter(|s| s.executable && s.file_size != 0)
    {
        let first = Address::new(code.clone(), section.address);
        let end = Address::new(
            code.clone(),
            section
                .address
                .checked_add(section.file_size)
                .ok_or("Apple code span overflow")?,
        );
        for variable in ["ShowPAC", "PAC_clobber"] {
            context
                .set_variable_region(variable, &first, &end, 1)
                .map_err(engine_error)?;
            if context
                .get_variable_value(variable, &first)
                .map_err(engine_error)?
                != 1
            {
                return Err("Apple translator did not preserve PAC operations".into());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_arm_mapping_names_count() {
        assert_eq!(mapping(b"$t.1"), Some(Some(ArmMode::Thumb)));
        assert_eq!(mapping(b"$d"), Some(None));
        for name in [b"$text".as_slice(), b"$arm", b"$", b""] {
            assert_eq!(mapping(name), None);
        }
    }

    #[test]
    fn thumb_width_is_determined_by_the_first_halfword() {
        use crate::architecture::arm_instruction;
        let mode = Some(ArmMode::Thumb);
        assert!(arm_instruction(mode, 2, &[0x70, 0x47]));
        assert!(arm_instruction(mode, 2, &[0, 0xf0, 0, 0xf8]));
        assert!(!arm_instruction(mode, 2, &[0, 0xf0]));
        assert!(!arm_instruction(mode, 2, &[0x70, 0x47, 0, 0]));
        assert!(!arm_instruction(Some(ArmMode::Arm), 2, &[0, 0, 0, 0]));
    }
}
