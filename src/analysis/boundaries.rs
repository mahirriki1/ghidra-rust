//! The engine follows its own control flow when rendering and recovering
//! switches. Restrict instruction translation for exactly that call, including
//! on unwind. The loader and the program's data reads remain unchanged.
use crate::listing_edits::Definitions;
use ghidra_decompiler::{
    address::Address,
    error::{Error, Result},
    pcoderaw::VarnodeData,
    program::Program,
    space::AddrSpace,
    translate::{AssemblyEmit, PcodeEmit, Translate, TranslateBase},
    xml::DocumentStorage,
};
use std::{collections::BTreeMap, sync::Arc};

struct Restricted {
    original: Arc<dyn Translate>,
    base: TranslateBase,
    entry: u64,
    delayed: bool,
    definitions: Definitions,
    mapped: Option<(Vec<crate::model::SectionInfo>, u64)>,
}

impl Translate for Restricted {
    fn translate_base(&self) -> &TranslateBase {
        &self.base
    }
    fn translate_base_mut(&mut self) -> &mut TranslateBase {
        &mut self.base
    }
    fn initialize(&mut self, _: &mut DocumentStorage) -> Result<()> {
        Err(Error::Lowlevel(
            "Cannot reinitialize a scoped translator".into(),
        ))
    }
    fn allow_context_set(&self, allow: bool) {
        self.original.allow_context_set(allow)
    }
    fn get_register(&self, name: &str) -> Result<VarnodeData> {
        self.original.get_register(name)
    }
    fn get_register_name(&self, space: &AddrSpace, offset: u64, size: i32) -> String {
        self.original.get_register_name(space, offset, size)
    }
    fn get_exact_register_name(&self, space: &AddrSpace, offset: u64, size: i32) -> String {
        self.original.get_exact_register_name(space, offset, size)
    }
    fn get_all_registers(&self, registers: &mut BTreeMap<VarnodeData, String>) {
        self.original.get_all_registers(registers);
    }
    fn get_user_op_names(&self, names: &mut Vec<String>) {
        self.original.get_user_op_names(names)
    }
    fn as_sleigh(&self) -> Option<&ghidra_decompiler::sleigh::Sleigh> {
        self.original.as_sleigh()
    }

    fn instruction_length(&self, address: &Address) -> Result<i32> {
        let pc = address.get_offset();
        if let Some((sections, alignment)) = &self.mapped {
            if !pc.is_multiple_of(*alignment)
                || !super::executable(sections, pc, *alignment as usize)
            {
                return Err(Error::BadData(format!("Outside mapped code at {pc:#x}")));
            }
            if let Some(mode) =
                crate::architecture::section_at(sections, pc).and_then(|s| s.arm_mode)
            {
                let context = self
                    .original
                    .as_sleigh()
                    .ok_or_else(|| Error::Lowlevel("Missing ARM translator".into()))?
                    .context_database()
                    .lock()
                    .map_err(|_| Error::Lowlevel("Unavailable ARM context".into()))?;
                if context.get_variable_value("TMode", address)?
                    != u32::from(mode == crate::model::ArmMode::Thumb)
                {
                    return Err(Error::BadData(format!(
                        "Conflicting ARM flow state at {pc:#x}"
                    )));
                }
            }
        }
        if !self.definitions.allows_pc(self.entry, pc) {
            // FlowInfo stops this path and marks the result as truncated. No
            // p-code from the excluded instruction reaches the action group.
            return Err(Error::BadData(format!("Listing boundary at {pc:#x}")));
        }
        let length = self.original.instruction_length(address)?;
        if length <= 0
            || self
                .mapped
                .as_ref()
                .is_some_and(|(sections, _)| !super::executable(sections, pc, length as usize))
            || pc
                .checked_add(length as u64)
                .is_none_or(|end| !self.definitions.allows_instruction(self.entry, pc, end))
        {
            return Err(Error::Lowlevel(format!(
                "Instruction at {pc:#x} crosses an edited listing boundary"
            )));
        }
        Ok(length)
    }

    fn one_instruction(&self, emit: &mut dyn PcodeEmit, address: &Address) -> Result<i32> {
        let mut length = self.instruction_length(address)?;
        if self.delayed {
            let sleigh = self
                .original
                .as_sleigh()
                .ok_or_else(|| Error::Lowlevel("Missing delayed translator".into()))?;
            let shape = sleigh.obtain_pcode_context(address)?;
            if shape.length != 4 || length != shape.length {
                return Err(Error::BadData("Invalid MIPS instruction length".into()));
            }
            if shape.delay_slot != 0 {
                // The pinned engine emits both instructions in one p-code
                // operation group. Validate the second span *before* emission,
                // including when this is a manual listing restriction.
                let slot = address.add(4);
                if shape.delay_slot > 4
                    || slot.get_offset() <= address.get_offset()
                    || self.instruction_length(&slot)? != 4
                    || sleigh.obtain_pcode_context(&slot)?.delay_slot != 0
                {
                    return Err(Error::BadData("Invalid or nested MIPS delay slot".into()));
                }
                let mut bytes = [0u8; 4];
                sleigh.loader().load_fill(&mut bytes, address)?;
                let word = if address.get_space().is_some_and(|s| s.is_big_endian()) {
                    u32::from_be_bytes(bytes)
                } else {
                    u32::from_le_bytes(bytes)
                };
                // Likely branches annul the delay slot on the untaken edge.
                // They need path-specific slot semantics. Never display the
                // slot as unconditionally executed.
                let op = word >> 26;
                let rt = (word >> 16) & 31;
                if matches!(op, 20..=23 | 29)
                    || (op == 1 && matches!(rt, 2 | 3 | 18 | 19))
                    || (matches!(op, 16..=19) && (word >> 21) & 31 == 8 && rt & 2 != 0)
                {
                    return Err(Error::BadData(
                        "Unsupported MIPS branch-likely or mode transition".into(),
                    ));
                }
                length += 4;
            }
        }
        let actual = if let Some((sections, _)) = &self.mapped
            && let Some(mode) = crate::architecture::section_at(sections, address.get_offset())
                .and_then(|s| s.arm_mode)
        {
            super::arm::translate(self.original.as_ref(), emit, address, sections, mode)?
        } else {
            self.original.one_instruction(emit, address)?
        };
        if actual != length {
            return Err(Error::Lowlevel(
                "Instruction length changed during translation".into(),
            ));
        }
        Ok(actual)
    }

    fn print_assembly(&self, emit: &mut dyn AssemblyEmit, address: &Address) -> Result<i32> {
        self.instruction_length(address)?;
        self.original.print_assembly(emit, address)
    }
}

/// The engine can follow flow beyond the visible graph, including padding
/// read ahead by SLEIGH. Enforce mapped code there as well as in the walk.
pub(super) fn install_map(
    program: &mut Program,
    info: &crate::model::BinaryInfo,
    alignment: u64,
) -> std::result::Result<(), String> {
    let arch = program.architecture();
    let original = arch.translate.clone().ok_or("Missing mapped translator")?;
    arch.translate = Some(Arc::new(Restricted {
        base: original.translate_base().clone(),
        original,
        entry: info.entry,
        delayed: crate::architecture::is_mips(&info.architecture),
        definitions: Definitions::default(),
        mapped: Some((info.sections.clone(), alignment)),
    }));
    Ok(())
}

struct Restore<'a> {
    program: &'a mut Program,
    original: Arc<dyn Translate>,
}

impl Drop for Restore<'_> {
    fn drop(&mut self) {
        self.program.architecture().translate = Some(Arc::clone(&self.original));
    }
}

pub(crate) fn scoped<T>(
    program: &mut Program,
    entry: u64,
    definitions: &Definitions,
    run: impl FnOnce(&mut Program) -> T,
) -> T {
    if definitions.is_empty() {
        return run(program);
    }
    let Some(original) = program.architecture().translate.clone() else {
        // The engine itself will report the missing translator.
        return run(program);
    };
    let delayed = program.language_id().starts_with("MIPS:");
    let guard = Restore { program, original };
    guard.program.architecture().translate = Some(Arc::new(Restricted {
        original: Arc::clone(&guard.original),
        base: guard.original.translate_base().clone(),
        entry,
        delayed,
        definitions: definitions.clone(),
        mapped: None,
    }));
    run(guard.program)
}

pub(super) fn render(
    program: &mut Program,
    entry: u64,
    definitions: &Definitions,
    run: impl FnOnce(&mut Program) -> Result<crate::decompile::Render>,
) -> Result<crate::decompile::Render> {
    let mut render = scoped(program, entry, definitions, run)?;
    if definitions.is_empty() {
        return Ok(render);
    }
    // The engine may mark its artificial halt at the first excluded address.
    // It is never a selectable machine instruction in this function.
    let mut clipped = false;
    for mapping in &mut render.mappings {
        mapping.addresses.retain(|&pc| {
            let keep = definitions.allows_pc(entry, pc);
            clipped |= !keep;
            keep
        });
    }
    render.mappings.retain(|m| !m.addresses.is_empty());
    if (clipped || definitions.body(entry).is_some())
        && render.semantics.warnings.len() < crate::semantic::MAX_FUNCTION_RENAMES
    {
        render.semantics.warnings.push(
            "Pseudocode follows reachable flow within the edited listing. A path cut by a boundary can end in an artificial halt.".into()
        );
    }
    Ok(render)
}
