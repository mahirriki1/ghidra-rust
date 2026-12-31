//! Explicit requests never register a function. Only replay of a complete
//! checked definition snapshot can change the worker's active inventory.

use super::{LoadedProgram, MAX_INSTRUCTIONS, SignatureState, SwitchBudget, engine_error};
use crate::listing_edits::{Definitions, Record, Selection, Span};
use crate::model::{Instruction, Response, function_at};

impl LoadedProgram {
    fn decode_unit(&self, pc: u64) -> Result<Instruction, String> {
        self.check_code(pc)?;
        let decoded = self
            .program
            .disassemble(pc, 1)
            .map_err(|e| format!("Cannot disassemble {pc:#x}: {}", engine_error(e)))?
            .pop()
            .ok_or_else(|| format!("No instruction at {pc:#x}"))?;
        if decoded.address != pc
            || decoded.length != decoded.bytes.len()
            || crate::architecture::is_riscv(&self.info.architecture)
                && !crate::architecture::rv_instruction(&decoded.bytes)
        {
            return Err(format!("Invalid engine instruction at {pc:#x}"));
        }
        // Unlike a speculative flow target this is an exact analyst selection.
        // Never accept loader padding or bytes taken from a neighbouring section.
        let span = Span::new(pc, decoded.length as u64)?;
        let section = span.section(&self.info.sections)?;
        if !section.executable || !section.backs(pc, span.length()) {
            return Err(format!(
                "Instruction at {pc:#x} leaves file-backed executable bytes"
            ));
        }
        let range = section
            .file_offset
            .checked_add(pc - section.address)
            .and_then(|offset| usize::try_from(offset).ok())
            .and_then(|start| start.checked_add(decoded.length).map(|end| start..end))
            .ok_or("Instruction file offset overflows")?;
        if self.snapshot.range(range).as_deref() != Some(decoded.bytes.as_slice()) {
            return Err(format!(
                "Instruction at {pc:#x} differs from the opened image"
            ));
        }
        Ok(Instruction {
            address: pc,
            bytes: decoded.bytes,
            mnemonic: decoded.mnemonic,
            operands: decoded.operands,
        })
    }

    pub(super) fn disassemble_selection(
        &mut self,
        selection: Selection,
    ) -> Result<Response, String> {
        selection.validate(&self.info)?;
        let instructions = match &selection {
            Selection::One { address } => vec![self.decode_unit(*address)?],
            Selection::Ranges { ranges } => {
                let mut decoded = Vec::new();
                for span in ranges {
                    let mut pc = span.start;
                    while pc < span.end {
                        if decoded.len() >= MAX_INSTRUCTIONS {
                            return Err(format!(
                                "Select at most {MAX_INSTRUCTIONS} instructions. Nothing was changed"
                            ));
                        }
                        let i = self.decode_unit(pc)?;
                        let end = pc
                            .checked_add(i.bytes.len() as u64)
                            .ok_or("Instruction end overflows")?;
                        if end > span.end {
                            return Err(format!(
                                "End {:#x} cuts the instruction at {pc:#x}. Use {end:#x} to include it",
                                span.end
                            ));
                        }
                        pc = end;
                        decoded.push(i);
                    }
                }
                decoded
            }
            Selection::Flow { entry } => {
                self.check_unpacked()?;
                // An explicitly removed function may be recreated at an
                // instruction. Its removal still blocks ordinary discovery.
                let mut budget = MAX_INSTRUCTIONS;
                let preview = self.definitions.for_body_preview(&self.info, *entry)?;
                let recovered = self.graph_recovery_budgeted(
                    *entry,
                    &mut budget,
                    &mut SwitchBudget::new(),
                    preview,
                    false,
                )?;
                let mut decoded: Vec<_> = recovered
                    .view
                    .blocks
                    .into_iter()
                    .flat_map(|b| b.instructions)
                    .collect();
                if budget == 0 || decoded.len() != recovered.intervals.len() {
                    return Err(
                        "Automatic body recovery reached a limit. Specify exact ranges instead"
                            .into(),
                    );
                }
                decoded.sort_unstable_by_key(|i| i.address);
                decoded
            }
        };
        selection.check(&self.info, &instructions)?;
        for i in &instructions {
            let span = Span::new(i.address, i.bytes.len() as u64)?;
            if let Some(base) = self.types.overlapping_object(span) {
                return Err(format!(
                    "Clear the data object at {base:#x} before disassembling"
                ));
            }
            self.definitions.check_overlap(span)?;
        }
        Ok(Response::Disassembled {
            binary_sha256: self.info.sha256.clone(),
            context: self.definitions.digest().to_owned(),
            instructions,
        })
    }

    pub(super) fn sync_listing(
        &mut self,
        binary_sha256: String,
        context: String,
        listing: Record,
    ) -> Result<Response, String> {
        if self.analysis_started
            || self.signature_state != SignatureState::Fresh
            || self.types.applied().is_some()
            || !self.definitions.is_empty()
            || binary_sha256 != self.info.sha256
        {
            return Err(
                "Listing definitions require the matching fresh worker before analysis".into(),
            );
        }
        let definitions = Definitions::build(listing, &self.info)?;
        if definitions.is_empty() || definitions.digest() != context {
            return Err("Listing definition digest mismatch".into());
        }
        let instructions = definitions
            .units()
            .map(|s| self.decode_unit(s.start))
            .collect::<Result<Vec<_>, _>>()?;
        definitions.check_decoded(&self.info, &instructions)?;
        let data = crate::listing_edits::data::Replay::decode(
            definitions.formats(),
            &self.info,
            &self.snapshot,
        )?;
        let mut functions = self.info.functions.clone();
        definitions.project_inventory(&mut functions, &[])?;
        self.inventory.take_certificate(&self.info.functions);
        for entry in definitions.entries() {
            if function_at(&self.info.functions, entry).is_none() {
                let f = function_at(&functions, entry).expect("manual entry projected");
                self.program
                    .set_function_name(entry, &f.name)
                    .map_err(engine_error)?;
            }
        }
        self.definitions = definitions;
        self.set_inventory(functions);
        Ok(Response::ListingSynced {
            data,
            binary_sha256,
            context,
            instructions,
        })
    }

    /// Formatting is replayed before the matching type snapshot. Inventory
    /// and name synchronization may intervene, but starting analysis or
    /// installing signatures would permanently close the type transfer.
    pub(super) fn require_listing_types(&self) -> Result<(), String> {
        if !self.definitions.formats().is_empty() && self.types.applied().is_none() {
            return Err("Replay the exact storage types for the formatted listing first".into());
        }
        Ok(())
    }

    pub(super) fn check_active_entry(&self, entry: u64) -> Result<(), String> {
        if !self.definitions.allows_entry(entry) {
            return Err(format!(
                "{entry:#x} is not an active function start in the edited listing"
            ));
        }
        self.check_code(entry)
    }
}
