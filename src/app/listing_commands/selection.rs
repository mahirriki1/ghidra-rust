//! Resolve desktop actions at the current selection. A context menu instead
//! uses its original row and the generation captured when it opened.
use super::{Action, DesktopApp, Instruction, Tab, Target, function_at};

impl DesktopApp {
    /// A length here means an explicit Hex span. Never let a previous
    /// listing selection win while that span has focus.
    pub(in crate::app) fn listing_selection(&self) -> Option<(u64, Option<u64>)> {
        if self.tab == Tab::Hex
            && let Some((pc, length)) = self.hex.focused_span()
        {
            return Some((pc, Some(length)));
        }
        self.selected.map(|pc| (pc, None))
    }

    fn selected_instruction(&self, pc: u64) -> Option<&Instruction> {
        self.manual_instruction(pc).or_else(|| {
            let listing = self.listing();
            listing.get(listing.position(pc)?)
        })
    }

    /// These checks run on every palette frame. Reuse the highlighted
    /// selection instead of scanning every mapping for the current function.
    /// Actual invocation still resolves the full target and verifies the edit.
    pub(in crate::app) fn listing_action_available(&self, action: Action) -> Result<(), String> {
        let info = self.info.as_ref().ok_or("Open a binary or project first")?;
        let (pc, _) = self.listing_selection().ok_or("Select an address first")?;
        let section = info
            .sections
            .partition_point(|s| s.address <= pc)
            .checked_sub(1)
            .and_then(|index| info.sections.get(index))
            .filter(|s| {
                pc.checked_sub(s.address)
                    .is_some_and(|offset| offset < s.size)
            })
            .ok_or("Select a mapped address")?;
        let typed = self.types.store().memory_at(pc).is_some();
        let decoded = || self.definitions.unit_at(pc).is_some() || self.listing().contains(pc);
        if action.requires_types() {
            crate::project::type_abi(info)?;
            if typed || decoded() {
                return Err("Clear the current instruction or object first".into());
            }
        }
        match action {
            Action::Body | Action::Remove => {
                let owner = function_at(&info.functions, pc)
                    .map(|f| f.address)
                    .or_else(|| {
                        self.owner_with_mapping(pc, || {
                            !self.semantic.ranges.is_empty()
                                && self.semantic.addresses.contains(&pc)
                        })
                    });
                if owner
                    .and_then(|entry| function_at(&info.functions, entry))
                    .is_none()
                {
                    return Err("Select a known function first".into());
                }
            }
            Action::Create | Action::Disassemble => {
                if !crate::call_analysis::code_address(info, pc) {
                    return Err("Select aligned, file-backed code".into());
                }
                if typed || (action == Action::Disassemble && decoded()) {
                    return Err("Clear the current instruction or object first".into());
                }
                if action == Action::Create && function_at(&info.functions, pc).is_some() {
                    return Err("A function already starts here".into());
                }
            }
            Action::String | Action::Pointer if !section.backs(pc, 1) => {
                return Err("Select file-backed bytes for the preview".into());
            }
            Action::AllowAnalysis if typed || self.definitions.cleared(pc).is_none() => {
                return Err("Select cleared bytes without a data object".into());
            }
            _ => {}
        }
        Ok(())
    }

    pub(in crate::app) fn edit_listing_selection(&mut self, requested: Option<Action>) {
        let Some((pc, hex_length)) = self.listing_selection() else {
            return;
        };
        let length =
            hex_length.or_else(|| self.selected_instruction(pc).map(|i| i.bytes.len() as u64));
        let target = Target {
            from_hex: hex_length.is_some(),
            ..self.listing_target(pc, length)
        };
        self.edit_listing_target(target, requested);
    }

    pub(in crate::app) fn edit_hex_listing(&mut self, address: u64, length: u64) {
        let target = Target {
            from_hex: true,
            ..self.listing_target(address, Some(length))
        };
        self.edit_listing_target(target, None);
    }

    fn edit_listing_target(&mut self, target: Target, requested: Option<Action>) {
        let address = target.address;
        let action = if let Some(action) = requested {
            action
        } else if !target.from_hex && target.owner.is_some() {
            Action::Body
        } else if self.types.store().memory_at(address).is_some()
            || self.definitions.unit_at(address).is_some()
            || (!target.from_hex && target.length.is_some())
        {
            Action::Clear
        } else if self
            .info
            .as_ref()
            .is_some_and(|i| crate::call_analysis::code_address(i, address))
        {
            Action::Disassemble
        } else {
            Action::Data
        };
        self.open_listing_dialog(target, action);
    }
}
