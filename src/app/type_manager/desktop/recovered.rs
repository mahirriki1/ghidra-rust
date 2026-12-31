//! Start a new type draft from observed byte extents only. Applying the
//! draft and assigning the resulting type remain explicit analyst actions.
use super::DesktopApp;
use crate::{
    app::type_manager::{Draft, New},
    semantic::{RecoveryFact, plausible_layout},
    type_store::{Alignment, BuiltinId, CategoryId, Composite, Field, Kind, Packing, Ty},
};

fn layout(facts: &[RecoveryFact]) -> Option<Composite> {
    if facts.is_empty()
        || !plausible_layout(facts)
        || facts.iter().any(|fact| fact.local != facts[0].local)
    {
        return None;
    }
    let mut fields = Vec::new();
    let mut size = 0;
    for fact in facts.iter().filter(|fact| fact.kind.field()) {
        if fact.offset < size {
            continue;
        } // a read and write of the same member
        let ty = match fact.bytes {
            1 => Ty::builtin(BuiltinId::Undefined1),
            2 => Ty::builtin(BuiltinId::Undefined2),
            4 => Ty::builtin(BuiltinId::Undefined4),
            8 => Ty::builtin(BuiltinId::Undefined8),
            16 => Ty::array(Ty::builtin(BuiltinId::Undefined1), 16),
            _ => return None,
        };
        let mut field = Field::new(&format!("field_{:x}", fact.offset), ty);
        field.offset = fact.offset;
        field.comment = format!("Observed {}-byte access at {:#x}", fact.bytes, fact.pc);
        fields.push(field);
        size = fact.offset.checked_add(fact.bytes)?;
    }
    Some(Composite {
        fields,
        packing: Packing::Disabled,
        alignment: Alignment::Explicit(1),
        size,
        align_floor: 1,
    })
}

impl DesktopApp {
    pub(in crate::app) fn begin_recovered_structure(&mut self, index: usize, revision: u64) {
        if self.type_manager.is_some() || self.saved_analysis || revision != self.code_text_revision
        {
            return;
        }
        let semantics = self.semantics();
        let Some(local) = semantics.locals.get(index) else {
            return;
        };
        if local.signature_parameter.is_some()
            || self
                .view()
                .is_none_or(|view| view.address != local.identity.function)
            || self
                .types
                .store()
                .local_types()
                .contains_key(&local.identity)
        {
            self.status = "No untyped pointer candidate for this variable".into();
            return;
        }
        let start = semantics
            .recovery
            .partition_point(|fact| fact.local < index);
        let end = semantics
            .recovery
            .partition_point(|fact| fact.local <= index);
        let Some(composite) = layout(&semantics.recovery[start..end]) else {
            return;
        };
        let mut draft = New::Structure.create(self.types.store(), CategoryId::ROOT);
        let Draft::Record(record) = &mut draft else {
            return;
        };
        record.kind = Kind::Struct(composite);
        record.comment = format!(
            "Candidate layout from {:#x}. Size is a lower bound. Member types, padding and alignment are unverified.",
            local.identity.function,
        );
        self.open_type_editor(None);
        if let Some(manager) = &mut self.type_manager {
            manager.set_draft(draft, true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::semantic::AccessKind::*;

    #[test]
    fn candidate_draft_preserves_gaps_and_does_not_invent_signedness() {
        let read = RecoveryFact {
            local: 0,
            offset: 0,
            kind: FieldRead,
            bytes: 1,
            pc: 0x1000,
        };
        let write = RecoveryFact {
            kind: FieldWrite,
            pc: 0x1010,
            ..read
        };
        let next = RecoveryFact {
            offset: 8,
            bytes: 4,
            pc: 0x1004,
            ..read
        };
        let result = layout(&[read, write, next]).unwrap();
        assert_eq!(result.size, 12);
        assert_eq!(result.fields.len(), 2);
        assert_eq!(result.fields[0].ty, Ty::builtin(BuiltinId::Undefined1));
        assert_eq!(result.fields[1].offset, 8);
        assert_eq!(result.fields[1].ty, Ty::builtin(BuiltinId::Undefined4));
        assert_eq!(result.packing, Packing::Disabled);
        assert!(layout(&[read, RecoveryFact { local: 1, ..next }]).is_none());
        assert!(layout(&[read, RecoveryFact { offset: 0, ..next }]).is_none());
    }
}
