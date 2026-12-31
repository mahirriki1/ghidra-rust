//! Display-only facts tied to verified locals in one exact render.
//! These do not change signatures, override types, or establish call targets.
use super::{LocalStorage, SemanticInfo};
use crate::selection::ExecutableRanges;
use serde::{Deserialize, Serialize};

pub const MAX_RECOVERY_FACTS: usize = 512;
pub(crate) const MAX_FIELD_END: u32 = 65_536;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessKind {
    StackDefinition,
    StackUse,
    StackAddress,
    FieldRead,
    FieldWrite,
    TableCall,
}

impl AccessKind {
    pub(crate) fn field(self) -> bool {
        matches!(self, Self::FieldRead | Self::FieldWrite)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryFact {
    pub local: usize,
    /// Byte displacement from the indicated pointer, or from its table for
    /// TableCall. Stack facts begin at the exact base of the verified local.
    pub offset: u32,
    pub kind: AccessKind,
    /// Width of one operation. Taking an address has no access width, so
    /// StackAddress records the storage extent of the named symbol.
    pub bytes: u32,
    /// An actual engine operation address. Never a synthetic source link.
    pub pc: u64,
}

/// One candidate must have an observed base, at least two widths and two
/// original PCs. Reject overlaps, unions, repeated-offset width conflicts,
/// sparse outliers and ordinary uniform arrays. Input is ordered by offset.
pub(crate) fn plausible_layout(facts: &[RecoveryFact]) -> bool {
    let mut fields = facts.iter().filter(|f| f.kind.field());
    let Some(first) = fields.next() else {
        return false;
    };
    if first.offset != 0 || !matches!(first.bytes, 1 | 2 | 4 | 8 | 16) {
        return false;
    }
    let mut previous = first;
    let mut distinct_width = false;
    let mut distinct_pc = false;
    for f in fields {
        if !matches!(f.bytes, 1 | 2 | 4 | 8 | 16)
            || f.offset > MAX_FIELD_END - f.bytes
            || if f.offset == previous.offset {
                f.bytes != previous.bytes
            } else {
                f.offset < previous.offset + previous.bytes
            }
        {
            return false;
        }
        distinct_width |= f.bytes != first.bytes;
        distinct_pc |= f.pc != first.pc;
        previous = f;
    }
    distinct_width && distinct_pc
}

impl SemanticInfo {
    /// Suggest a role for one exact local in a validated render. Never
    /// supersede a manual name, signature parameter, or debug prototype.
    pub fn suggested_name(
        &self,
        index: usize,
        renames: &[super::LocalRename],
    ) -> Option<&'static str> {
        use AccessKind::*;
        let local = self.locals.get(index)?;
        if local.signature_parameter.is_some()
            || self.prototype_source == super::PrototypeSource::DebugInfo
            || renames.iter().any(|r| r.identity == local.identity)
        {
            return None;
        }
        let start = self.recovery.partition_point(|f| f.local < index);
        let facts = &self.recovery[start..];
        let facts = &facts[..facts.partition_point(|f| f.local == index)];
        let has = |kind| facts.iter().any(|f| f.kind == kind);
        let fields = has(FieldRead) || has(FieldWrite);
        let name = match (fields, has(TableCall), has(StackAddress)) {
            (true, false, false) if plausible_layout(facts) => {
                if has(FieldWrite) {
                    "updated_record"
                } else {
                    "input_record"
                }
            }
            (false, true, false) => "dispatch_receiver",
            (false, false, true) if has(StackUse) && has(StackDefinition) => "addressed_local",
            _ => return None,
        };
        (!self.locals.iter().any(|v| v.name == name)
            && !renames
                .iter()
                .any(|r| r.identity.function == local.identity.function && r.name == name))
        .then_some(name)
    }

    pub(super) fn validate_recovery(
        &self,
        executable: &ExecutableRanges,
        architecture: Option<&str>,
    ) -> Result<(), String> {
        use AccessKind::*;
        if self.recovery.is_empty() {
            return Ok(());
        }
        let abi = architecture
            .map(|name| {
                crate::architecture::properties(name)
                    .ok_or("Unknown architecture for recovered accesses")
            })
            .transpose()?;
        let alignment = abi.map_or(1, |(_, alignment)| alignment);
        if self.recovery.len() > MAX_RECOVERY_FACTS
            || !self.recovery.windows(2).all(|pair| {
                let [a, b] = [pair[0], pair[1]];
                (a.local, a.offset, a.kind) < (b.local, b.offset, b.kind)
            })
        {
            return Err("Excessive, unordered or duplicate recovery facts".into());
        }
        for facts in self.recovery.chunk_by(|a, b| a.local == b.local) {
            let local = self
                .locals
                .get(facts[0].local)
                .ok_or("Unknown recovery local")?;
            let id = &local.identity;
            if facts.iter().any(|f| f.kind.field() || f.kind == TableCall)
                && (local.signature_parameter.is_some()
                    || !matches!(id.size, 4 | 8)
                    || abi.is_some_and(|(width, _)| u64::from(id.size) != width))
            {
                return Err("Invalid inferred pointer storage".into());
            }
            if facts.iter().any(|f| f.kind.field()) && !plausible_layout(facts) {
                return Err("Inconsistent candidate field layout".into());
            }
            for fact in facts {
                if !fact.pc.is_multiple_of(alignment)
                    || !executable.contains_span(fact.pc, alignment)
                    || !match fact.kind {
                        StackUse | StackDefinition => {
                            id.storage == LocalStorage::Stack
                                && fact.offset == 0
                                && (1..=id.size).contains(&fact.bytes)
                        }
                        StackAddress => {
                            id.storage == LocalStorage::Stack
                                && fact.offset == 0
                                && fact.bytes == id.size
                        }
                        TableCall => {
                            fact.bytes == id.size
                                && fact.offset.is_multiple_of(id.size)
                                && fact.offset / id.size < crate::class_tables::MAX_PER_TABLE as u32
                        }
                        FieldRead | FieldWrite => true,
                    }
                {
                    return Err("Invalid recovered access location or storage".into());
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use AccessKind::*;

    fn field(offset: u32, bytes: u32, pc: u64) -> RecoveryFact {
        RecoveryFact {
            local: 0,
            offset,
            bytes,
            kind: FieldRead,
            pc,
        }
    }

    #[test]
    fn mixed_layout_requires_distinct_sites_without_conflict() {
        let first = field(0, 4, 0x1000);
        let second = field(8, 8, 0x100a);
        assert!(plausible_layout(&[first, second]));
        assert!(plausible_layout(&[
            first,
            RecoveryFact {
                kind: FieldWrite,
                ..first
            },
            second
        ]));
        for bad in [
            vec![first],
            vec![second, field(16, 4, 0x100c)],
            vec![first, field(4, 4, 0x1004), field(8, 4, 0x1008)],
            vec![first, field(4, 8, 0x1000)],
            vec![first, field(2, 8, 0x100a)],
            vec![first, field(0, 8, 0x100a), second],
            vec![first, field(u32::MAX, 8, 0x100a)],
            vec![first, field(8, 0, 0x100a)],
        ] {
            assert!(!plausible_layout(&bad), "{bad:?}");
        }
    }
}
