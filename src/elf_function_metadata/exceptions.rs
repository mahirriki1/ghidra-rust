//! Local landing pads from the GCC/Clang language-specific data area (LSDA).
//! No unwinding, personality execution, type resolution or action traversal.
use super::{Frames, Reader, elf64, unwind_data};
use crate::model::{BinaryInfo, MAX_GRAPH_INSTRUCTIONS};
use object::{Object, ObjectSection};
use std::collections::BTreeMap;

#[derive(Debug)]
struct Site {
    start: u64,
    end: u64,
    pad: u64,
}

/// An empty list still records the personality, which vetoes no-return
/// inference and cross-block propagation even on an unsupported LSDA.
#[derive(Default, Debug)]
pub(crate) struct Exceptions(BTreeMap<u64, Vec<Site>>);

impl Exceptions {
    pub(crate) fn parse(
        bytes: &[u8],
        info: &BinaryInfo,
        frames: &Frames,
        mut budget: usize,
    ) -> Self {
        let mut result = Self(
            frames
                .personalities
                .keys()
                .map(|&pc| (pc, Vec::new()))
                .collect(),
        );
        if result.0.is_empty() {
            return result;
        }
        let Some(file) = elf64(bytes) else {
            return result;
        };
        let mut tables = file
            .sections()
            .filter(|s| s.name_bytes() == Ok(b".gcc_except_table"));
        let Some(section) = tables.next().filter(|_| tables.next().is_none()) else {
            return result;
        };
        let Some(data) = unwind_data(bytes, info, &section) else {
            return result;
        };
        // Bound each LSDA by the next pointer. Shared records can have
        // ambiguous bases and must never multiply work across frames.
        let mut offsets = BTreeMap::new();
        for (&entry, &address) in &frames.personalities {
            let Some(offset) = address
                .and_then(|address| address.checked_sub(section.address()))
                .and_then(|offset| usize::try_from(offset).ok())
                .filter(|&offset| offset < data.len())
            else {
                continue;
            };
            offsets
                .entry(offset)
                .and_modify(|owner| *owner = None)
                .or_insert(Some(entry));
        }
        let mut limit = data.len();
        for (offset, owner) in offsets.into_iter().rev() {
            let lsda = &data[offset..limit];
            limit = offset;
            if budget == 0 {
                break;
            }
            if let Some(entry) = owner
                && let Some(sites) = read_sites(lsda, entry, frames.ranges[&entry], &mut budget)
            {
                result.0.insert(entry, sites);
            }
        }
        result
    }

    pub(crate) fn has_personality(&self, entry: u64) -> bool {
        self.0.contains_key(&entry)
    }

    pub(crate) fn annotate_decompilation(
        &self,
        entry: u64,
        semantics: &mut crate::semantic::SemanticInfo,
    ) {
        if self.has_personality(entry)
            && semantics.warnings.len() < crate::semantic::MAX_FUNCTION_RENAMES
        {
            semantics.warnings.push(
                "Pseudocode may omit exception handlers. Check Function Graph for local landing pads marked E.".into()
            );
        }
    }

    /// The entire decoded call must be in exactly one protected interval.
    pub(crate) fn landing_pad(&self, entry: u64, pc: u64, next: u64) -> Option<u64> {
        let sites = self.0.get(&entry)?;
        let index = sites.partition_point(|s| s.start <= pc).checked_sub(1)?;
        let site = &sites[index];
        (pc < next && next <= site.end && !(pc..next).contains(&site.pad)).then_some(site.pad)
    }
}

fn read_sites(bytes: &[u8], entry: u64, end: u64, budget: &mut usize) -> Option<Vec<Site>> {
    let mut r = Reader { bytes, pos: 0 };
    // Omitted LPStart means offsets are relative to the enclosing frame.
    if r.byte()? != 0xff {
        return None;
    }
    let limit = match r.byte()? {
        0xff => bytes.len(),
        0x9b | 0x03 => {
            let offset = usize::try_from(r.uleb()?).ok()?;
            r.pos
                .checked_add(offset)
                .filter(|&end| end <= bytes.len())?
        }
        _ => return None,
    };
    // DW_EH_PE_uleb128, udata2 and udata4. Only frame-relative
    // unsigned offsets. Length and action retain their ULEB encoding.
    let encoding = r.byte()?;
    if !matches!(encoding, 1..=3) {
        return None;
    }
    let field = |r: &mut Reader<'_>| match encoding {
        1 => r.uleb(),
        2 => Some(u64::from(u16::from_le_bytes([r.byte()?, r.byte()?]))),
        _ => r.u32().map(u64::from),
    };
    let length = usize::try_from(r.uleb()?).ok()?;
    let table_end = r.pos.checked_add(length).filter(|&n| n <= limit)?;
    r.bytes = bytes.get(..table_end)?;
    let mut previous_end = entry;
    let mut sites = Vec::new();
    while r.pos < table_end {
        *budget = budget.checked_sub(1)?;
        let start = entry.checked_add(field(&mut r)?)?;
        let high = start.checked_add(field(&mut r)?)?;
        let landing = field(&mut r)?;
        let action = r.uleb()?;
        if start < previous_end
            || high <= start
            || high > end
            || action > (limit - table_end) as u64
            || (landing == 0 && action != 0)
        {
            return None;
        }
        previous_end = high;
        if landing != 0 {
            let pad = entry.checked_add(landing)?;
            if pad >= end || sites.len() == MAX_GRAPH_INSTRUCTIONS {
                return None;
            }
            sites.push(Site {
                start,
                end: high,
                pad,
            });
        }
    }
    Some(sites)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn call_must_be_wholly_protected_in_the_owning_frame() {
        // Two rows. Only the first has a cleanup landing pad.
        let bytes = [0xff, 0xff, 1, 8, 4, 5, 12, 0, 9, 5, 0, 0];
        let mut budget = 2;
        let sites = read_sites(&bytes, 0x1000, 0x1020, &mut budget).unwrap();
        assert_eq!(budget, 0);
        let index = Exceptions(BTreeMap::from([(0x1000, sites)]));
        assert_eq!(index.landing_pad(0x1000, 0x1004, 0x1009), Some(0x100c));
        assert_eq!(index.landing_pad(0x1000, 0x1003, 0x1008), None);
        assert_eq!(index.landing_pad(0x1000, 0x1005, 0x100a), None);
        assert_eq!(index.landing_pad(0x1000, 0x1009, 0x100e), None);
        assert_eq!(index.landing_pad(0x1001, 0x1004, 0x1009), None);
        assert!(read_sites(&bytes, 0x1000, 0x1020, &mut 1).is_none());
        assert!(read_sites(&bytes, u64::MAX - 5, u64::MAX, &mut 2).is_none());
    }

    #[test]
    fn fixed_width_cleanup_offsets_preserve_uleb_actions() {
        for (encoding, width) in [(2, 2), (3, 4)] {
            let mut bytes = vec![0xff, 0xff, encoding, (width * 3 + 1) as u8];
            for offset in [256u32, 5, 300] {
                bytes.extend_from_slice(&offset.to_le_bytes()[..width]);
            }
            bytes.push(0);
            let sites = read_sites(&bytes, 0x1000, 0x1200, &mut 1).unwrap();
            let index = Exceptions(BTreeMap::from([(0x1000, sites)]));
            assert_eq!(index.landing_pad(0x1000, 0x1100, 0x1105), Some(0x112c));
            assert!(read_sites(&bytes, 0x1000, 0x112c, &mut 1).is_none());
            bytes[3] -= 1;
            assert!(read_sites(&bytes, 0x1000, 0x1200, &mut 1).is_none());
        }
    }

    #[test]
    fn malformed_or_overlapping_rows_discard_the_whole_table() {
        let bytes = [0xff, 0x9b, 11, 1, 8, 4, 5, 12, 1, 9, 5, 0, 0, 0];
        assert!(read_sites(&bytes, 0, 20, &mut 2).is_some());
        for (i, value) in [
            (0, 0),
            (1, 8),
            (2, 12),
            (2, 9),
            (3, 2),
            (4, 7),
            (4, 9),
            (5, 0xff),
            (6, 0),
            (7, 20),
            (8, 2),
            (9, 8),
            (10, 12),
            (12, 1),
        ] {
            let mut bad = bytes;
            bad[i] = value;
            assert!(read_sites(&bad, 0, 20, &mut 2).is_none(), "{i}/{value}");
        }
        for n in 0..bytes.len() {
            assert!(read_sites(&bytes[..n], 0, 20, &mut 2).is_none());
        }
    }
}
