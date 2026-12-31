//! PE imports are filled by the loader, even where section permissions
//! say read-only. A delay slot may initially contain the address of a
//! local helper. Neither that address nor a missing name proves a target.
use super::{Headers, MAX_IMPORTS, u32_at};

/// A missing or partial import map disables read-only PE evidence only.
/// The engine's normal symbol registration remains independent.
#[derive(Default)]
pub(crate) struct ImportWrites(Option<Vec<(u64, u64)>>);

impl ImportWrites {
    pub(super) fn from_headers(headers: &Headers<'_>) -> Self {
        Self(writes(headers))
    }

    /// Consume disjoint mapped sections in address order. Keep boundaries
    /// between adjacent sections so every accepted span has one owner.
    pub(crate) fn exclude(&self, mapped: &[(u64, u64)]) -> Vec<(u64, u64)> {
        let Some(writes) = &self.0 else {
            return Vec::new();
        };
        let mut result = Vec::with_capacity(mapped.len());
        let mut next = 0;
        for &(mut start, end) in mapped {
            while let Some(&(lo, hi)) = writes.get(next) {
                if lo >= end {
                    break;
                }
                if lo > start {
                    result.push((start, lo));
                }
                start = start.max(hi);
                if hi >= end {
                    break;
                }
                next += 1;
            }
            if start < end {
                result.push((start, end));
            }
        }
        result
    }
}

fn writes(headers: &Headers<'_>) -> Option<Vec<(u64, u64)>> {
    let image = &headers.image;
    let width = if headers.is64 { 8 } else { 4 };
    let mut excluded = Vec::new();
    let mut reserve = |rva, len: u64| -> Option<()> {
        if rva == 0 {
            return None;
        }
        let start = image.address(rva)?;
        excluded.push((start, start.checked_add(len)?));
        Some(())
    };
    let directory = |index: usize| -> Option<Option<(u32, u32)>> {
        if index >= headers.count {
            return Some(None);
        }
        let at = headers.directory_start + index * 8;
        match (u32_at(headers.header, at)?, u32_at(headers.header, at + 4)?) {
            (0, 0) => Some(None),
            (0, _) | (_, 0) => None,
            pair => Some(Some(pair)),
        }
    };
    if let Some((rva, size)) = directory(12)? {
        reserve(rva, u64::from(size))?;
    }
    let slots_at = |rva, limit: usize| {
        let region = image.region(rva, width)?;
        let available = usize::try_from(region.end - u64::from(rva)).ok()?;
        let bytes = image.data(rva, available.min((limit + 1) * width))?;
        bytes
            .chunks_exact(width)
            .position(|v| v.iter().all(|&b| b == 0))
    };
    let mut left = MAX_IMPORTS;
    for (index, stride, iat_field, lookup_field) in [(1, 20, 16, 0), (13, 32, 12, 16)] {
        let Some((rva, size)) = directory(index)? else {
            continue;
        };
        let mut descriptors = image.directory(rva, size)?.chunks_exact(stride);
        loop {
            let record = descriptors.next()?;
            if record.iter().all(|&b| b == 0) {
                break;
            }
            left = left.checked_sub(1)?;
            let iat = u32_at(record, iat_field)?;
            let mut lookup = u32_at(record, lookup_field)?;
            if index == 13 {
                if u32_at(record, 0)? != 1 || lookup == 0 {
                    return None;
                }
                let handle = u32_at(record, 8)?;
                if handle != 0 {
                    reserve(handle, width as u64)?;
                }
            } else if lookup == 0 {
                lookup = iat;
            }
            // Bound the whole lookup table once. A bad import name cannot
            // unmask a slot, and overlaps between directories are harmless.
            let slots = slots_at(lookup, left)?;
            left = left.checked_sub(slots)?;
            let len = ((slots + 1) * width) as u64;
            reserve(iat, len)?;
            if index == 13 {
                // An old delay helper may also appear in the bound or
                // unload copy. No table may outgrow its lookup evidence.
                for table in [iat, u32_at(record, 20)?, u32_at(record, 24)?] {
                    if table != 0 {
                        if slots_at(table, slots)? != slots {
                            return None;
                        }
                        if table != iat {
                            reserve(table, len)?;
                        }
                    }
                }
            }
        }
    }
    excluded.sort_unstable();
    Some(excluded)
}

#[cfg(test)]
mod tests {
    use crate::pe::{
        parse,
        tests::{file, fixture, put32},
    };

    #[test]
    fn loader_slots_cannot_supply_call_targets_even_if_they_look_like_local_code() {
        for is64 in [true, false] {
            let (mut bytes, sections) = fixture(is64);
            let base = sections[0].address - 0x1000;
            let dirs = 0x98 + if is64 { 112 } else { 96 };
            let width = if is64 { 8 } else { 4 };
            // One conventional import has an unreadable name. The aggregate
            // IAT directory also covers extra space and a delay-load thunk
            // initially names a helper in the program's real code section.
            put32(&mut bytes, file(0x2380), 0x3000);
            put32(&mut bytes, dirs + 12 * 8, 0x23a0);
            put32(&mut bytes, dirs + 12 * 8 + 4, 0x20);
            put32(&mut bytes, dirs + 13 * 8, 0x2400);
            put32(&mut bytes, dirs + 13 * 8 + 4, 64);
            for (offset, value) in [(0, 1), (4, 0x23c0), (8, 0x24e0), (12, 0x2480), (16, 0x2460)] {
                put32(&mut bytes, file(0x2400) + offset, value);
            }
            put32(&mut bytes, file(0x2460), 0x23d0);
            let local = (base + 0x1040).to_le_bytes();
            for rva in [0x23a0, 0x2480] {
                bytes[file(rva)..file(rva) + width].copy_from_slice(&local[..width]);
            }
            let filter = |bytes: &[u8]| {
                let pe = parse(bytes, &sections).unwrap().unwrap();
                assert!(pe.functions.contains_key(&(base + 0x1040)));
                assert!(!pe.imports.contains_key(&(base + 0x23a0)));
                assert!(!pe.imports.contains_key(&(base + 0x2480)));
                pe.import_writes.exclude(&[(base + 0x2000, base + 0x2600)])
            };
            let width = width as u64;
            assert_eq!(
                filter(&bytes),
                [
                    (base + 0x2000, base + 0x23a0),
                    (base + 0x23c0, base + 0x2480),
                    (base + 0x2480 + 2 * width, base + 0x24e0),
                    (base + 0x24e0 + width, base + 0x2600)
                ]
            );
            // No aggregate IAT directory. Descriptor evidence still masks
            // both the unnamed import and the adjacent ordinal.
            put32(&mut bytes, dirs + 12 * 8, 0);
            put32(&mut bytes, dirs + 12 * 8 + 4, 0);
            assert_eq!(filter(&bytes)[1].0, base + 0x23a0 + 3 * width);
            // A delay address table longer than its lookup table is ambiguous.
            let extra = file(0x2480) + width as usize;
            bytes[extra] = 1;
            assert!(filter(&bytes).is_empty());
            bytes[extra] = 0;
            // A missing terminator or old VA-form delay descriptor prevents
            // using the rest of the section as read-only evidence.
            put32(&mut bytes, dirs + 13 * 8 + 4, 32);
            assert!(filter(&bytes).is_empty());
            put32(&mut bytes, dirs + 13 * 8 + 4, 64);
            put32(&mut bytes, file(0x2400), 0);
            assert!(filter(&bytes).is_empty());
        }
    }
}
