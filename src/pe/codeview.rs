//! Parse the PE debug directory through the same non-overlapping, backed
//! mappings as imports and exports. A CodeView filename is never a path to open.
use super::{SectionInfo, headers, u32_at};

pub(crate) struct CodeView {
    pub guid: [u8; 16],
    pub age: u32,
    pub machine: u16,
}

pub(crate) fn codeview(bytes: &[u8], sections: &[SectionInfo]) -> Option<CodeView> {
    let headers = headers(bytes, sections).ok()??;
    let (rva, size) = headers.directory(object::pe::IMAGE_DIRECTORY_ENTRY_DEBUG)?;
    const ENTRY: usize = 28;
    if size as usize > ENTRY * 256 || !(size as usize).is_multiple_of(ENTRY) {
        return None;
    }
    let directory = headers.image.directory(rva, size)?;
    let mut found = None;
    for record in directory.as_chunks::<ENTRY>().0 {
        if u32_at(record, 12)? != object::pe::IMAGE_DEBUG_TYPE_CODEVIEW {
            continue;
        }
        let len = u32_at(record, 16)? as usize;
        let rva = u32_at(record, 20)?;
        let raw = u32_at(record, 24)? as usize;
        if found.is_some() || !(25..=24 + 4096).contains(&len) || raw == 0 {
            return None;
        }
        let cv = bytes.get(raw..raw.checked_add(len)?)?;
        if (rva != 0 && headers.image.data(rva, len)?.as_ptr() != cv.as_ptr())
            || cv.get(..4)? != b"RSDS"
            || !cv.get(24..)?.contains(&0)
        {
            return None;
        }
        let guid = cv.get(4..20)?.try_into().ok()?;
        let age = u32_at(cv, 20)?;
        if guid == [0; 16] || age == 0 {
            return None;
        }
        found = Some(CodeView {
            guid,
            age,
            machine: headers.machine,
        });
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe::tests::{file, fixture, put32};

    const DEBUG_RVA: usize = 0x2400;
    const DATA_RVA: usize = 0x2500;

    fn rsds(is64: bool) -> (Vec<u8>, Vec<SectionInfo>, usize) {
        let (mut bytes, sections) = fixture(is64);
        let debug = 0x98 + if is64 { 112 } else { 96 } + 6 * 8;
        put32(&mut bytes, debug, DEBUG_RVA as u32);
        put32(&mut bytes, debug + 4, 28);
        let entry = file(DEBUG_RVA);
        let data = file(DATA_RVA);
        let path = b"\\\\server\\untrusted\\x.pdb\0";
        for (offset, value) in [
            (12, 2),
            (16, 24 + path.len() as u32),
            (20, DATA_RVA as u32),
            (24, data as u32),
        ] {
            put32(&mut bytes, entry + offset, value);
        }
        bytes[data..data + 4].copy_from_slice(b"RSDS");
        bytes[data + 4..data + 20].copy_from_slice(b"0123456789abcdef");
        put32(&mut bytes, data + 20, 7);
        bytes[data + 24..data + 24 + path.len()].copy_from_slice(path);
        (bytes, sections, debug)
    }

    #[test]
    fn pe32_and_pe32_plus_use_the_raw_guid_and_age_even_for_a_network_hint() {
        for is64 in [true, false] {
            let (mut bytes, sections, _) = rsds(is64);
            for data_rva in [DATA_RVA as u32, 0] {
                put32(&mut bytes, file(DEBUG_RVA) + 20, data_rva);
                let cv = codeview(&bytes, &sections).unwrap();
                assert_eq!(cv.guid, *b"0123456789abcdef");
                assert_eq!(cv.age, 7);
                assert_eq!(cv.machine, if is64 { 0x8664 } else { 0x14c });
            }
        }
    }

    #[test]
    fn malformed_codeview_and_conflicting_directory_records_fail_closed() {
        let (bytes, sections, debug) = rsds(true);
        let entry = file(DEBUG_RVA);
        let data = file(DATA_RVA);
        for (offset, value) in [
            (debug, 0x25ff),
            (debug + 4, 29),
            (debug + 4, 28 * 257),
            (entry + 16, 24),
            (entry + 16, 26), // The hinted name has no terminator in this extent.
            (entry + 16, u32::MAX),
            (entry + 20, (DATA_RVA + 1) as u32),
            (entry + 24, 0),
            (entry + 24, u32::MAX),
            (data, u32::from_le_bytes(*b"NB10")),
            (data + 20, 0),
        ] {
            let mut damaged = bytes.clone();
            put32(&mut damaged, offset, value);
            assert!(
                codeview(&damaged, &sections).is_none(),
                "{offset:#x} {value}"
            );
        }
        let mut zero = bytes.clone();
        zero[data + 4..data + 20].fill(0);
        assert!(codeview(&zero, &sections).is_none());

        let mut duplicate = bytes;
        put32(&mut duplicate, debug + 4, 56);
        duplicate.copy_within(entry..entry + 28, entry + 28);
        assert!(codeview(&duplicate, &sections).is_none());
        put32(&mut duplicate, entry + 28 + 12, 16); // Unrelated debug entry.
        assert!(codeview(&duplicate, &sections).is_some());
    }
}
