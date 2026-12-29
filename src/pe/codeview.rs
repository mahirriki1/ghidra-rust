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
    for record in directory.chunks_exact(ENTRY) {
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
