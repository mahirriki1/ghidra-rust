//! Read-only MSF 7.00 directory and stream access. The selected file is
//! already a bounded immutable snapshot. Never open a stream's named files.
use super::{Reader, u32_at};
use std::collections::BTreeSet;

const SIGNATURE: &[u8] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";
const MAX_DIRECTORY_BYTES: usize = 4 * 1024 * 1024;
const MAX_STREAMS: usize = 65_535;

struct Stream {
    size: usize,
    pages: Vec<u32>,
}

pub(super) struct Msf<'a> {
    bytes: &'a [u8],
    block: usize,
    streams: Vec<Option<Stream>>,
}

impl<'a> Msf<'a> {
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        if !bytes.starts_with(SIGNATURE) || bytes.len() as u64 > crate::resources::COMPANION_BYTES {
            return None;
        }
        let block = u32_at(bytes, 32)? as usize;
        let count = u32_at(bytes, 40)? as usize;
        let size = u32_at(bytes, 44)? as usize;
        let map = u32_at(bytes, 52)?;
        if !matches!(block, 512 | 1024 | 2048 | 4096)
            || !matches!(u32_at(bytes, 36)?, 1 | 2)
            || block.checked_mul(count)? != bytes.len()
            || !(4..=MAX_DIRECTORY_BYTES).contains(&size)
            || !size.is_multiple_of(4)
        {
            return None;
        }
        let mut msf = Self {
            bytes,
            block,
            streams: Vec::new(),
        };
        let mut used = vec![false; count];
        let mut claim = |page: u32| -> Option<u32> {
            let i = page as usize;
            // The superblock and both periodic free-page maps cannot be data.
            if i == 0 || matches!(i % block, 1 | 2) || std::mem::replace(used.get_mut(i)?, true) {
                return None;
            }
            Some(page)
        };
        let mut map = Reader(msf.page(claim(map)?)?);
        let mut directory = Vec::with_capacity(size);
        for _ in 0..size.div_ceil(block) {
            let page = msf.page(claim(map.u32()?)?)?;
            directory.extend_from_slice(&page[..block.min(size - directory.len())]);
        }
        let mut dir = Reader(&directory);
        let n = dir.u32()? as usize;
        if !(2..=MAX_STREAMS).contains(&n) {
            return None;
        }
        let mut sizes = Reader(dir.take(n * 4)?);
        for _ in 0..n {
            let size = sizes.u32()?;
            if size == u32::MAX {
                msf.streams.push(None);
                continue;
            }
            let size = size as usize;
            if size > bytes.len() {
                return None;
            }
            let pages = (0..size.div_ceil(block))
                .map(|_| claim(dir.u32()?))
                .collect::<Option<Vec<_>>>()?;
            msf.streams.push(Some(Stream { size, pages }));
        }
        dir.0.is_empty().then_some(msf)
    }

    fn page(&self, page: u32) -> Option<&'a [u8]> {
        let offset = (page as usize).checked_mul(self.block)?;
        self.bytes.get(offset..offset.checked_add(self.block)?)
    }

    pub fn size(&self, index: u16) -> Option<usize> {
        Some(self.streams.get(usize::from(index))?.as_ref()?.size)
    }

    pub fn prefix(&self, index: u16, size: usize) -> Option<Vec<u8>> {
        let stream = self.streams.get(usize::from(index))?.as_ref()?;
        if size > stream.size {
            return None;
        }
        let mut data = Vec::with_capacity(size);
        for &page in stream.pages.iter().take(size.div_ceil(self.block)) {
            data.extend_from_slice(&self.page(page)?[..self.block.min(size - data.len())]);
        }
        Some(data)
    }

    pub fn stream(&self, index: u16, cap: usize) -> Option<Vec<u8>> {
        let size = self.size(index)?;
        (size <= cap).then(|| self.prefix(index, size))?
    }
}

/// Every module stream is charged once, even if a corrupt directory claims
/// thousands of modules share a single stream.
#[derive(Default)]
pub(super) struct Modules {
    visited: BTreeSet<u16>,
    bytes: usize,
}

impl Modules {
    pub fn read(&mut self, msf: &Msf<'_>, index: u16, size: usize) -> Option<Vec<u8>> {
        self.bytes = self.bytes.checked_add(size)?;
        if index < 5 || !self.visited.insert(index) || self.bytes > 32 * 1024 * 1024 {
            return None;
        }
        msf.prefix(index, size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BLOCK: usize = 512;
    const DIRECTORY: usize = 4 * BLOCK;

    fn put(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn fixture() -> Vec<u8> {
        // 0 = header, 1,2 = free maps, 3 = map, 4 = directory. One
        // two-page stream appears out of order, plus nil and empty streams.
        let mut data = vec![0; 8 * BLOCK];
        data[..SIGNATURE.len()].copy_from_slice(SIGNATURE);
        for (offset, value) in [
            (32, 512),
            (36, 1),
            (40, 8),
            (44, 32),
            (52, 3),
            (3 * BLOCK, 4),
        ] {
            put(&mut data, offset, value);
        }
        for (i, value) in [4, u32::MAX, 513, 0, 1, 7, 5, 6].into_iter().enumerate() {
            put(&mut data, DIRECTORY + i * 4, value);
        }
        data[5 * BLOCK] = 42;
        data[6 * BLOCK] = 55;
        data[7 * BLOCK..].fill(13);
        data
    }

    #[test]
    fn a_stream_can_use_discontiguous_pages_but_never_their_slack() {
        let bytes = fixture();
        let msf = Msf::parse(&bytes).unwrap();
        assert_eq!(msf.stream(0, 100), None);
        assert_eq!(msf.stream(1, 512), None);
        assert_eq!(msf.prefix(1, 514), None);
        let stream = msf.stream(1, 513).unwrap();
        assert_eq!(&stream[511..], [13, 42]);
        assert_eq!(msf.stream(2, 8), Some(Vec::new()));
        assert_eq!(msf.stream(3, 1), Some(vec![55]));
        assert_eq!(msf.stream(u16::MAX, 1), None);
    }

    #[test]
    fn reject_truncated_directories_and_reserved_or_reused_stream_blocks() {
        let bytes = fixture();
        for len in [0, 31, 40, 52, BLOCK, DIRECTORY, bytes.len() - 1] {
            assert!(Msf::parse(&bytes[..len]).is_none());
        }
        for (offset, value) in [
            (32, 127),
            (36, 0),
            (40, u32::MAX),
            (44, u32::MAX),
            (44, 28),
            (52, 0),
            (3 * BLOCK, 3),
            (DIRECTORY, u32::MAX),
            (DIRECTORY + 8, u32::MAX - 1),
        ] {
            let mut damaged = bytes.clone();
            put(&mut damaged, offset, value);
            assert!(Msf::parse(&damaged).is_none(), "{offset} = {value}");
        }
        for block in [0, 1, 2, 3, 4, 5, 6, 8, u32::MAX] {
            let mut damaged = bytes.clone();
            put(&mut damaged, DIRECTORY + 20, block);
            assert!(Msf::parse(&damaged).is_none(), "page {block}");
        }
    }
}
