//! Retain the exact bytes hashed by metadata parsing. Sparse images serve
//! range reads directly. Parsers that need a contiguous slice share one
//! temporary expansion for the current request. Never reread the input.
use std::borrow::Cow;
use std::ops::{Deref, Range};
use std::sync::{Arc, OnceLock};

const BLOCK: usize = 16 * 1024;
const MIN_SPARSE: usize = 1024 * 1024;
static ZERO: [u8; super::MAX_BYTES] = [0; super::MAX_BYTES];

pub(super) fn all_zero(bytes: &[u8]) -> bool {
    bytes
        .chunks(BLOCK)
        .all(|block| block == &ZERO[..block.len()])
}

pub(super) enum Image {
    Direct(Arc<[u8]>),
    Sparse {
        length: usize,
        blocks: Vec<usize>,
        payload: Vec<u8>,
        expanded: OnceLock<Box<[u8]>>,
    },
}

/// A validated file span. A wholly absent run of blocks contains exactly
/// this many zeros, including any requested lookahead at a page boundary.
pub(crate) enum Chunk<'a> {
    Data(Cow<'a, [u8]>),
    Zeroes(usize),
}

impl Image {
    #[cfg(test)]
    pub(super) fn capture(bytes: &[u8]) -> Self {
        Self::capture_if(bytes, || true)
    }

    pub(super) fn capture_if(bytes: &[u8], can_compact: impl FnOnce() -> bool) -> Self {
        if bytes.len() < MIN_SPARSE {
            return Self::Direct(Arc::from(bytes));
        }
        // Bound both temporary storage and reconstruction cost. Stop
        // examining dense images as soon as the threshold is exceeded.
        let mut blocks = Vec::new();
        let mut retained = 0;
        for (i, chunk) in bytes.chunks(BLOCK).enumerate() {
            if all_zero(chunk) {
                continue;
            }
            retained += chunk.len();
            if retained > bytes.len() / 4 {
                return Self::Direct(Arc::from(bytes));
            }
            blocks.push(i);
        }
        if !can_compact() {
            return Self::Direct(Arc::from(bytes));
        }
        let mut payload = Vec::with_capacity(retained);
        for &block in &blocks {
            let start = block * BLOCK;
            payload.extend_from_slice(&bytes[start..(start + BLOCK).min(bytes.len())]);
        }
        Self::Sparse {
            length: bytes.len(),
            blocks,
            payload,
            expanded: OnceLock::new(),
        }
    }

    #[cfg(any(test, feature = "performance"))]
    pub(super) fn payload_bytes(&self) -> usize {
        match self {
            Self::Direct(bytes) => bytes.len(),
            Self::Sparse {
                payload, expanded, ..
            } => payload.len() + expanded.get().map_or(0, |bytes| bytes.len()),
        }
    }

    pub(super) fn len(&self) -> usize {
        match self {
            Self::Direct(bytes) => bytes.len(),
            Self::Sparse { length, .. } => *length,
        }
    }

    pub(super) fn release(&mut self) {
        if let Self::Sparse { expanded, .. } = self {
            expanded.take();
        }
    }

    pub(super) fn range(&self, range: Range<usize>) -> Option<Cow<'_, [u8]>> {
        Some(match self.chunk(range)? {
            Chunk::Data(data) => data,
            Chunk::Zeroes(n) if n <= ZERO.len() => Cow::Borrowed(&ZERO[..n]),
            Chunk::Zeroes(n) => Cow::Owned(vec![0; n]),
        })
    }

    pub(super) fn chunk(&self, range: Range<usize>) -> Option<Chunk<'_>> {
        if range.start > range.end || range.end > self.len() {
            return None;
        }
        match self {
            Self::Direct(bytes) => Some(Chunk::Data(Cow::Borrowed(&bytes[range]))),
            Self::Sparse {
                blocks,
                payload,
                expanded,
                ..
            } => {
                if let Some(bytes) = expanded.get() {
                    return Some(Chunk::Data(Cow::Borrowed(&bytes[range])));
                }
                let first = blocks.partition_point(|&b| b < range.start / BLOCK);
                let last = blocks.partition_point(|&b| b < range.end.div_ceil(BLOCK));
                if first == last {
                    return Some(Chunk::Zeroes(range.len()));
                }
                if last - first == range.end.div_ceil(BLOCK) - range.start / BLOCK {
                    let offset = first * BLOCK + range.start % BLOCK;
                    return Some(Chunk::Data(Cow::Borrowed(
                        &payload[offset..offset + range.len()],
                    )));
                }
                let mut bytes = vec![0; range.len()];
                for (index, &block) in blocks[first..last].iter().enumerate() {
                    let start = (block * BLOCK).max(range.start);
                    let end = ((block + 1) * BLOCK).min(range.end);
                    let source = (first + index) * BLOCK + start % BLOCK;
                    bytes[start - range.start..end - range.start]
                        .copy_from_slice(&payload[source..source + end - start]);
                }
                Some(Chunk::Data(Cow::Owned(bytes)))
            }
        }
    }
}

impl Deref for Image {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Direct(bytes) => bytes,
            Self::Sparse {
                length,
                blocks,
                payload,
                expanded,
            } => expanded.get_or_init(|| {
                let rebuilding = crate::performance::span("snapshot_expand");
                let mut bytes = vec![0; *length].into_boxed_slice();
                for (&block, chunk) in blocks.iter().zip(payload.chunks(BLOCK)) {
                    let start = block * BLOCK;
                    bytes[start..start + chunk.len()].copy_from_slice(chunk);
                }
                rebuilding.finish(*length as u64);
                bytes
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_snapshot_survives_source_changes_and_a_partial_last_block() {
        let mut bytes = vec![0; MIN_SPARSE + 67];
        for offset in [0, BLOCK - 1, BLOCK, BLOCK * 39 + 9, MIN_SPARSE + 66] {
            bytes[offset] = 0xa5;
        }
        let expected = bytes.clone();
        let mut staged = Image::capture(&bytes);
        assert!(staged.payload_bytes() <= bytes.len() / 4);
        bytes.fill(0x55);
        for phase in 0..3 {
            if phase == 1 {
                assert_eq!(&*staged, expected);
            } else {
                staged.release();
            }
            for start in (0..=expected.len()).step_by(2377).chain([
                BLOCK - 1,
                BLOCK,
                MIN_SPARSE,
                expected.len(),
            ]) {
                for size in [0, 1, 65, BLOCK, 4 * BLOCK, 6 * BLOCK + 7] {
                    let range = start..(start + size).min(expected.len());
                    assert_eq!(
                        staged.range(range.clone()).unwrap().as_ref(),
                        &expected[range]
                    );
                }
            }
            assert!(staged.range(0..expected.len() + 1).is_none());
        }
    }

    #[test]
    fn dense_small_and_all_zero_snapshots_are_exact() {
        for bytes in [
            vec![],
            vec![11; 721],
            vec![0; MIN_SPARSE],
            vec![42; MIN_SPARSE + 5],
        ] {
            let staged = Image::capture(&bytes);
            assert_eq!(staged.range(0..bytes.len()).unwrap().as_ref(), bytes);
            assert_eq!(&*staged, bytes);
        }
    }
}
