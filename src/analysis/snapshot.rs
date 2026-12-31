//! Retain the exact bytes hashed by metadata parsing through the engine's
//! temporary builder/loader overlap. No second read or live file mapping.
use std::sync::Arc;

const BLOCK: usize = 16 * 1024;
const MIN_SPARSE: usize = 1024 * 1024;
static ZERO: [u8; BLOCK] = [0; BLOCK];

pub(super) fn all_zero(bytes: &[u8]) -> bool {
    bytes
        .chunks(BLOCK)
        .all(|block| block == &ZERO[..block.len()])
}

pub(super) enum Staged {
    Direct(Arc<[u8]>),
    Sparse {
        length: usize,
        blocks: Vec<usize>,
        payload: Vec<u8>,
    },
}

impl Staged {
    pub(super) fn capture(bytes: &[u8]) -> Self {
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
        let mut payload = Vec::with_capacity(retained);
        for &block in &blocks {
            let start = block * BLOCK;
            payload.extend_from_slice(&bytes[start..(start + BLOCK).min(bytes.len())]);
        }
        Self::Sparse {
            length: bytes.len(),
            blocks,
            payload,
        }
    }

    #[cfg(any(test, feature = "performance"))]
    pub(super) fn staged_bytes(&self) -> usize {
        match self {
            Self::Direct(bytes) => bytes.len(),
            Self::Sparse { payload, .. } => payload.len(),
        }
    }

    pub(super) fn finish(self) -> Arc<[u8]> {
        match self {
            Self::Direct(snapshot) => snapshot,
            Self::Sparse {
                length,
                blocks,
                payload,
            } => {
                // SAFETY: new_zeroed_slice initializes every byte to zero,
                // a valid u8. The only owner fills the retained blocks.
                let mut snapshot = unsafe { Arc::<[u8]>::new_zeroed_slice(length).assume_init() };
                let bytes = Arc::get_mut(&mut snapshot).expect("unique scan snapshot");
                for (block, chunk) in blocks.into_iter().zip(payload.chunks(BLOCK)) {
                    let start = block * BLOCK;
                    bytes[start..start + chunk.len()].copy_from_slice(chunk);
                }
                snapshot
            }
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
        let staged = Staged::capture(&bytes);
        assert!(staged.staged_bytes() <= bytes.len() / 4);
        bytes.fill(0x55);
        assert_eq!(&*staged.finish(), expected);
    }

    #[test]
    fn dense_small_and_all_zero_snapshots_are_exact() {
        for bytes in [
            vec![],
            vec![11; 721],
            vec![0; MIN_SPARSE],
            vec![42; MIN_SPARSE + 5],
        ] {
            let staged = Staged::capture(&bytes);
            assert_eq!(&*staged.finish(), bytes);
        }
    }
}
