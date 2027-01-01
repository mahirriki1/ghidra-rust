//! Bounded worker-only format inspection. A report cannot grant access to a
//! path, start a process, install a program or change saved analysis.
use crate::loader::Loader;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAX_SLICES: usize = 32;
pub mod managed;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    #[serde(deserialize_with = "crate::bounded::string::<_,64>")]
    pub sha256: String,
    pub file_len: u64,
    pub details: Details,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Details {
    Ordinary,
    Managed {
        inventory: managed::Managed,
    },
    Universal {
        wide: bool,
        #[serde(deserialize_with = "crate::bounded::vec::<_,_,MAX_SLICES>")]
        slices: Vec<Slice>,
    },
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Slice {
    pub cpu: u32,
    pub subtype: u32,
    pub offset: u64,
    pub size: u64,
    pub alignment: u32,
}

impl Slice {
    pub fn label(self) -> &'static str {
        use object::macho::*;
        match (self.cpu, self.subtype & !CPU_SUBTYPE_MASK) {
            (CPU_TYPE_X86_64, _) => "x86-64",
            (CPU_TYPE_X86, _) => "i386",
            (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL) => "arm64",
            (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_V8) => "arm64v8",
            (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E) => "arm64e",
            (CPU_TYPE_ARM64_32, _) => "arm64_32",
            (CPU_TYPE_ARM, _) => "ARM",
            (CPU_TYPE_POWERPC, _) => "PowerPC",
            (CPU_TYPE_POWERPC64, _) => "PowerPC64",
            _ => "Other CPU",
        }
    }

    pub(crate) fn range(self) -> std::ops::Range<usize> {
        self.offset as usize..(self.offset + self.size) as usize
    }
}

impl Report {
    pub fn slice(&self, index: usize) -> Result<Loader, String> {
        let Details::Universal { slices, .. } = &self.details else {
            return Err("Choose a universal Mach-O container for slice selection".into());
        };
        self.validate()?;
        if index >= slices.len() {
            return Err("Mach-O slice index is out of range".into());
        }
        Ok(Loader::MachSlice {
            index: index as u32,
            sha256: self.sha256.clone(),
        })
    }

    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.file_len > crate::analysis::MAX_IMAGE_BYTES
            || !crate::search::valid_digest(&self.sha256)
        {
            return Err("Invalid inspection identity".into());
        }
        match &self.details {
            Details::Ordinary => Ok(()),
            Details::Managed { inventory } => inventory.validate(self.file_len),
            Details::Universal { slices, wide } => check_slices(
                slices,
                self.file_len,
                8 + (if *wide { 32 } else { 20 }) * slices.len() as u64,
            ),
        }
    }
}

fn check_slices(slices: &[Slice], length: u64, header: u64) -> Result<(), String> {
    if slices.is_empty() || slices.len() > MAX_SLICES {
        return Err("Universal Mach-O requires 1 to 32 slices".into());
    }
    let mut ranges = Vec::with_capacity(slices.len());
    for slice in slices {
        let end = slice
            .offset
            .checked_add(slice.size)
            .filter(|n| *n <= length)
            .ok_or("Mach-O slice exceeds its container")?;
        if slice.offset < header
            || slice.size < 28
            || slice.alignment > 31
            || !slice.offset.is_multiple_of(1u64 << slice.alignment)
        {
            return Err("Invalid Mach-O slice alignment, header or size".into());
        }
        ranges.push((slice.offset, end));
    }
    ranges.sort_unstable();
    if ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return Err("Mach-O slices overlap".into());
    }
    Ok(())
}

pub(crate) fn universal(bytes: &[u8]) -> Result<Option<Vec<Slice>>, String> {
    use object::macho::*;
    let Some(magic) = bytes.get(..4) else {
        return Ok(None);
    };
    let (wide, little) = match u32::from_be_bytes(magic.try_into().unwrap()) {
        FAT_MAGIC => (false, false),
        FAT_MAGIC_64 => (true, false),
        FAT_CIGAM => (false, true),
        FAT_CIGAM_64 => (true, true),
        _ => return Ok(None),
    };
    let read = |word: &[u8]| {
        let b = word[..4].try_into().unwrap();
        if little {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        }
    };
    let count = read(bytes.get(4..8).ok_or("Truncated universal header")?) as usize;
    if !(1..=MAX_SLICES).contains(&count) {
        return Err("Universal Mach-O requires 1 to 32 slices".into());
    }
    let stride = if wide { 32 } else { 20 };
    let header = 8 + count * stride;
    let mut slices = Vec::with_capacity(count);
    for entry in bytes
        .get(8..header)
        .ok_or("Truncated Mach-O slice table")?
        .chunks_exact(stride)
    {
        let number = |at: usize| {
            if wide {
                let b = entry[at..at + 8].try_into().unwrap();
                if little {
                    u64::from_le_bytes(b)
                } else {
                    u64::from_be_bytes(b)
                }
            } else {
                u64::from(read(&entry[at..]))
            }
        };
        if wide && read(&entry[28..]) != 0 {
            return Err("Invalid reserved FAT64 field".into());
        }
        slices.push(Slice {
            cpu: read(entry),
            subtype: read(&entry[4..]),
            offset: number(8),
            size: number(if wide { 16 } else { 12 }),
            alignment: read(&entry[if wide { 24 } else { 16 }..]),
        });
    }
    check_slices(&slices, bytes.len() as u64, header as u64)?;
    for slice in &slices {
        let data = &bytes[slice.range()];
        let magic = u32::from_le_bytes(data[..4].try_into().unwrap());
        let le = match magic {
            MH_MAGIC | MH_MAGIC_64 => true,
            MH_CIGAM | MH_CIGAM_64 => false,
            _ => return Err("Universal entry does not contain a thin Mach-O header".into()),
        };
        if matches!(magic, MH_MAGIC_64 | MH_CIGAM_64) && data.len() < 32 {
            return Err("Truncated Mach-O 64 header".into());
        }
        let field = |at: usize| {
            let bytes = data[at..at + 4].try_into().unwrap();
            if le {
                u32::from_le_bytes(bytes)
            } else {
                u32::from_be_bytes(bytes)
            }
        };
        if field(4) != slice.cpu || field(8) != slice.subtype {
            return Err("Mach-O slice CPU or subtype does not match the container".into());
        }
    }
    Ok(Some(slices))
}

pub(crate) fn inspect(bytes: &[u8]) -> Result<Report, String> {
    let details = if let Some(inventory) = managed::inspect(bytes)? {
        Details::Managed { inventory }
    } else if let Some(slices) = universal(bytes)? {
        let wide = matches!(
            u32::from_be_bytes(bytes[..4].try_into().unwrap()),
            object::macho::FAT_MAGIC_64 | object::macho::FAT_CIGAM_64
        );
        Details::Universal { slices, wide }
    } else {
        Details::Ordinary
    };
    let report = Report {
        sha256: format!("{:x}", Sha256::digest(bytes)),
        file_len: bytes.len() as u64,
        details,
    };
    report.validate()?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FileIdentity, Response, WorkerResponse};

    #[test]
    fn maximum_universal_inventory_passes_preflight_and_round_trips() {
        for wide in [false, true] {
            let slices = (0..MAX_SLICES)
                .map(|i| Slice {
                    cpu: 7,
                    subtype: i as u32,
                    offset: 4096 * (1 + i as u64),
                    size: 128,
                    alignment: 12,
                })
                .collect();
            let reply = WorkerResponse {
                id: 1,
                response: Response::Inspected {
                    report: Box::new(Report {
                        sha256: "c".repeat(64),
                        file_len: (MAX_SLICES as u64 + 1) * 4096,
                        details: Details::Universal { slices, wide },
                    }),
                    identity: FileIdentity {
                        device: 1,
                        inode: 2,
                        inode_high: 0,
                    },
                },
            };
            let bytes = serde_json::to_vec(&reply).unwrap();
            crate::bounded::check_reply(&bytes).unwrap();
            let decoded: WorkerResponse = serde_json::from_slice(&bytes).unwrap();
            let Response::Inspected { mut report, .. } = decoded.response else {
                unreachable!()
            };
            assert!(report.slice(MAX_SLICES - 1).is_ok());
            assert!(report.slice(MAX_SLICES).is_err());
            let Details::Universal { slices, .. } = &mut report.details else {
                unreachable!()
            };
            slices[0].offset = 768;
            slices[0].alignment = 8;
            assert_eq!(report.validate().is_ok(), !wide);
        }
    }

    #[test]
    fn fat_headers_reject_invalid_counts_bounds_alignment_and_cpu_aliases() {
        let mut bytes = vec![0u8; 4096 + 32];
        for (i, word) in [
            object::macho::FAT_MAGIC,
            1,
            object::macho::CPU_TYPE_ARM64,
            0,
            4096,
            32,
            12,
        ]
        .iter()
        .enumerate()
        {
            bytes[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        }
        bytes[4096..4100].copy_from_slice(&object::macho::MH_MAGIC_64.to_le_bytes());
        bytes[4100..4104].copy_from_slice(&object::macho::CPU_TYPE_ARM64.to_le_bytes());
        assert_eq!(universal(&bytes).unwrap().unwrap().len(), 1);
        for (at, value) in [
            (4, 0u32),
            (4, 33),
            (8, 7),
            (12, 1),
            (16, 4095),
            (16, 0),
            (20, 33),
            (24, 32),
        ] {
            let mut altered = bytes.clone();
            altered[at..at + 4].copy_from_slice(&value.to_be_bytes());
            assert!(universal(&altered).is_err(), "{at} / {value}");
        }
        bytes.copy_within(8..28, 28);
        bytes[4..8].copy_from_slice(&2u32.to_be_bytes());
        assert!(universal(&bytes).unwrap_err().contains("overlap"));
    }
}
