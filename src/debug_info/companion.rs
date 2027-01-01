//! Bounded, read-only debug snapshots. Only Mach-O supports automatic lookup.
use object::{LittleEndian, macho, read::macho::MachHeader};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::Read,
    mem::size_of_val,
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebugSource {
    #[serde(deserialize_with = "crate::bounded::string::<_, 4096>")]
    pub path: String,
    #[serde(deserialize_with = "crate::bounded::string::<_, 32>")]
    pub uuid: String,
    /// PDB GUIDs use canonical field byte order in `uuid`. Absent for dSYMs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pdb_age: Option<u32>,
    #[serde(deserialize_with = "crate::bounded::string::<_, 64>")]
    pub sha256: String,
    #[serde(default)]
    pub identity: Option<crate::model::FileIdentity>,
}

/// Pure path construction. The host validates the file and retains its
/// identity off the GUI thread. Only the worker parses the contents.
pub fn automatic(binary: &Path) -> Option<PathBuf> {
    let mut bundle = binary.as_os_str().to_os_string();
    bundle.push(".dSYM");
    Some(
        PathBuf::from(bundle)
            .join("Contents/Resources/DWARF")
            .join(binary.file_name()?),
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Identity {
    cpu: u32,
    subtype: u32,
    uuid: [u8; 16],
}

fn cpu_subtype(cpu: u32, subtype: u32) -> u32 {
    // ld64.lld marks linked x86-64 images LIB64. A companion can omit
    // this capability while describing the same baseline processor.
    if cpu == macho::CPU_TYPE_X86_64 {
        subtype & !macho::CPU_SUBTYPE_LIB64
    } else {
        subtype
    }
}

/// Scan every command. Looking up only the first UUID could accept a
/// duplicate or overlook a malformed command following a matching UUID.
fn identity(bytes: &[u8]) -> Option<Identity> {
    let header = macho::MachHeader64::<LittleEndian>::parse(bytes, 0).ok()?;
    let order = header.endian().ok()?;
    let cpu = header.cputype(order);
    let subtype = cpu_subtype(cpu, header.cpusubtype(order));
    let mut remaining = header.sizeofcmds(order);
    if !matches!(
        (cpu, subtype),
        (macho::CPU_TYPE_ARM64, macho::CPU_SUBTYPE_ARM64_ALL)
            | (macho::CPU_TYPE_X86_64, macho::CPU_SUBTYPE_X86_64_ALL)
    ) || header.ncmds(order) > 16_384
        || remaining > 4 * 1024 * 1024
    {
        return None;
    }
    let mut found = None;
    for command in header.load_commands(order, bytes, 0).ok()? {
        let command = command.ok()?;
        let size = command.cmdsize();
        if !size.is_multiple_of(8) {
            return None;
        }
        remaining = remaining.checked_sub(size)?;
        if let Some(value) = command.uuid().ok()? {
            if size as usize != size_of_val(value) || found.is_some() || value.uuid == [0; 16] {
                return None;
            }
            found = Some(value.uuid);
        }
    }
    if remaining != 0 {
        return None;
    }
    Some(Identity {
        cpu,
        subtype,
        uuid: found?,
    })
}

pub(super) fn read(
    binary: &[u8],
    path: &Path,
) -> Option<(Arc<[u8]>, DebugSource, Arc<std::fs::File>)> {
    let expected = identity(binary)?;
    let (bytes, file) = snapshot(path)?;
    let hash = format!("{:x}", Sha256::digest(&bytes));
    let selected = select(&bytes, expected)?;
    if identity(selected)? != expected {
        return None;
    }
    crate::architecture::Target::for_image(&object::File::parse(selected).ok()?).ok()?;
    let source = DebugSource {
        path: path.to_string_lossy().into_owned(),
        uuid: expected.uuid.iter().map(|b| format!("{b:02x}")).collect(),
        pdb_age: None,
        sha256: hash,
        identity: crate::model::FileIdentity::from_file(&file),
    };
    source.validate().ok()?;
    Some((Arc::from(selected), source, file))
}

pub(super) fn snapshot(path: &Path) -> Option<(Vec<u8>, Arc<std::fs::File>)> {
    let prepared = super::companion_path::prepare(path).ok()?;
    let mut file = prepared.file.try_clone().ok()?;
    if !file.metadata().ok()?.is_file()
        || file.metadata().ok()?.len() > crate::resources::COMPANION_BYTES
    {
        return None;
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(crate::resources::COMPANION_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > crate::resources::COMPANION_BYTES {
        return None;
    }
    Some((bytes, Arc::new(file)))
}

fn select(bytes: &[u8], expected: Identity) -> Option<&[u8]> {
    use object::read::macho::{FatArch, MachOFatFile32, MachOFatFile64};
    fn arch<'a, T: FatArch>(arches: &[T], bytes: &'a [u8], expected: Identity) -> Option<&'a [u8]> {
        if arches.len() > 64 {
            return None;
        }
        let first = (size_of::<macho::FatHeader>() + size_of_val(arches)) as u64;
        let mut ranges = Vec::with_capacity(arches.len());
        let mut found = None;
        for arch in arches {
            let (start, size) = arch.file_range();
            let end = start.checked_add(size)?;
            if size == 0
                || start < first
                || end > bytes.len() as u64
                || !start.is_multiple_of(1u64.checked_shl(arch.align())?)
            {
                return None;
            }
            ranges.push((start, end));
            if arch.cputype() == expected.cpu
                && cpu_subtype(expected.cpu, arch.cpusubtype()) == expected.subtype
            {
                if found.is_some() {
                    return None;
                }
                found = Some(arch.data(bytes).ok()?);
            }
        }
        ranges.sort_unstable();
        if ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
            return None;
        }
        found
    }
    match object::FileKind::parse(bytes).ok()? {
        object::FileKind::MachOFat32 => {
            arch(MachOFatFile32::parse(bytes).ok()?.arches(), bytes, expected)
        }
        object::FileKind::MachOFat64 => {
            arch(MachOFatFile64::parse(bytes).ok()?.arches(), bytes, expected)
        }
        object::FileKind::MachO64 => Some(bytes),
        _ => None,
    }
}
impl DebugSource {
    /// A PDB can be replaced independently of its PE. Bind cached analysis
    /// to all three identity components and the active prototype rules.
    pub(crate) fn pdb_state(&self) -> Option<String> {
        let age = self.pdb_age?;
        Some(format!(
            "debug-pdb-v3:{:x}",
            Sha256::digest(format!(
                "{}:{}:{age}:{}",
                super::DEBUG_FINGERPRINT,
                self.uuid,
                self.sha256
            ))
        ))
    }

    pub(crate) fn description(&self) -> String {
        let id = match self.pdb_age {
            Some(age) => format!("GUID {} · age {age}", self.uuid),
            None => format!("UUID {}", self.uuid),
        };
        format!("{}\n{id}\nSHA-256 {}", self.path, self.sha256)
    }

    pub fn format(&self) -> super::DebugFormat {
        if self.pdb_age.is_some() {
            super::DebugFormat::Pdb
        } else {
            super::DebugFormat::Dwarf
        }
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.path.is_empty()
            || self.path.contains('\0')
            || self.pdb_age == Some(0)
            || self.uuid.bytes().all(|b| b == b'0')
            || self.path.len() > 4096
            || self.uuid.len() != 32
            || self.sha256.len() != 64
            || !self
                .uuid
                .bytes()
                .chain(self.sha256.bytes())
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err("Invalid debug companion provenance".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn thin(cpu: u32, subtype: u32, uuid: u8) -> Vec<u8> {
        let mut bytes = Vec::new();
        for word in [
            macho::MH_MAGIC_64,
            cpu,
            subtype,
            macho::MH_DSYM,
            1,
            24,
            0,
            0,
            macho::LC_UUID,
            24,
        ] {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        bytes.extend_from_slice(&[uuid; 16]);
        bytes
    }

    #[test]
    fn only_x64_lib64_is_an_optional_capability() {
        let cpu = macho::CPU_TYPE_X86_64;
        let all = macho::CPU_SUBTYPE_X86_64_ALL;
        let lib64 = macho::CPU_SUBTYPE_LIB64;
        let plain = identity(&thin(cpu, all, 9)).unwrap();
        assert!(identity(&thin(cpu, all | lib64, 9)) == Some(plain));
        for unsupported in [8, 8 | lib64, all | 0x40000000] {
            assert!(identity(&thin(cpu, unsupported, 9)).is_none());
        }
        assert!(identity(&thin(macho::CPU_TYPE_ARM64, lib64, 9)).is_none());
    }

    #[test]
    fn require_one_complete_uuid_and_no_unaccounted_load_commands() {
        let original = thin(macho::CPU_TYPE_X86_64, macho::CPU_SUBTYPE_X86_64_ALL, 9);
        assert_eq!(identity(&original).unwrap().uuid, [9; 16]);
        let mut two = original.clone();
        two[16..20].copy_from_slice(&2u32.to_le_bytes());
        two[20..24].copy_from_slice(&48u32.to_le_bytes());
        two.extend_from_slice(&original[32..]);
        for duplicate in [9, 10] {
            two[64..].fill(duplicate);
            assert!(identity(&two).is_none());
        }
        // Even a non-UUID command after the first must be well formed.
        two[56..60].copy_from_slice(&macho::LC_SYMTAB.to_le_bytes());
        two[60..64].copy_from_slice(&32u32.to_le_bytes());
        assert!(identity(&two).is_none());
        for (at, value) in [(16, 16_385u32), (20, 32), (36, 32), (8, 8)] {
            let mut damaged = original.clone();
            damaged[at..at + 4].copy_from_slice(&value.to_le_bytes());
            damaged.extend_from_slice(&[0; 8]);
            assert!(identity(&damaged).is_none());
        }
        let mut zero = original;
        zero[40..].fill(0);
        assert!(identity(&zero).is_none());
    }

    #[test]
    fn universal_companions_need_one_unambiguous_disjoint_matching_slice() {
        let arm = thin(macho::CPU_TYPE_ARM64, macho::CPU_SUBTYPE_ARM64_ALL, 1);
        let intel = thin(macho::CPU_TYPE_X86_64, macho::CPU_SUBTYPE_X86_64_ALL, 2);
        let expected = identity(&intel).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("universal");
        for wide in [false, true] {
            let make = |offset: u32, duplicate: bool, align: u32| {
                let magic = if wide {
                    macho::FAT_MAGIC_64
                } else {
                    macho::FAT_MAGIC
                };
                let mut data = Vec::new();
                data.extend_from_slice(&magic.to_be_bytes());
                data.extend_from_slice(&2u32.to_be_bytes());
                for (id, start) in [
                    (
                        if duplicate {
                            expected
                        } else {
                            identity(&arm).unwrap()
                        },
                        offset,
                    ),
                    (expected, 256u32),
                ] {
                    for word in [id.cpu, id.subtype] {
                        data.extend_from_slice(&word.to_be_bytes());
                    }
                    for word in [start, intel.len() as u32] {
                        if wide {
                            data.extend_from_slice(&0u32.to_be_bytes());
                        }
                        data.extend_from_slice(&word.to_be_bytes());
                    }
                    data.extend_from_slice(&align.to_be_bytes());
                    if wide {
                        data.extend_from_slice(&0u32.to_be_bytes());
                    }
                }
                data.resize(128, 0);
                data.extend_from_slice(&arm);
                data.resize(256, 0);
                data.extend_from_slice(&intel);
                data
            };
            let data = make(128, false, 7);
            std::fs::write(&path, &data).unwrap();
            let (snapshot, source, file) = read(&intel, &path).unwrap();
            assert_eq!(&*snapshot, intel.as_slice());
            assert_eq!(source.sha256, format!("{:x}", Sha256::digest(&data)));
            drop(file);
            for bad in [
                make(128, true, 7),
                make(240, false, 4),
                make(16, false, 4),
                make(127, false, 7),
                make(128, false, 64),
                make(u32::MAX, false, 0),
            ] {
                assert!(select(&bad, expected).is_none());
            }
        }
    }

    fn image(uuid: u8) -> Vec<u8> {
        let (mut bytes, _) = crate::architecture::fixtures::macho();
        let commands = u32::from_le_bytes(bytes[16..20].try_into().unwrap());
        let size = u32::from_le_bytes(bytes[20..24].try_into().unwrap());
        let at = 32 + size as usize;
        bytes[at..at + 4].copy_from_slice(&0x1bu32.to_le_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&24u32.to_le_bytes());
        bytes[at + 8..at + 24].fill(uuid);
        bytes[16..20].copy_from_slice(&(commands + 1).to_le_bytes());
        bytes[20..24].copy_from_slice(&(size + 24).to_le_bytes());
        bytes
    }
    #[test]
    fn companion_requires_exact_uuid_and_slice_and_records_independent_hash() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("debug");
        let binary = image(1);
        std::fs::write(&path, image(2)).unwrap();
        assert!(read(&binary, &path).is_none());
        std::fs::write(&path, &binary).unwrap();
        let (snapshot, source, file) = read(&binary, &path).unwrap();
        assert_eq!(&*snapshot, binary.as_slice());
        assert_eq!(source.sha256, format!("{:x}", Sha256::digest(&binary)));
        assert_eq!(source.uuid, "01".repeat(16));
        // The retained handle denies writers on Windows; release it before
        // replacing the companion.
        drop(file);
        let mut wrong = binary.clone();
        wrong[8..12].copy_from_slice(&2u32.to_le_bytes());
        std::fs::write(&path, wrong).unwrap();
        assert!(read(&binary, &path).is_none());
        std::fs::write(&path, [0; 17]).unwrap();
        assert!(read(&binary, &path).is_none());
    }
    #[test]
    fn missing_uuid_and_oversized_companions_are_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("debug");
        std::fs::write(&path, image(1)).unwrap();
        assert!(read(&crate::architecture::fixtures::macho().0, &path).is_none());
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(crate::resources::COMPANION_BYTES + 1).unwrap();
        assert!(read(&image(1), &path).is_none());
    }
}
