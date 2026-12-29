//! Bounded, read-only debug snapshots. Only Mach-O supports automatic lookup.
use object::Object;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::Read,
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
/// Pure path construction; directory traversal and file reads happen in the worker.
pub fn automatic(binary: &Path) -> Option<PathBuf> {
    let mut bundle = binary.as_os_str().to_os_string();
    bundle.push(".dSYM");
    Some(
        PathBuf::from(bundle)
            .join("Contents/Resources/DWARF")
            .join(binary.file_name()?),
    )
}
pub(super) fn read(
    binary: &[u8],
    path: &Path,
) -> Option<(Arc<[u8]>, DebugSource, Arc<std::fs::File>)> {
    let image = object::File::parse(binary).ok()?;
    if image.format() != object::BinaryFormat::MachO {
        return None;
    }
    let uuid = image.mach_uuid().ok()??;
    if uuid == [0; 16] {
        return None;
    }
    let architecture = image.architecture();
    let subtype = u32::from_le_bytes(binary.get(8..12)?.try_into().ok()?);
    match (architecture, subtype) {
        (object::Architecture::Aarch64, object::macho::CPU_SUBTYPE_ARM64_ALL)
        | (object::Architecture::X86_64, object::macho::CPU_SUBTYPE_X86_64_ALL) => (),
        _ => return None,
    }
    let (bytes, file) = snapshot(path)?;
    let hash = format!("{:x}", Sha256::digest(&bytes));
    let selected = select(&bytes, architecture, subtype)?;
    let debug = object::File::parse(selected).ok()?;
    if debug.format() != object::BinaryFormat::MachO
        || debug.architecture() != architecture
        || selected.get(8..12)? != subtype.to_le_bytes()
        || crate::architecture::Target::for_image(&debug).is_err()
        || debug.mach_uuid().ok()? != Some(uuid)
    {
        return None;
    }
    let source = DebugSource {
        path: path.to_string_lossy().into_owned(),
        uuid: uuid.iter().map(|b| format!("{b:02x}")).collect(),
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
        || file.metadata().ok()?.len() > crate::analysis::MAX_IMAGE_BYTES
    {
        return None;
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(crate::analysis::MAX_IMAGE_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > crate::analysis::MAX_IMAGE_BYTES {
        return None;
    }
    Some((bytes, Arc::new(file)))
}

fn select(bytes: &[u8], architecture: object::Architecture, subtype: u32) -> Option<&[u8]> {
    use object::read::macho::{FatArch, MachOFatFile32, MachOFatFile64};
    fn arch<'a, T: FatArch>(
        arches: &[T],
        bytes: &'a [u8],
        architecture: object::Architecture,
        subtype: u32,
    ) -> Option<&'a [u8]> {
        if arches.len() > 64 {
            return None;
        }
        let mut matches = arches
            .iter()
            .filter(|a| a.architecture() == architecture && a.cpusubtype() == subtype);
        let slice = matches.next()?.data(bytes).ok()?;
        if matches.next().is_some() {
            return None;
        }
        Some(slice)
    }
    match object::FileKind::parse(bytes).ok()? {
        object::FileKind::MachOFat32 => arch(
            MachOFatFile32::parse(bytes).ok()?.arches(),
            bytes,
            architecture,
            subtype,
        ),
        object::FileKind::MachOFat64 => arch(
            MachOFatFile64::parse(bytes).ok()?.arches(),
            bytes,
            architecture,
            subtype,
        ),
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
            "debug-pdb-v1:{:x}",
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
            || (self.pdb_age.is_some() && self.uuid.bytes().all(|b| b == b'0'))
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
        file.set_len(crate::analysis::MAX_IMAGE_BYTES + 1).unwrap();
        assert!(read(&image(1), &path).is_none());
    }
}
