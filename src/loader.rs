//! Explicit image interpretations. Configuration contains values only, never
//! paths or untrusted bytes. File inspection always belongs to the worker.
use crate::architecture::{self, Target};
use crate::model::{ArmMode, BinaryInfo, SectionInfo};
use serde::{Deserialize, Serialize};

pub const MAX_REGIONS: usize = 64;
const MAX_NAME: usize = 64;
pub const MAX_MAP_TEXT: usize = 16 * 1024;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Loader {
    #[default]
    Automatic,
    MachSlice {
        index: u32,
        #[serde(deserialize_with = "crate::bounded::string::<_,64>")]
        sha256: String,
    },
    Raw {
        #[serde(deserialize_with = "crate::bounded::string::<_, 48>")]
        architecture: String,
        entry: u64,
        #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_REGIONS>")]
        regions: Vec<Region>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Code,
    Arm,
    Thumb,
    Data,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Region {
    #[serde(deserialize_with = "crate::bounded::string::<_, MAX_NAME>")]
    pub name: String,
    pub kind: Kind,
    pub address: u64,
    pub file_offset: u64,
    pub file_size: u64,
    pub size: u64,
}

pub const RAW_TARGETS: &[&str] = &[
    "x86", "x86-64", "arm", "armhf", "aarch64", "rv32d", "rv64d", "mipsel", "mips", "ppc64le",
    "ppc",
];

fn number(text: &str) -> Result<u64, String> {
    let text = text.trim();
    let (digits, base) = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .map_or((text, 10), |s| (s, 16));
    u64::from_str_radix(digits, base)
        .map_err(|_| "Use unsigned decimal or 0x-prefixed addresses and sizes".into())
}

impl Loader {
    pub fn automatic(&self) -> bool {
        matches!(self, Self::Automatic)
    }

    /// Each line is "kind name file-offset address file-size [memory-size]".
    pub fn raw(architecture: &str, entry: &str, map: &str) -> Result<Self, String> {
        if architecture.len() > 48 || entry.len() > 32 || map.len() > MAX_MAP_TEXT {
            return Err("Firmware configuration exceeds its text limit".into());
        }
        let mut regions = Vec::new();
        for (index, line) in map.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            if regions.len() >= MAX_REGIONS {
                return Err(format!("Use at most {MAX_REGIONS} firmware regions"));
            }
            let mut fields = line.split_whitespace();
            let missing = || {
                format!(
                    "Region {} needs kind, name, file offset, address and file size",
                    index + 1
                )
            };
            let kind = match fields.next() {
                Some("code") => Kind::Code,
                Some("arm") => Kind::Arm,
                Some("thumb") => Kind::Thumb,
                Some("data") => Kind::Data,
                _ => {
                    return Err(format!(
                        "Region {} needs code, arm, thumb or data",
                        index + 1
                    ));
                }
            };
            let name = fields.next().ok_or_else(missing)?.to_owned();
            let file_offset = number(fields.next().ok_or_else(missing)?)?;
            let address = number(fields.next().ok_or_else(missing)?)?;
            let file_size = number(fields.next().ok_or_else(missing)?)?;
            let size = fields.next().map(number).transpose()?.unwrap_or(file_size);
            if fields.next().is_some() {
                return Err(format!("Extra fields on region {}", index + 1));
            }
            regions.push(Region {
                kind,
                name,
                file_offset,
                address,
                file_size,
                size,
            });
        }
        let loader = Self::Raw {
            architecture: architecture.into(),
            entry: number(entry)?,
            regions,
        };
        loader.raw_layout(crate::analysis::MAX_IMAGE_BYTES)?;
        Ok(loader)
    }

    pub(crate) fn raw_layout(
        &self,
        file_len: u64,
    ) -> Result<(Target, u64, Vec<SectionInfo>), String> {
        let Self::Raw {
            architecture,
            entry,
            regions,
        } = self
        else {
            return Err("Expected a firmware memory map".into());
        };
        let target = Target::raw(architecture)?;
        if regions.is_empty() || regions.len() > MAX_REGIONS {
            return Err(format!("Specify 1 to {MAX_REGIONS} firmware regions"));
        }
        let mut sections = Vec::with_capacity(regions.len());
        let mut previous = 0;
        let mut backed = 0u64;
        for region in regions {
            let mode = match region.kind {
                Kind::Arm => Some(ArmMode::Arm),
                Kind::Thumb => Some(ArmMode::Thumb),
                _ => None,
            };
            let executable = region.kind != Kind::Data;
            if executable && mode.is_some() != architecture::is_arm(target.name) {
                return Err("Use arm or thumb for ARM32 code, code for other processors and data for non-code".into());
            }
            if region.name.is_empty()
                || region.name.len() > MAX_NAME
                || region
                    .name
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(
                    "Region names must contain 1 to 64 bytes without whitespace or controls".into(),
                );
            }
            if region.address < previous || region.size == 0 {
                return Err(
                    "Regions must be nonempty, ordered by address and non-overlapping".into(),
                );
            }
            let end = architecture::section_end(target.name, region.address, region.size)?;
            if (target.pointer_bytes == 4 && end > 1 << 32)
                || region.file_size > region.size
                || region
                    .file_offset
                    .checked_add(region.file_size)
                    .is_none_or(|v| v > file_len)
            {
                return Err(format!(
                    "Region {} exceeds the file or address space",
                    region.name
                ));
            }
            backed = backed
                .checked_add(region.file_size)
                .filter(|&n| n <= crate::analysis::MAX_IMAGE_BYTES)
                .ok_or("Firmware aliases exceed the mapped byte limit")?;
            let alignment = mode.map_or(target.instruction_alignment, ArmMode::alignment);
            if executable
                && (!region.address.is_multiple_of(alignment)
                    || region.file_size < alignment
                    || region.file_size != region.size
                    || !region.file_size.is_multiple_of(alignment))
            {
                return Err(format!(
                    "Code region {} needs aligned, fully file-backed bytes",
                    region.name
                ));
            }
            previous = end;
            sections.push(SectionInfo {
                name: region.name.clone(),
                address: region.address,
                size: region.size,
                file_offset: region.file_offset,
                file_size: region.file_size,
                executable,
                arm_mode: mode,
            });
        }
        if !crate::call_analysis::code_address_in_sections(&sections, target.name, *entry) {
            return Err("The firmware entry must be an aligned, file-backed code address. Specify Thumb mode separately from the address.".into());
        }
        Ok((target, *entry, sections))
    }

    pub(crate) fn validate(&self, info: &BinaryInfo) -> Result<(), String> {
        match self {
            Self::Automatic if info.format == "Raw" => {
                Err("Raw image is missing its memory map".into())
            }
            Self::Automatic => Ok(()),
            Self::MachSlice { index, sha256 } => {
                if info.format != "Mach-O"
                    || *index as usize >= crate::inspection::MAX_SLICES
                    || !crate::search::valid_digest(sha256)
                    || *sha256 != info.sha256
                {
                    return Err("Invalid Mach-O slice identity".into());
                }
                Ok(())
            }
            Self::Raw { .. } => {
                let (target, entry, sections) = self.raw_layout(info.file_len)?;
                if info.format != "Raw"
                    || info.architecture != target.name
                    || info.entry != entry
                    || info.sections != sections
                {
                    return Err("Firmware metadata differs from the requested memory map".into());
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn raw_maps_reject_wrap_overlap_mode_conflicts_and_unbacked_entries() {
        for (target, entry, map) in [
            ("x86", "0", "code flash 0 0xffffffff 2"),
            ("x86-64", "0", "code flash 0 0 8\ndata a 0 7 2"),
            ("x86-64", "0", "code flash 0xffffffffffffffff 0 2"),
            ("arm", "1", "thumb flash 0 0 8"),
            ("arm", "2", "arm flash 0 0 8"),
            ("arm", "0", "code flash 0 0 8"),
            ("aarch64", "0", "thumb flash 0 0 8"),
            ("x86", "0", "code flash 0 0 0 16"),
            ("x86", "4", "code flash 0 0 4\ndata ram 0 4 0 1024"),
            ("x86", "0", "code flash 0 0 8 16"),
            ("x86", "0", "code flash 0 0 4\ndata mem 0 0xfffffff0 0 32"),
        ] {
            assert!(Loader::raw(target, entry, map).is_err(), "{map}");
        }
        let loader = Loader::raw(
            "arm",
            "0x1000",
            "thumb rom 0 0x1000 8\ndata ram 8 0x20000000 0 4096",
        )
        .unwrap();
        assert!(loader.raw_layout(7).is_err());
        assert!(loader.raw_layout(8).is_ok());
    }
}
