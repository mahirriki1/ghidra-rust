//! A small, read-only PDB 7 consumer. Only an explicitly selected regular
//! file is considered. No DIA, symbol servers, embedded paths or type servers.
mod msf;
mod symbols;
mod types;

use super::{
    DebugFormat, DebugIndex, DebugStatus, DebugSummary, Prototype, companion,
    recovery::graph::Graph,
};
use crate::model::BinaryInfo;
use msf::Msf;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::Path, sync::Arc};
use symbols::Procedure;
use types::Types;

const MAX_NAME: usize = crate::model::MAX_FUNCTION_NAME_BYTES;
pub(super) const MAX_PROCEDURES: usize = 8192;
pub(super) const MAX_SYMBOL_BYTES: usize = 2 * 1024 * 1024;
const MAX_DBI_BYTES: usize = 16 * 1024 * 1024;
const INFO: u16 = 1;
const TPI: u16 = 2;
const DBI: u16 = 3;

pub(super) struct Pdb {
    types: Option<Types>,
    procedures: BTreeMap<u64, Procedure>,
}

impl Pdb {
    pub(super) fn valid_type_index(index: u32) -> bool {
        types::valid_type_index(index)
    }

    pub(super) fn open(
        binary: &Arc<[u8]>,
        info: &BinaryInfo,
        path: &Path,
    ) -> Result<DebugIndex, &'static str> {
        // Report the first failed check without reproducing any untrusted
        // path, symbol name or other arbitrary bytes from either file.
        let codeview = crate::pe::codeview(binary, &info.sections)
            .ok_or("The PE image has no unambiguous RSDS CodeView record.")?;
        let (bytes, file) = companion::snapshot(path)
            .ok_or("The selected PDB could not be read as a bounded local file.")?;
        let msf = Msf::parse(&bytes).ok_or("Invalid or unsupported MSF 7 PDB directory.")?;
        let header = msf
            .prefix(INFO, 28)
            .ok_or("Missing or truncated PDB information stream.")?;
        if !matches!(u32_at(&header, 0), Some(20000404 | 20091201 | 20140508)) {
            return Err("Unsupported PDB information stream version.");
        }
        if header[12..28] != codeview.guid {
            return Err("The PDB GUID does not match the PE CodeView GUID.");
        }
        if u32_at(&header, 8) != Some(codeview.age) {
            return Err("The PDB age does not match the PE CodeView age.");
        }
        let dbi = match msf.size(DBI) {
            None | Some(0) => None,
            Some(_) => {
                let header = msf
                    .prefix(DBI, 64)
                    .ok_or("Truncated PDB debug information stream.")?;
                if u32_at(&header, 0) != Some(u32::MAX) {
                    return Err("Unsupported PDB debug information stream signature.");
                }
                if u32_at(&header, 8) != Some(codeview.age) {
                    return Err("The PDB debug stream age does not match the PE CodeView age.");
                }
                if u16_at(&header, 58) != Some(codeview.machine) {
                    return Err("The PDB machine type does not match the PE architecture.");
                }
                msf.stream(DBI, MAX_DBI_BYTES)
            }
        };
        let mut guid = codeview.guid;
        // CodeView and PDB use the same mixed-endian bytes. Convert to
        // canonical GUID field order only for the displayed provenance.
        guid[..4].reverse();
        guid[4..6].reverse();
        guid[6..8].reverse();
        let source = companion::DebugSource {
            path: path.to_string_lossy().into_owned(),
            uuid: guid.iter().map(|b| format!("{b:02x}")).collect(),
            pdb_age: Some(codeview.age),
            sha256: format!("{:x}", Sha256::digest(&bytes)),
            identity: crate::model::FileIdentity::from_file(&file),
        };
        source
            .validate()
            .map_err(|_| "Invalid PDB source identity.")?;
        let abi = crate::project::type_abi(info).map_err(|_| "Unsupported PE type ABI.")?;
        let types = msf
            .stream(TPI, types::MAX_TPI_BYTES)
            .and_then(|data| Types::parse(data, abi));
        let mut partial = types.as_ref().is_none_or(|t| !t.complete());
        let procedures = dbi
            .as_deref()
            .and_then(|data| symbols::parse(data, &msf, binary, info, &mut partial));
        partial |= procedures.is_none();
        let mut procedures = procedures.unwrap_or_default();
        let embedded = DebugIndex::build(binary, info);
        // Aliases are independent of prototype selection. A preferred
        // embedded prototype must not hide the local companion's name.
        let names = procedures
            .iter()
            .map(|(&entry, p)| super::DebugName {
                entry,
                name: p.name.clone(),
            })
            .collect();
        procedures.retain(|entry, _| !embedded.entries.contains_key(entry));
        let available = crate::model::MAX_FUNCTIONS.saturating_sub(embedded.entries.len());
        while procedures.len() > available {
            procedures.pop_last();
            partial = true;
        }
        if embedded
            .summary
            .as_ref()
            .is_some_and(|s| s.status != DebugStatus::Applied)
        {
            partial = true;
        }
        let pdb = Self { types, procedures };
        let functions = embedded.summary.as_ref().map_or(0, |s| s.functions)
            + pdb
                .procedures
                .values()
                .filter(|p| pdb.has_prototype(p))
                .count();
        let summary = DebugSummary {
            state: source.pdb_state().ok_or("Missing PDB identity.")?,
            format: DebugFormat::Pdb,
            status: if partial {
                DebugStatus::Partial
            } else {
                DebugStatus::Applied
            },
            functions,
            source: Some(source),
            names,
        };
        Ok(DebugIndex {
            summary: Some(summary),
            pdb: Some(pdb),
            companion_file: Some(file),
            embedded: Some(Box::new(embedded)),
            code_sections: info.sections.clone(),
            ..Default::default()
        })
    }

    fn has_prototype(&self, proc: &Procedure) -> bool {
        self.types
            .as_ref()
            .is_some_and(|t| t.procedure(proc.ty).is_some())
    }

    pub(super) fn indexed(&self, entry: u64) -> bool {
        self.procedures
            .get(&entry)
            .is_some_and(|p| self.has_prototype(p))
    }

    pub(super) fn prototype(&self, entry: u64) -> Option<Prototype> {
        self.types.as_ref()?.prototype(self.procedures.get(&entry)?)
    }

    pub(super) fn collect(&self, graph: &mut Graph) -> Result<(), String> {
        self.types
            .as_ref()
            .ok_or("This PDB has no supported type stream")?
            .collect(graph)
    }
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}
fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

/// A cursor never escapes its own length-prefixed record.
#[derive(Clone, Copy)]
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (front, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(front)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        u16_at(self.take(2)?, 0)
    }
    fn u32(&mut self) -> Option<u32> {
        u32_at(self.take(4)?, 0)
    }
    fn cstr(&mut self, limit: usize) -> Option<&'a [u8]> {
        let n = self.0.iter().take(limit + 1).position(|&b| b == 0)?;
        Some(&self.take(n + 1)?[..n])
    }
    fn name(&mut self) -> Option<&'a str> {
        let name = std::str::from_utf8(self.cstr(MAX_NAME)?).ok()?;
        (!name.contains(char::is_control)).then_some(name)
    }
    fn number(&mut self) -> Option<i128> {
        Some(match self.u16()? {
            v @ 0..=0x7fff => i128::from(v),
            0x8000 => i128::from(self.u8()? as i8),
            0x8001 => i128::from(self.u16()? as i16),
            0x8002 => i128::from(self.u16()?),
            0x8003 => i128::from(self.u32()? as i32),
            0x8004 => i128::from(self.u32()?),
            0x8009 => i128::from(i64::from_le_bytes(self.take(8)?.try_into().ok()?)),
            0x800a => i128::from(u64::from_le_bytes(self.take(8)?.try_into().ok()?)),
            _ => return None,
        })
    }
    fn size(&mut self) -> Option<u32> {
        self.number()?.try_into().ok()
    }
    fn padding(&mut self) -> Option<()> {
        if let Some(&n) = self.0.first().filter(|&&b| b >= 0xf0) {
            let count = n - 0xf0;
            if !(1..=3).contains(&count) {
                return None;
            }
            for i in (1..=count).rev() {
                if self.u8()? != 0xf0 + i {
                    return None;
                }
            }
        }
        Some(())
    }
}
