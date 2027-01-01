use super::*;

// Independent limits for scanning words and following expensive locator
// chains, including invalid chains and aliases of one valid structure.
const MAX_PREFIX_WORDS: usize = 2 * 1024 * 1024;
const MAX_LOCATORS: usize = 16_384;
const MAX_BASES: u32 = 64;

impl LoadedProgram {
    pub(super) fn msvc_tables(&self) -> ClassReport {
        let mut report = ClassReport::empty(TableAbi::Msvc);
        let width = self.target.pointer_bytes as u64;
        let mut words = MAX_PREFIX_WORDS;
        let mut locators = MAX_LOCATORS;
        let mut classes = BTreeMap::new();
        for &(start, end) in &self.native.read_only {
            let Some(start) = start.checked_next_multiple_of(width).filter(|&a| a < end) else {
                continue;
            };
            let Some(bytes) = self.data_bytes(start, end - start) else {
                continue;
            };
            for (index, raw) in bytes.chunks_exact(width as usize).enumerate() {
                if words == 0
                    || report.tables.len() == MAX_TABLES
                    || report.methods.len() == MAX_METHODS
                {
                    report.truncated = true;
                    return report;
                }
                words -= 1;
                let Some(locator) = pointer(raw, width) else {
                    continue;
                };
                if !locator.is_multiple_of(4) || !self.native.read_only(locator, 20) {
                    continue;
                }
                let prefix = start + (index as u64 * width);
                let address = prefix + width; // a complete chunk inside [start, end)
                if self.pe_imports.contains_key(&prefix)
                    || address.checked_add(width).is_none_or(|next| next > end)
                    || !self.read_only_pointer(address).is_some_and(|target| {
                        crate::call_analysis::code_address(&self.info, target)
                    })
                {
                    continue;
                }
                if locators == 0 {
                    report.truncated = true;
                    return report;
                }
                locators -= 1;
                let Some((name, subobject_offset, link)) = self.complete_object_locator(locator)
                else {
                    continue;
                };
                let table = VirtualTable {
                    address,
                    rtti: locator,
                    name,
                    base_table: None,
                    subobject_offset,
                    end: 0,
                };
                let previous = report.tables.len();
                self.candidate_slots(&mut report, table, MAX_PER_TABLE + 1);
                if previous < report.tables.len()
                    && let Some(link) = link
                {
                    classes.insert(previous, link);
                }
            }
        }
        link_roots(&mut report, classes);
        report
    }

    /// Corroborate a complete-object locator through the class hierarchy,
    /// base-class array and the self entry's type descriptor. x86 uses VAs,
    /// x64 uses image-relative dwords, including a locator self-reference.
    fn complete_object_locator(&self, locator: u64) -> Option<(String, u32, Option<ClassLink>)> {
        let width = self.target.pointer_bytes as u64;
        let relative = width == 8;
        let reference = |data: &[u8], offset| {
            let raw = u64::from(word(data, offset)?);
            if raw == 0 || !raw.is_multiple_of(4) {
                return None;
            }
            if relative {
                self.native.pe_base?.checked_add(raw)
            } else {
                Some(raw)
            }
        };
        let col = self.read_only_data(locator, if relative { 24 } else { 20 })?;
        let displacement = word(col, 4)?;
        // Skip construction displacement. It does not describe a stable address point.
        if word(col, 0)? != u32::from(relative)
            || relative && reference(col, 20)? != locator
            || displacement > MAX_SUBOBJECT_OFFSET
            || !u64::from(displacement).is_multiple_of(width)
            || word(col, 8)? != 0
        {
            return None;
        }
        let descriptor = reference(col, 12)?;
        let hierarchy = reference(col, 16)?;
        let chd = self.read_only_data(hierarchy, 16)?;
        let bases = word(chd, 8)?;
        if word(chd, 0)? != 0
            || word(chd, 4)? & !7 != 0
            || !(1..=MAX_BASES).contains(&bases)
            || bases == 1 && displacement != 0
        {
            return None;
        }
        let array = self.read_only_data(reference(chd, 12)?, 4 * u64::from(bases))?;
        let first = self.read_only_data(reference(array, 0)?, 28)?;
        if reference(first, 0)? != descriptor
            || word(first, 4)? != bases - 1
            || word(first, 8)? != 0
            || word(first, 12)? != u32::MAX
            || word(first, 16)? != 0
            || word(first, 20)? & 0x40 != 0 && reference(first, 24)? != hierarchy
        {
            return None;
        }
        // Count the base's descendants against the remaining array, not
        // against the entire hierarchy. Never follow a virtual adjustment.
        let mut link = None;
        let simple = displacement == 0 && word(chd, 4)? == 0;
        let key = (descriptor, hierarchy);
        if simple && bases == 1 {
            link = Some(ClassLink { key, base: None });
        }
        for offset in (4..array.len()).step_by(4) {
            let record = reference(array, offset)?;
            let base = self.read_only_data(record, 24)?;
            if word(base, 4)? >= ((array.len() - offset) / 4) as u32 {
                return None;
            }
            let owner = reference(base, 0)?;
            if owner == descriptor || !owner.is_multiple_of(width) {
                return None;
            }
            self.data_bytes(owner, 2 * width + 1)?;
            if simple
                && bases == 2
                && word(base, 8)? == 0
                && word(base, 12)? == u32::MAX
                && word(base, 16)? == 0
                && word(base, 20)? == 0x40
                && let Some(parent) = self
                    .read_only_data(record, 28)
                    .and_then(|b| reference(b, 24))
                && parent != hierarchy
            {
                link = Some(ClassLink {
                    key,
                    base: Some((owner, parent)),
                });
            }
        }
        let header = self.data_bytes(descriptor, 2 * width)?;
        // The type_info vftable is an absolute data pointer on both ABIs.
        // Its presence corroborates the descriptor. Do not treat its first
        // entry as one of the candidate class's methods.
        let type_table = pointer(header, width)?;
        if !descriptor.is_multiple_of(width)
            || type_table == 0
            || !type_table.is_multiple_of(width)
            || self.data_bytes(type_table, width).is_none()
            || pointer(header.get(width as usize..)?, width)? != 0
        {
            return None;
        }
        let raw = self.name_at(descriptor.checked_add(2 * width)?)?;
        Some((demangle(raw)?, displacement, link))
    }
}

fn demangle(raw: &str) -> Option<String> {
    let name = raw
        .strip_prefix(".?AV")
        .or_else(|| raw.strip_prefix(".?AU"))?
        .strip_suffix("@@")?;
    let mut out = String::new();
    for part in name.rsplit('@') {
        if !identifier(part) {
            return None;
        }
        if !out.is_empty() {
            out.push_str("::");
        }
        out.push_str(part);
    }
    valid_class_name(&out).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A small independent x64 RTTI graph with one owner and a second
    /// ordinary (untyped) array of function pointers after a gap.
    fn image(edit: impl FnOnce(&mut [u8])) -> LoadedProgram {
        let mut bytes = vec![0; 0x200];
        for (offset, value) in [
            (0x00, 0x1040u64),
            (0x08, 0x2000),
            (0x10, 0x2001),
            (0x20, 0x2000),
            (0x28, 0x2001),
            (0xc0, 0x1100),
        ] {
            bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        for (offset, value) in [
            (0x40, 1u32),
            (0x4c, 0xc0),
            (0x50, 0x60),
            (0x54, 0x40),
            (0x68, 1),
            (0x6c, 0x70),
            (0x70, 0x80),
            (0x80, 0xc0),
            (0x8c, u32::MAX),
            (0x94, 0x40),
            (0x98, 0x60),
        ] {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        let name = b".?AVMeter@sample@@\0";
        bytes[0xd0..0xd0 + name.len()].copy_from_slice(name);
        edit(&mut bytes);
        bytes.extend([0xc3, 0xc3]);
        let mut p = crate::analysis::tests::raw_x86(bytes);
        p.info.format = "PE".into();
        p.info.sections = vec![
            SectionInfo {
                arm_mode: None,
                name: ".rdata".into(),
                address: 0x1000,
                size: 0x200,
                file_offset: 0,
                file_size: 0x200,
                executable: false,
            },
            SectionInfo {
                arm_mode: None,
                name: ".text".into(),
                address: 0x2000,
                size: 2,
                file_offset: 0x200,
                file_size: 2,
                executable: true,
            },
        ];
        p.native = Image {
            read_only: vec![(0x1000, 0x1200)],
            pe_base: Some(0x1000),
        };
        p
    }

    #[test]
    fn class_evidence_needs_the_full_locator_chain_and_code_slots() {
        let mut p = image(|_| {});
        let report = p.class_tables().unwrap();
        assert_eq!(report.tables.len(), 1);
        assert_eq!(report.tables[0].address, 0x1008);
        assert_eq!(report.tables[0].name, "sample::Meter");
        assert_eq!(report.slots(0).unwrap(), [0x2000, 0x2001]);
        assert_eq!(report.table_slot(8, 0x1010, 0x2001), Some((0, 1)));
        for (address, method) in [
            (0x1000, 0x2000), // metadata prefix
            (0x1009, 0x2000), // unaligned load
            (0x1010, 0x2000), // stale target
            (0x1018, 0x2001), // past the last slot
            (0x1020, 0x2000), // unrelated array with the same target
            (u64::MAX, 0x2000),
        ] {
            assert_eq!(report.table_slot(8, address, method), None);
        }
        for offset in [
            0, 9, 0x40, 0x44, 0x48, 0x4c, 0x50, 0x54, 0x60, 0x68, 0x70, 0x80, 0x8c, 0x98, 0xc8,
            0xc0, 0xc7, 0xd0,
        ] {
            let mut broken = image(|bytes| bytes[offset] ^= 1);
            assert!(
                broken.class_tables().unwrap().tables.is_empty(),
                "offset {offset:x}"
            );
        }
        let mut secondary_root = image(|bytes| bytes[0x44] = 8);
        assert!(secondary_root.class_tables().unwrap().tables.is_empty());
        for bad_type_table in [0u64, 0x1200, 0x2000] {
            let mut broken = image(|bytes| {
                bytes[0xc0..0xc8].copy_from_slice(&bad_type_table.to_le_bytes());
            });
            assert!(broken.class_tables().unwrap().tables.is_empty());
        }
        p.native.read_only.clear();
        assert!(p.class_tables().unwrap().tables.is_empty());
        p.upx_packed = true;
        assert_eq!(p.class_tables().unwrap().abi, TableAbi::Packed);
    }

    #[test]
    fn a_single_base_link_requires_a_unique_matching_primary_table() {
        let linked = |mutate: fn(&mut [u8])| {
            let mut p = image(|bytes| {
                for (at, value) in [
                    (0x100, 0x1120u64),
                    (0x108, 0x2001),
                    (0x110, 0x2000),
                    (0x1c0, 0x1100),
                ] {
                    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
                }
                for (at, value) in [
                    (0x120, 1u32),
                    (0x12c, 0x1c0),
                    (0x130, 0x140),
                    (0x134, 0x120),
                    (0x148, 2),
                    (0x14c, 0x150),
                    (0x150, 0x160),
                    (0x154, 0x80), // Meter's exact descriptor
                    (0x160, 0x1c0),
                    (0x164, 1),
                    (0x16c, u32::MAX),
                    (0x174, 0x40),
                    (0x178, 0x140),
                ] {
                    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
                }
                let name = b".?AVBatch@sample@@\0";
                bytes[0x1d0..0x1d0 + name.len()].copy_from_slice(name);
                mutate(bytes);
            });
            p.class_tables().unwrap()
        };
        let report = linked(|_| {});
        assert_eq!(report.tables.len(), 2);
        assert_eq!(report.tables[1].name, "sample::Batch");
        assert_eq!(report.tables[1].base_table, Some(0));
        let cyclic = linked(|bytes| bytes[0x80..0x84].copy_from_slice(&0x1c0u32.to_le_bytes()));
        assert!(
            !cyclic
                .tables
                .iter()
                .any(|table| table.name == "sample::Batch")
        );
        let mut limited = report.clone();
        limited.truncated = true;
        let info = image(|_| {}).info;
        assert!(limited.validate(&info).is_err());
        limited.tables[1].base_table = None;
        limited.validate(&info).unwrap();
        for uncertain in [
            linked(|bytes| bytes[0x144] = 1), // multiple inheritance
            linked(|bytes| bytes[0x124] = 8), // secondary table
            linked(|bytes| bytes[0] = 0),     // no independent table
            linked(|bytes| {
                bytes[0x30..0x38].copy_from_slice(&0x1040u64.to_le_bytes());
                bytes[0x38..0x40].copy_from_slice(&0x2001u64.to_le_bytes());
            }),
        ] {
            assert!(uncertain.tables.iter().any(|t| t.name == "sample::Batch"));
            assert!(uncertain.tables.iter().all(|t| t.base_table.is_none()));
        }
    }

    #[test]
    fn reject_malformed_or_misbound_worker_class_evidence() {
        let mut p = image(|_| {});
        let report = p.class_tables().unwrap();
        let invalid = |change: fn(&mut ClassReport)| {
            let mut bad = report.clone();
            change(&mut bad);
            assert!(bad.validate(&p.info).is_err());
        };
        invalid(|r| r.abi = TableAbi::Itanium);
        invalid(|r| r.tables[0].end = usize::MAX);
        invalid(|r| r.tables[0].name = "Meter\n".into());
        invalid(|r| r.tables[0].base_table = Some(0));
        invalid(|r| r.tables[0].base_table = Some(1));
        invalid(|r| r.tables[0].address += 1);
        invalid(|r| r.tables[0].rtti = 0x11fc);
        invalid(|r| r.tables[0].rtti = 0x1000); // table prefix
        invalid(|r| r.tables[0].rtti = 0x1014); // last four bytes of a slot
        invalid(|r| r.methods.push(0x2000));
        invalid(|r| r.methods[0] = 0x2002);
        invalid(|r| r.methods[0] = 0x1000);
        invalid(|r| {
            r.tables.push(r.tables[0].clone());
            r.methods.push(0x2000);
            r.tables[1].end = 3;
        });
        // Multiple address points can share one locator, but naming it
        // twice must not create two contradictory classes.
        let mut shared = report.clone();
        let mut alias = shared.tables[0].clone();
        alias.address = 0x1028;
        alias.end = 3;
        shared.tables.push(alias);
        shared.methods.push(0x2001);
        shared.validate(&p.info).unwrap();
        for at in [0x1044, 0x103c, 0x1028] {
            let mut bad = shared.clone();
            bad.tables[1].rtti = at;
            assert!(bad.validate(&p.info).is_err());
        }
        shared.tables[1].name = "sample::Other".into();
        assert!(shared.validate(&p.info).is_err());
    }

    #[test]
    fn accepts_simple_names_and_rejects_partial_or_unsupported_encodings() {
        assert_eq!(
            demangle(".?AVMeter@sample@@").as_deref(),
            Some("sample::Meter")
        );
        assert_eq!(demangle(".?AUCounter@@").as_deref(), Some("Counter"));
        for invalid in [
            "sample",
            ".?AV@@",
            ".?AV1abc@@",
            ".?AVabc@",
            ".?AUabc@@@",
            ".?AV?$list@I@@",
            ".?AVbad\nname@@",
        ] {
            assert_eq!(demangle(invalid), None, "{invalid:?}");
        }
    }
}
