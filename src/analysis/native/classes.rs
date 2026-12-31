//! Conservative RTTI-backed candidate tables. The existence of consecutive
//! executable pointers alone is never sufficient evidence of a C++ class.
use super::*;
use crate::class_tables::*;

mod itanium;
mod msvc;

/// Use storage identities, never names, to join a simple derived class
/// to an independently recognized primary table. A PE key contains both
/// the type descriptor and the hierarchy address. An ELF key is type_info.
type ClassKey = (u64, u64);

#[derive(Clone, Copy)]
struct ClassLink {
    key: ClassKey,
    base: Option<ClassKey>,
}

fn link_roots(report: &mut ClassReport, classes: BTreeMap<usize, ClassLink>) {
    if report.truncated {
        return;
    }
    let mut unique = BTreeMap::new();
    for (&index, link) in &classes {
        unique
            .entry(link.key)
            .and_modify(|slot| *slot = None)
            .or_insert(Some(index));
    }
    for (&index, link) in &classes {
        if unique[&link.key] != Some(index) {
            continue;
        }
        let mut current = index;
        let mut parent = None;
        for _ in 0..MAX_BASE_DEPTH {
            let Some(next) = classes[&current].base else {
                break;
            };
            let Some(&Some(base)) = unique.get(&next) else {
                break;
            };
            if report.tables[current].name == report.tables[base].name
                || report.tables[current].rtti == report.tables[base].rtti
                || (report.abi == TableAbi::Msvc && classes[&base].base.is_some())
            {
                break;
            }
            parent.get_or_insert(base);
            current = base;
            // A cycle, missing key or depth overflow never reaches a verified root.
            if classes[&current].base.is_none() {
                report.tables[index].base_table = parent;
                break;
            }
        }
    }
}

impl LoadedProgram {
    pub(in crate::analysis) fn class_tables(&mut self) -> Result<ClassReport, String> {
        let report = if self.upx_packed {
            ClassReport::empty(TableAbi::Packed)
        } else if self.native.pe_base.is_some() {
            self.msvc_tables()
        } else if self.info.format == "ELF" && self.target.name == "x86-64" {
            self.prepare_pointers();
            self.itanium_tables()
        } else {
            ClassReport::empty(TableAbi::Unsupported)
        };
        report.validate(&self.info)?;
        Ok(report)
    }

    fn read_only_data(&self, address: u64, length: u64) -> Option<&[u8]> {
        self.native
            .read_only(address, length)
            .then(|| self.data_bytes(address, length))?
    }

    /// A name must terminate wholly within its own file-backed section. Never
    /// search an unbounded suffix even if many records share a corrupt name.
    fn name_at(&self, address: u64) -> Option<&str> {
        let sections = &self.info.sections;
        let i = sections.partition_point(|s| s.address <= address);
        let section = sections.get(i.checked_sub(1)?)?;
        let available = section
            .size
            .min(section.file_size)
            .checked_sub(address - section.address)?;
        let bytes = self.data_bytes(address, available.min(MAX_CLASS_NAME as u64 + 32))?;
        let end = bytes.iter().position(|b| *b == 0)?;
        std::str::from_utf8(&bytes[..end]).ok()
    }

    /// Take only the contiguous executable prefix. Unknown entries are useful
    /// as evidence, but are not function starts and receive no navigation link.
    fn candidate_slots(&self, report: &mut ClassReport, mut table: VirtualTable, limit: usize) {
        let width = self.target.pointer_bytes as u64;
        let start = report.methods.len();
        for index in 0..limit {
            let Some(slot) = table.address.checked_add(index as u64 * width) else {
                break;
            };
            if !self
                .native
                .read_only(table.address, (index + 1) as u64 * width)
            {
                break;
            }
            let Some(target) = self.read_only_pointer(slot) else {
                break;
            };
            if target == 0 || !crate::call_analysis::code_address(&self.info, target) {
                break;
            }
            if index == MAX_PER_TABLE || report.methods.len() == MAX_METHODS {
                report.truncated = true;
                break;
            }
            report.methods.push(target);
        }
        if report.methods.len() != start {
            table.end = report.methods.len();
            report.tables.push(table);
        }
    }
}

fn word(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn pointer(data: &[u8], width: u64) -> Option<u64> {
    match width {
        4 => Some(u64::from(word(data, 0)?)),
        8 => Some(u64::from_le_bytes(data.get(..8)?.try_into().ok()?)),
        _ => None,
    }
}

#[cfg(test)]
mod hierarchy_tests {
    use super::*;

    #[test]
    fn require_an_unambiguous_root_within_the_depth_limit() {
        let mut report = ClassReport::empty(TableAbi::Itanium);
        let mut links = BTreeMap::new();
        for index in 0..=MAX_BASE_DEPTH + 1 {
            let key = index as u64 + 1;
            links.insert(
                index,
                ClassLink {
                    key: (key, 0),
                    base: (index > 0).then_some((key - 1, 0)),
                },
            );
            report.tables.push(VirtualTable {
                address: 0x1000 + key * 32,
                rtti: 0x2000 + key * 32,
                subobject_offset: 0,
                name: format!("Node{index}"),
                base_table: None,
                end: index + 1,
            });
            report.methods.push(0x3000 + key);
        }
        let mut complete = report.clone();
        link_roots(&mut complete, links.clone());
        assert_eq!(
            complete.tables[MAX_BASE_DEPTH].base_table,
            Some(MAX_BASE_DEPTH - 1)
        );
        assert_eq!(complete.tables[MAX_BASE_DEPTH + 1].base_table, None);
        let mut cyclic = links.clone();
        cyclic.get_mut(&0).unwrap().base = Some((3, 0));
        let mut duplicate = links.clone();
        duplicate.get_mut(&(MAX_BASE_DEPTH + 1)).unwrap().key = (1, 0);
        links.remove(&0);
        for malformed in [cyclic, duplicate, links] {
            let mut result = report.clone();
            link_roots(&mut result, malformed);
            assert!(result.tables.iter().all(|t| t.base_table.is_none()));
        }
    }
}
