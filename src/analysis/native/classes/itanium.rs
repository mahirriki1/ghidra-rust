//! Named primary Itanium ABI tables on x86-64 ELF. Require a matching
//! type_info name, a zero offset-to-top, and actual executable pointers.
use super::*;
use object::elf;
use object::read::elf::{Rela, SectionHeader, Sym};

impl LoadedProgram {
    pub(super) fn itanium_tables(&self) -> ClassReport {
        let mut report = ClassReport::empty(TableAbi::Itanium);
        let Some(elf) = crate::code_pointers::elf64(&self.snapshot) else {
            return report;
        };
        let endian = elf.endian();
        let sections = elf.elf_section_table();
        let mut candidates = BTreeMap::new();
        let mut remaining = MAX_SYMBOL_NAME_RECORDS;
        'symbols: for kind in [elf::SHT_SYMTAB, elf::SHT_DYNSYM] {
            let Ok(symbols) = sections.symbols(endian, &*self.snapshot, kind) else {
                continue;
            };
            if symbols.is_empty() {
                continue;
            }
            let Ok(strings) = sections
                .section(symbols.string_section())
                .and_then(|s| s.data(endian, &*self.snapshot))
            else {
                continue;
            };
            for symbol in symbols.iter() {
                if remaining == 0 {
                    report.truncated = true;
                    break 'symbols;
                }
                remaining -= 1;
                if symbol.st_type() != elf::STT_OBJECT || symbol.st_shndx(endian) == elf::SHN_UNDEF
                {
                    continue;
                }
                let Some(name) = strings
                    .get(symbol.st_name(endian) as usize..)
                    .and_then(|s| s.strip_prefix(b"_ZTV"))
                else {
                    continue;
                };
                let name = &name[..name.len().min(MAX_CLASS_NAME + 32)];
                // Preserve a malformed _ZTV declaration as contradictory
                // evidence if it describes an otherwise valid table span.
                let name = name
                    .iter()
                    .position(|&b| b == 0)
                    .and_then(|end| std::str::from_utf8(&name[..end]).ok());
                let Ok(section) =
                    sections.section(object::SectionIndex(symbol.st_shndx(endian) as usize))
                else {
                    continue;
                };
                let base = symbol.st_value(endian);
                let size = symbol.st_size(endian);
                let Some(end) = base.checked_add(size) else {
                    continue;
                };
                if section.sh_flags(endian) & u64::from(elf::SHF_ALLOC) == 0
                    || base < section.sh_addr(endian)
                    || end - section.sh_addr(endian) > section.sh_size(endian)
                    || size < 24
                    || !size.is_multiple_of(8)
                    || !base.is_multiple_of(8)
                    || !self.native.read_only(base, size)
                {
                    continue;
                }
                // Duplicate .dynsym and .symtab declarations must agree.
                // A mismatched name is contradictory evidence, even if the
                // other symbol independently matches the type_info object.
                if candidates.len() == MAX_TABLES && !candidates.contains_key(&base) {
                    report.truncated = true;
                    break 'symbols;
                }
                let table = name.and_then(|name| self.itanium_header(base, name));
                candidates
                    .entry(base)
                    .and_modify(|(extent, seen): &mut (u64, Option<VirtualTable>)| {
                        if *extent != end || *seen != table {
                            *seen = None;
                        }
                        *extent = (*extent).max(end);
                    })
                    .or_insert((end, table));
            }
        }
        let mut prior_end = 0;
        let mut iter = candidates.into_iter().peekable();
        while let Some((base, (end, table))) = iter.next() {
            let overlaps = base < prior_end || iter.peek().is_some_and(|(next, _)| *next < end);
            prior_end = prior_end.max(end);
            if let Some(table) = table
                && !overlaps
            {
                self.candidate_slots(&mut report, table, ((end - base - 16) / 8) as usize);
            }
        }
        if report.tables.len() >= 2
            && !report.truncated
            && let Some(classes) = self.single_bases(&report)
        {
            link_roots(&mut report, classes);
        }
        report
    }

    /// Only a relocation naming the ABI's specific type_info vtable proves
    /// the layout of the record. A pointer *after* an ordinary type_info
    /// could just as easily be a word of the next object.
    fn single_bases(&self, report: &ClassReport) -> Option<BTreeMap<usize, ClassLink>> {
        let elf = crate::code_pointers::elf64(&self.snapshot)?;
        let endian = elf.endian();
        let sections = elf.elf_section_table();
        let mut remaining = MAX_METADATA_RECORDS;
        let wanted: BTreeSet<_> = report.tables.iter().map(|t| t.rtti).collect();
        let mut kinds = BTreeMap::new();
        for section in sections
            .iter()
            .filter(|s| s.sh_type(endian) == elf::SHT_RELA)
        {
            let (records, link) = section.rela(endian, &*self.snapshot).ok()??;
            remaining = remaining.checked_sub(records.len())?;
            let symbols = sections
                .symbol_table_by_index(endian, &*self.snapshot, link)
                .ok()?;
            let strings = sections
                .section(symbols.string_section())
                .ok()?
                .data(endian, &*self.snapshot)
                .ok()?;
            for record in records {
                let slot = record.r_offset(endian);
                let aligned = slot & !7;
                if slot != aligned {
                    // A write overlapping either slot invalidates its evidence.
                    for address in [aligned, aligned.checked_add(8)?] {
                        if wanted.contains(&address) {
                            kinds.insert(address, None);
                        }
                    }
                    continue;
                }
                if !wanted.contains(&slot) {
                    continue;
                }
                let classify = || {
                    if record.r_type(endian, false) != elf::R_X86_64_64
                        || record.r_addend(endian) != 16
                        || section.sh_flags(endian) & u64::from(elf::SHF_ALLOC) == 0
                    {
                        return None;
                    }
                    let index = object::SymbolIndex(record.r_sym(endian, false) as usize);
                    let symbol = symbols.symbol(index).ok()?;
                    if symbol.st_shndx(endian) != elf::SHN_UNDEF
                        || symbol.st_bind() != elf::STB_GLOBAL
                        || !matches!(symbol.st_type(), elf::STT_NOTYPE | elf::STT_OBJECT)
                    {
                        return None;
                    }
                    let name = strings.get(symbol.st_name(endian) as usize..)?;
                    if name.starts_with(b"_ZTVN10__cxxabiv117__class_type_infoE\0") {
                        Some(None)
                    } else if name.starts_with(b"_ZTVN10__cxxabiv120__si_class_type_infoE\0")
                        && self.native.read_only(slot, 24)
                    {
                        let base = self.read_only_pointer(slot.checked_add(16)?)?;
                        (base != slot && wanted.contains(&base)).then_some(Some((base, 0)))
                    } else {
                        None
                    }
                };
                kinds
                    .entry(slot)
                    .and_modify(|v| *v = None)
                    .or_insert_with(classify);
            }
        }
        let mut classes = BTreeMap::new();
        for (index, table) in report.tables.iter().enumerate() {
            if let Some(&Some(base)) = kinds.get(&table.rtti) {
                classes.insert(
                    index,
                    ClassLink {
                        key: (table.rtti, 0),
                        base,
                    },
                );
            }
        }
        Some(classes)
    }

    fn itanium_header(&self, base: u64, encoded: &str) -> Option<VirtualTable> {
        if self.pointers.as_ref()?.pointers.has_relocation(base)
            || self.read_only_data(base, 8)? != [0; 8]
        {
            return None;
        }
        let rtti = self.read_only_pointer(base.checked_add(8)?)?;
        if !rtti.is_multiple_of(8) || !self.native.read_only(rtti, 16) {
            return None;
        }
        let string = self.read_only_pointer(rtti.checked_add(8)?)?;
        if !self.native.read_only(string, encoded.len() as u64 + 1)
            || self.name_at(string)? != encoded
        {
            return None;
        }
        Some(VirtualTable {
            address: base.checked_add(16)?,
            rtti,
            name: demangle(encoded)?,
            base_table: None,
            subobject_offset: 0,
            end: 0,
        })
    }
}

/// Accept simple length-prefixed names only. Do not display a partial name
/// for a template, substitution, anonymous namespace encoding or trailing junk.
fn demangle(encoded: &str) -> Option<String> {
    let nested = encoded.starts_with('N');
    let mut raw = if nested {
        encoded.strip_prefix('N')?.strip_suffix('E')?
    } else {
        encoded
    };
    let mut out = String::new();
    while !raw.is_empty() {
        let digits = raw.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 || raw.starts_with('0') || !nested && !out.is_empty() {
            return None;
        }
        let len = raw.get(..digits)?.parse::<usize>().ok()?;
        let end = digits.checked_add(len)?;
        let part = raw.get(digits..end)?;
        if !identifier(part) || part.starts_with("_GLOBAL__N_") {
            return None;
        }
        if !out.is_empty() {
            out.push_str("::");
        }
        out.push_str(part);
        raw = raw.get(end..)?;
    }
    valid_class_name(&out).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn simple_names_preserve_scope_and_require_complete_encodings() {
        assert_eq!(demangle("5Meter").as_deref(), Some("Meter"));
        assert_eq!(
            demangle("N6sample5MeterE").as_deref(),
            Some("sample::Meter")
        );
        for invalid in [
            "",
            "6Meter",
            "N5Meter",
            "N5MeterEE",
            "1X1Y",
            "5MeterIiE",
            "N12_GLOBAL__N_15MeterE",
            "2å",
            "12345678901234567890123456789X",
        ] {
            assert_eq!(demangle(invalid), None, "{invalid:?}");
        }
    }
}
