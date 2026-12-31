//! Optional evidence for a native C++ table browser. A table never grants
//! ownership of code, creates a symbol, or establishes a receiver's type.
use crate::model::BinaryInfo;
use serde::{Deserialize, Serialize};

pub(crate) const MAX_BASE_DEPTH: usize = 8;
pub const MAX_TABLES: usize = 256;
pub const MAX_METHODS: usize = 4096;
pub const MAX_PER_TABLE: usize = 128;
pub const MAX_CLASS_NAME: usize = 192;
pub(crate) const MAX_SUBOBJECT_OFFSET: u32 = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TableAbi {
    Msvc,
    Itanium,
    Unsupported,
    Packed,
}

impl TableAbi {
    pub(crate) fn rtti_bytes(self, width: u64, has_base: bool) -> u64 {
        match (self, width) {
            (Self::Msvc, 8) => 24,
            (Self::Msvc, 4) => 20,
            (Self::Itanium, 8) if has_base => 24,
            (Self::Itanium, 8) => 16,
            _ => 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VirtualTable {
    /// Address point, i.e. the location of slot zero, not the RTTI prefix.
    pub address: u64,
    /// MSVC Complete Object Locator or Itanium type_info object.
    pub rtti: u64,
    pub subobject_offset: u32,
    #[serde(deserialize_with = "crate::bounded::string::<_, MAX_CLASS_NAME>")]
    pub name: String,
    /// Index of a separately verified primary table for a single direct
    /// base. Absent for ambiguous, virtual or multiple bases.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_table: Option<usize>,
    /// Exclusive end of this table's range in the shared method list.
    pub end: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassReport {
    pub abi: TableAbi,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_TABLES>")]
    pub tables: Vec<VirtualTable>,
    /// Consecutive candidate slots, never sparse or reordered. A single
    /// aggregate budget also bounds deserialization of an untrusted reply.
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_METHODS>")]
    pub methods: Vec<u64>,
    pub truncated: bool,
}

pub(crate) fn identifier(name: &str) -> bool {
    name.as_bytes()
        .first()
        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub(crate) fn valid_class_name(name: &str) -> bool {
    name.len() <= MAX_CLASS_NAME && name.split("::").all(identifier)
}

impl ClassReport {
    pub(crate) fn empty(abi: TableAbi) -> Self {
        Self {
            abi,
            tables: Vec::new(),
            methods: Vec::new(),
            truncated: false,
        }
    }

    pub fn slots(&self, index: usize) -> Option<&[u64]> {
        let start = if index == 0 {
            0
        } else {
            self.tables.get(index - 1)?.end
        };
        self.methods.get(start..self.tables.get(index)?.end)
    }

    /// Corresponding parent table and target, then whether both slots share
    /// the same address. A different target may also be a thunk.
    pub fn base_method(&self, index: usize, slot: usize) -> Option<(usize, u64, bool)> {
        if self.truncated {
            return None;
        }
        let base = self.tables.get(index)?.base_table?;
        let target = *self.slots(base)?.get(slot)?;
        Some((base, target, *self.slots(index)?.get(slot)? == target))
    }

    fn reaches_root(&self, mut index: usize) -> bool {
        for _ in 0..MAX_BASE_DEPTH {
            let Some(table) = self.tables.get(index) else {
                return false;
            };
            let Some(base) = table.base_table else {
                return true;
            };
            index = base;
        }
        false
    }

    /// Match a read-only indirect load to a scanned table only when its
    /// exact source slot *and* its destination agree. A method can appear
    /// in unrelated tables or in a plain callback array.
    pub(crate) fn table_slot(
        &self,
        width: u64,
        address: u64,
        target: u64,
    ) -> Option<(usize, usize)> {
        if !matches!(width, 4 | 8) || !address.is_multiple_of(width) {
            return None;
        }
        let index = self
            .tables
            .partition_point(|t| t.address <= address)
            .checked_sub(1)?;
        let slot = usize::try_from((address - self.tables[index].address) / width).ok()?;
        (self.slots(index)?.get(slot) == Some(&target)).then_some((index, slot))
    }

    /// The desktop can validate shape and provenance boundaries, not reparse
    /// the locator or a relocation. Only the worker consults image bytes.
    pub(crate) fn validate(&self, info: &BinaryInfo) -> Result<(), String> {
        use TableAbi::*;
        let (width, _) = crate::architecture::properties(&info.architecture)
            .ok_or("Unknown architecture for class tables")?;
        let prefix = match self.abi {
            Msvc if info.format == "PE" => width,
            Itanium if info.format == "ELF" && info.architecture == "x86-64" => 16,
            Unsupported | Packed
                if self.tables.is_empty() && self.methods.is_empty() && !self.truncated =>
            {
                return Ok(());
            }
            _ => return Err("Invalid class report ABI".into()),
        };
        if self.tables.len() > MAX_TABLES || self.methods.len() > MAX_METHODS {
            return Err("Too many virtual tables or slots".into());
        }
        let ranges = crate::selection::MappedRanges::new(&info.sections)?;
        let backed = |address, length| {
            ranges.backs_span(address, length)
                && crate::semantic::mapped_data_span(&info.sections, address, length)
        };
        let mut previous_end = 0;
        let mut spans = Vec::with_capacity(self.tables.len() * 2);
        for (i, table) in self.tables.iter().enumerate() {
            let slots = self.slots(i).ok_or("Invalid virtual table slot range")?;
            let rtti_bytes = self.abi.rtti_bytes(width, table.base_table.is_some());
            if let Some(index) = table.base_table {
                let root = self.tables.get(index).ok_or("Missing base table")?;
                if self.truncated
                    || index == i
                    || (self.abi == Msvc && root.base_table.is_some())
                    || !self.reaches_root(index)
                    || root.subobject_offset != 0
                    || table.subobject_offset != 0
                    || root.name == table.name
                    || root.rtti == table.rtti
                {
                    return Err("Inconsistent single-base relationship".into());
                }
            }
            let base = table
                .address
                .checked_sub(prefix)
                .ok_or("Invalid table address")?;
            let length = prefix + width * slots.len() as u64;
            if base < previous_end
                || !table.address.is_multiple_of(width)
                || !table
                    .rtti
                    .is_multiple_of(if self.abi == Msvc { 4 } else { width })
                || slots.is_empty()
                || slots.len() > MAX_PER_TABLE
                || !valid_class_name(&table.name)
                || table.subobject_offset > MAX_SUBOBJECT_OFFSET
                || !u64::from(table.subobject_offset).is_multiple_of(width)
                || self.abi == Itanium && table.subobject_offset != 0
                || !backed(base, length)
                || !backed(table.rtti, rtti_bytes)
                || slots
                    .iter()
                    .any(|&target| target == 0 || !crate::call_analysis::code_address(info, target))
            {
                return Err("Invalid virtual table evidence".into());
            }
            previous_end = base.checked_add(length).ok_or("Table address overflow")?;
            spans.push((base, previous_end, None));
            spans.push((
                table.rtti,
                table
                    .rtti
                    .checked_add(rtti_bytes)
                    .ok_or("RTTI address overflow")?,
                Some((
                    table.name.as_str(),
                    table.subobject_offset,
                    table.base_table,
                )),
            ));
        }
        // The same locator can be referenced by multiple address points.
        // Its class and displacement must agree, and its bytes cannot also
        // be a method slot, a table prefix or another partial RTTI record.
        spans.sort_unstable_by_key(|span| span.0);
        if spans.windows(2).any(|p| p[0].1 > p[1].0 && p[0] != p[1]) {
            return Err("Conflicting table and RTTI records".into());
        }
        if self.tables.last().map_or(0, |t| t.end) != self.methods.len() {
            return Err("Unowned candidate method slots".into());
        }
        Ok(())
    }
}
