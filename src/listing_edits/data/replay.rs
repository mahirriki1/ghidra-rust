use super::{BinaryInfo, Format, Formatted, MAX_SLOTS, Text, Value, mapped};
use crate::listing_edits::MAX_RANGES;
use serde::{Deserialize, Serialize};

/// Flat worker reply. One slot budget covers every pointer table together.
/// The worker sorts slot indices so the UI need only check a permutation.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Replay {
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_RANGES>")]
    strings: Vec<Text>,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_SLOTS>")]
    pointers: Vec<u64>,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_SLOTS>")]
    order: Vec<u16>,
}

impl Replay {
    pub(crate) fn decode(
        items: &[Formatted],
        info: &BinaryInfo,
        image: &[u8],
    ) -> Result<Self, String> {
        let mut result = Self::default();
        for &item in items {
            let value = item.decode(info, image)?;
            if item.resolved(info, &value)? != item {
                return Err(format!(
                    "Unexpected early terminator at {:#x}",
                    item.span.start
                ));
            }
            match value {
                Value::String(text) => result.strings.push(text),
                Value::Pointers { values } => result.pointers.extend(values),
            }
        }
        let count = u16::try_from(result.pointers.len()).map_err(|_| "Too many pointer slots")?;
        result.order = (0..count).collect();
        result
            .order
            .sort_unstable_by_key(|&i| (result.pointers[i as usize], i));
        Ok(result)
    }

    pub(in crate::listing_edits) fn check(
        self,
        items: &[Formatted],
        info: &BinaryInfo,
    ) -> Result<Values, String> {
        super::check_formats(items, info)?;
        let mut result = Values::default();
        let mut strings = self.strings.into_iter();
        let mut slots = Vec::with_capacity(self.pointers.len());
        let mut pointers = self.pointers.as_slice();
        for &item in items {
            let value = match item.format {
                Format::String { .. } => {
                    Value::String(strings.next().ok_or("Missing string preview")?)
                }
                Format::Pointer { width, .. } => {
                    let count = item.span.length() as usize / width as usize;
                    let (values, rest) = pointers
                        .split_at_checked(count)
                        .ok_or("Missing pointer values")?;
                    pointers = rest;
                    for (i, &target) in values.iter().enumerate() {
                        slots.push((target, item.span.start + i as u64 * u64::from(width)));
                    }
                    Value::Pointers {
                        values: values.to_vec(),
                    }
                }
            };
            if item.resolved(info, &value)? != item {
                return Err("Replayed string length changed".into());
            }
            result.objects.push((item, value));
        }
        if strings.next().is_some() || !pointers.is_empty() || self.order.len() != slots.len() {
            return Err("Unexpected number of data values or pointer indexes".into());
        }
        let mut previous = None;
        for i in self.order {
            let &slot = slots.get(i as usize).ok_or("Invalid pointer index")?;
            if previous.is_some_and(|p| p >= slot) {
                return Err("Duplicate or unordered pointer index".into());
            }
            previous = Some(slot);
            if mapped(&info.sections, slot.0) {
                result.incoming.push(slot);
            }
        }
        Ok(result)
    }
}

/// Reconstructed alongside the manual instructions, never written to disk.
#[derive(Debug, Default)]
pub(crate) struct Values {
    objects: Vec<(Formatted, Value)>,
    incoming: Vec<(u64, u64)>,
}

impl Values {
    pub(crate) fn at(&self, pc: u64) -> Option<(Formatted, &Value)> {
        let n = self.objects.partition_point(|(d, _)| d.span.end <= pc);
        let (item, value) = self.objects.get(n)?;
        item.span.contains(pc).then_some((*item, value))
    }

    pub(crate) fn pointer(&self, pc: u64) -> Option<(u64, u64)> {
        let (item, Value::Pointers { values }) = self.at(pc)? else {
            return None;
        };
        let Format::Pointer { width, .. } = item.format else {
            return None;
        };
        let width = u64::from(width);
        let index = (pc - item.span.start) / width;
        Some((item.span.start + index * width, values[index as usize]))
    }

    pub(crate) fn incoming(&self, target: u64) -> &[(u64, u64)] {
        let start = self.incoming.partition_point(|&(to, _)| to < target);
        let end = self.incoming.partition_point(|&(to, _)| to <= target);
        &self.incoming[start..end]
    }
}
