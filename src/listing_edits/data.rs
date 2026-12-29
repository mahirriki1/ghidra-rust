//! The project stores the interpretation and exact extent. Values are rebuilt
//! from the worker's immutable file bytes on each open, never from saved text.
use super::Span;
use crate::model::{BinaryInfo, MAX_BYTE_READ, SectionInfo};
use crate::type_store::{BuiltinId, Ty, TypeStore};
use serde::{Deserialize, Serialize};

pub(crate) const MAX_PREVIEW: usize = 512;
pub(crate) const MAX_DIMENSIONS: usize = 8;
pub(crate) const MAX_SLOTS: usize = MAX_BYTE_READ / 2;
const MAX_STRING_BYTES: usize = 16 * MAX_BYTE_READ;

/// An empty shape fills the selected span with one dimension. The UI and
/// both editing paths reject the same malformed explicit shapes.
pub(crate) fn element_count(dimensions: &[u32]) -> Result<Option<u32>, String> {
    if dimensions.is_empty() {
        return Ok(None);
    }
    if dimensions.len() > MAX_DIMENSIONS || dimensions.contains(&0) {
        return Err(format!(
            "Use at most {MAX_DIMENSIONS} positive array dimensions"
        ));
    }
    dimensions
        .iter()
        .try_fold(1u32, |n, &d| n.checked_mul(d))
        .map(Some)
        .ok_or_else(|| "Array element count overflow".into())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    Ascii,
    Latin1,
    Utf8,
    Utf16Le,
    Utf16Be,
    Utf32Le,
    Utf32Be,
}

impl Encoding {
    pub(crate) const ALL: [Self; 7] = [
        Self::Ascii,
        Self::Utf8,
        Self::Latin1,
        Self::Utf16Le,
        Self::Utf16Be,
        Self::Utf32Le,
        Self::Utf32Be,
    ];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Ascii => "ASCII",
            Self::Latin1 => "Latin-1",
            Self::Utf8 => "UTF-8",
            Self::Utf16Le => "UTF-16 LE",
            Self::Utf16Be => "UTF-16 BE",
            Self::Utf32Le => "UTF-32 LE",
            Self::Utf32Be => "UTF-32 BE",
        }
    }

    pub(crate) fn width(self) -> u8 {
        match self {
            Self::Ascii | Self::Latin1 | Self::Utf8 => 1,
            Self::Utf16Le | Self::Utf16Be => 2,
            Self::Utf32Le | Self::Utf32Be => 4,
        }
    }

    /// Validate the entire value, including characters beyond the preview.
    /// Keep controls and directional formatting out of single-line widgets.
    fn render(self, bytes: &[u8]) -> Result<String, String> {
        let mut text = String::new();
        let mut truncated = false;
        let mut push = |ch: char| {
            if truncated {
                return;
            }
            let escaped = ch.escape_debug();
            let len = escaped.clone().map(char::len_utf8).sum::<usize>();
            if text.len() + len > MAX_PREVIEW - '…'.len_utf8() {
                truncated = true;
                text.push('…');
            } else {
                text.extend(escaped);
            }
        };
        match self {
            Self::Ascii | Self::Utf8 => {
                if self == Self::Ascii && !bytes.is_ascii() {
                    return Err("Non-ASCII byte. Choose another encoding".into());
                }
                let value = std::str::from_utf8(bytes)
                    .map_err(|e| format!("Invalid UTF-8 at byte {}", e.valid_up_to()))?;
                value.chars().for_each(push);
            }
            Self::Latin1 => bytes.iter().copied().map(char::from).for_each(push),
            Self::Utf16Le | Self::Utf16Be => {
                let units = bytes.as_chunks::<2>().0.iter().map(|&unit| {
                    if self == Self::Utf16Le {
                        u16::from_le_bytes(unit)
                    } else {
                        u16::from_be_bytes(unit)
                    }
                });
                for ch in char::decode_utf16(units) {
                    push(ch.map_err(|_| "Unpaired UTF-16 surrogate")?);
                }
            }
            Self::Utf32Le | Self::Utf32Be => {
                for (i, bytes) in bytes.as_chunks::<4>().0.iter().enumerate() {
                    let scalar = if self == Self::Utf32Le {
                        u32::from_le_bytes(*bytes)
                    } else {
                        u32::from_be_bytes(*bytes)
                    };
                    push(
                        char::from_u32(scalar)
                            .ok_or_else(|| format!("Invalid UTF-32 scalar at byte {}", i * 4))?,
                    );
                }
            }
        }
        Ok(text)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ByteOrder {
    Little,
    Big,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Format {
    String {
        encoding: Encoding,
        terminated: bool,
    },
    Pointer {
        width: u8,
        order: ByteOrder,
    },
}

impl Format {
    pub(crate) fn label(self) -> String {
        match self {
            Self::String {
                encoding,
                terminated,
            } => {
                let mode = if terminated {
                    "NUL-terminated"
                } else {
                    "fixed"
                };
                format!("{} {mode} string", encoding.name())
            }
            Self::Pointer { width, order } => {
                let endian = if order == ByteOrder::Little {
                    "LE"
                } else {
                    "BE"
                };
                format!("{}-bit {endian} pointer", u16::from(width) * 8)
            }
        }
    }

    fn width(self) -> Result<u8, String> {
        match self {
            Self::String { encoding, .. } => Ok(encoding.width()),
            Self::Pointer {
                width: width @ (2 | 4 | 8),
                ..
            } => Ok(width),
            Self::Pointer { .. } => Err("Use a 2, 4 or 8 byte pointer".into()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Formatted {
    pub span: Span,
    pub format: Format,
}

/// Only the worker decodes image data. A string probe's extent includes
/// the complete first NUL unit. A fixed selection preserves embedded NULs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Value {
    String(Text),
    Pointers {
        #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_SLOTS>")]
        values: Vec<u64>,
    },
}

impl Formatted {
    pub(crate) fn validate(self, info: &BinaryInfo) -> Result<(), String> {
        let section = self.span.section(&info.sections)?;
        let len = self.span.length();
        let unit = u64::from(self.format.width()?);
        if len > MAX_BYTE_READ as u64 || !len.is_multiple_of(unit) {
            return Err(format!(
                "Select a multiple of {unit} bytes, up to {MAX_BYTE_READ}"
            ));
        }
        if !section.backs(self.span.start, len) {
            return Err("The complete selection must be in file-backed bytes".into());
        }
        let (width, _) =
            crate::architecture::properties(&info.architecture).ok_or("Unknown address width")?;
        if width == 4 && self.span.end > 1 << 32 {
            return Err("Selection exceeds the 32-bit address space".into());
        }
        Ok(())
    }

    /// Non-native byte order is a listing interpretation only. Giving the
    /// little-endian decompiler a native pointer would create a false target.
    pub(crate) fn storage(self, native: u64) -> Result<Ty, String> {
        let width = self.format.width()?;
        let count = self.span.length() / u64::from(width);
        let unsigned = || {
            Ty::builtin(match width {
                1 => BuiltinId::Char,
                2 => BuiltinId::UInt16,
                4 => BuiltinId::UInt32,
                _ => BuiltinId::UInt64,
            })
        };
        let element = match self.format {
            Format::Pointer {
                order: ByteOrder::Little,
                ..
            } => Ty::Pointer {
                to: Box::new(Ty::builtin(BuiltinId::Void)),
                size: (u64::from(width) != native).then_some(width),
            },
            _ => unsigned(),
        };
        Ok(
            if count == 1 && matches!(self.format, Format::Pointer { .. }) {
                element
            } else {
                Ty::array(
                    element,
                    u32::try_from(count).map_err(|_| "Element count overflow")?,
                )
            },
        )
    }

    pub(crate) fn decode(self, info: &BinaryInfo, image: &[u8]) -> Result<Value, String> {
        self.validate(info)?;
        let section = self.span.section(&info.sections)?;
        let address = self.span.start;
        let offset = section
            .file_offset
            .checked_add(address - section.address)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or("Definition file offset overflow")?;
        let bytes = image
            .get(offset..)
            .and_then(|tail| tail.get(..self.span.length() as usize))
            .ok_or("Definition exceeds the opened image")?;
        self.read(bytes)
    }

    fn read(self, bytes: &[u8]) -> Result<Value, String> {
        let width = usize::from(self.format.width()?);
        if bytes.is_empty() || bytes.len() > MAX_BYTE_READ || !bytes.len().is_multiple_of(width) {
            return Err("Missing or incomplete data element".into());
        }
        match self.format {
            Format::String {
                encoding,
                terminated,
            } => {
                let (body, length) = if terminated {
                    let end = bytes
                        .chunks_exact(width)
                        .position(|unit| unit.iter().all(|&b| b == 0))
                        .ok_or("No complete NUL terminator in this range")?
                        * width;
                    (&bytes[..end], end + width)
                } else {
                    (bytes, bytes.len())
                };
                Ok(Value::String(Text {
                    length: length as u32,
                    text: encoding.render(body)?,
                }))
            }
            Format::Pointer { order, .. } => {
                let values = bytes
                    .chunks_exact(width)
                    .map(|unit| {
                        let mut word = [0; 8];
                        match order {
                            ByteOrder::Little => {
                                word[..width].copy_from_slice(unit);
                                u64::from_le_bytes(word)
                            }
                            ByteOrder::Big => {
                                word[8 - width..].copy_from_slice(unit);
                                u64::from_be_bytes(word)
                            }
                        }
                    })
                    .collect();
                Ok(Value::Pointers { values })
            }
        }
    }

    /// A preview may shorten a terminated scan. Replaying a committed
    /// definition always requires an exact match, including its terminator.
    pub(crate) fn resolved(self, info: &BinaryInfo, value: &Value) -> Result<Self, String> {
        self.validate(info)?;
        match (self.format, value) {
            (
                Format::String {
                    encoding,
                    terminated,
                },
                Value::String(Text { length, text }),
            ) if *length != 0
                && u64::from(*length) <= self.span.length()
                && (terminated || u64::from(*length) == self.span.length())
                && length.is_multiple_of(u32::from(encoding.width()))
                && text.is_empty() == (terminated && *length == u32::from(encoding.width()))
                && text.len() <= MAX_PREVIEW
                && !text.chars().any(|c| {
                    c.is_control()
                        || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}'
                        | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
                }) =>
            {
                Ok(Self {
                    span: Span::new(self.span.start, u64::from(*length))?,
                    ..self
                })
            }
            (Format::Pointer { width, .. }, Value::Pointers { values })
                if values.len() == self.span.length() as usize / width as usize
                    && (width == 8 || values.iter().all(|&v| v < 1u64 << (width * 8))) =>
            {
                Ok(self)
            }
            _ => Err("Preview does not match this data definition".into()),
        }
    }
}

pub(super) fn check_formats(items: &[Formatted], info: &BinaryInfo) -> Result<(), String> {
    let mut end = 0;
    let mut strings = MAX_STRING_BYTES;
    let mut slots = MAX_SLOTS;
    for &item in items {
        item.validate(info)?;
        if item.span.start < end {
            return Err("Unsorted or overlapping string or pointer definitions".into());
        }
        end = item.span.end;
        let len = item.span.length() as usize;
        match item.format {
            Format::String { .. } => {
                strings = strings
                    .checked_sub(len)
                    .ok_or("String definitions exceed the total byte budget")?
            }
            Format::Pointer { width, .. } => {
                slots = slots
                    .checked_sub(len / width as usize)
                    .ok_or("Pointer tables exceed the total slot budget")?
            }
        }
    }
    Ok(())
}

pub(crate) fn check_storage(
    items: &[Formatted],
    store: &TypeStore,
    native: u64,
) -> Result<(), String> {
    for &item in items {
        let ty = item.storage(native)?;
        let start = item.span.start;
        if !store.memory_at(start).is_some_and(|(base, actual, size)| {
            start == base && item.span.length() == u64::from(size) && *actual == ty
        }) {
            return Err(format!(
                "The {} at {start:#x} needs its exact storage type. Clear the whole object before changing it",
                item.format.label()
            ));
        }
    }
    Ok(())
}

pub(crate) fn mapped(sections: &[SectionInfo], target: u64) -> bool {
    let n = sections.partition_point(|s| s.address <= target);
    target != 0 && n != 0 && target - sections[n - 1].address < sections[n - 1].size
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Text {
    pub length: u32,
    #[serde(deserialize_with = "crate::bounded::string::<_, MAX_PREVIEW>")]
    pub text: String,
}

mod replay;
pub use replay::Replay;
pub(crate) use replay::Values;

#[cfg(test)]
mod tests;
