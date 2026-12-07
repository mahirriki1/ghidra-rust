//! Built-in types, their names and C spellings, and per-ABI layouts.

use super::layout::{DataOrganization, Layout};

/// A built-in type. Discriminants are part of the canonical encoding and
/// must never be reordered or reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum BuiltinId {
    Void = 0,
    Bool = 1,
    Char = 2,
    SChar = 3,
    UChar = 4,
    Short = 5,
    UShort = 6,
    Int = 7,
    UInt = 8,
    Long = 9,
    ULong = 10,
    LongLong = 11,
    ULongLong = 12,
    WChar = 13,
    Int8 = 14,
    Int16 = 15,
    Int32 = 16,
    Int64 = 17,
    UInt8 = 18,
    UInt16 = 19,
    UInt32 = 20,
    UInt64 = 21,
    IntPtr = 22,
    UIntPtr = 23,
    Float = 24,
    Double = 25,
    LongDouble = 26,
    Undefined1 = 27,
    Undefined2 = 28,
    Undefined4 = 29,
    Undefined8 = 30,
}

use BuiltinId::*;

impl BuiltinId {
    pub const ALL: [BuiltinId; 31] = [
        Void, Bool, Char, SChar, UChar, Short, UShort, Int, UInt, Long, ULong, LongLong, ULongLong,
        WChar, Int8, Int16, Int32, Int64, UInt8, UInt16, UInt32, UInt64, IntPtr, UIntPtr, Float,
        Double, LongDouble, Undefined1, Undefined2, Undefined4, Undefined8,
    ];

    /// The name shown in the type manager, following Ghidra's built-ins.
    pub fn name(self) -> &'static str {
        match self {
            Void => "void",
            Bool => "bool",
            Char => "char",
            SChar => "schar",
            UChar => "uchar",
            Short => "short",
            UShort => "ushort",
            Int => "int",
            UInt => "uint",
            Long => "long",
            ULong => "ulong",
            LongLong => "longlong",
            ULongLong => "ulonglong",
            WChar => "wchar_t",
            Int8 => "int8_t",
            Int16 => "int16_t",
            Int32 => "int32_t",
            Int64 => "int64_t",
            UInt8 => "uint8_t",
            UInt16 => "uint16_t",
            UInt32 => "uint32_t",
            UInt64 => "uint64_t",
            IntPtr => "intptr_t",
            UIntPtr => "uintptr_t",
            Float => "float",
            Double => "double",
            LongDouble => "longdouble",
            Undefined1 => "undefined1",
            Undefined2 => "undefined2",
            Undefined4 => "undefined4",
            Undefined8 => "undefined8",
        }
    }

    pub fn from_name(name: &str) -> Option<BuiltinId> {
        BuiltinId::ALL.into_iter().find(|b| b.name() == name)
    }

    /// A C spelling with the same size and alignment on every supported ABI
    /// (`<stdint.h>`/`<stddef.h>` names where the width is fixed).
    pub fn c_spelling(self) -> &'static str {
        match self {
            Void => "void",
            Bool => "_Bool",
            Char => "char",
            SChar => "signed char",
            UChar | Undefined1 => "unsigned char",
            Short => "short",
            UShort => "unsigned short",
            Int => "int",
            UInt => "unsigned int",
            Long => "long",
            ULong => "unsigned long",
            LongLong => "long long",
            ULongLong => "unsigned long long",
            WChar => "wchar_t",
            Int8 => "int8_t",
            Int16 => "int16_t",
            Int32 => "int32_t",
            Int64 => "int64_t",
            UInt8 => "uint8_t",
            UInt16 | Undefined2 => "uint16_t",
            UInt32 | Undefined4 => "uint32_t",
            UInt64 | Undefined8 => "uint64_t",
            IntPtr => "intptr_t",
            UIntPtr => "uintptr_t",
            Float => "float",
            Double => "double",
            LongDouble => "long double",
        }
    }

    /// Whether a bitfield may use this type as its base.
    pub fn is_integer(self) -> bool {
        !matches!(
            self,
            Void | Float | Double | LongDouble | Undefined1 | Undefined2 | Undefined4 | Undefined8
        )
    }

    /// Size in bytes under `org`; `None` for `void`.
    pub fn size(self, org: &DataOrganization) -> Option<u32> {
        Some(match self {
            Void => return None,
            Bool | Char | SChar | UChar | Int8 | UInt8 | Undefined1 => 1,
            Short | UShort => org.short_size,
            Int | UInt => org.int_size,
            Long | ULong => org.long_size,
            LongLong | ULongLong => org.long_long_size,
            WChar => org.wchar_size,
            Int16 | UInt16 | Undefined2 => 2,
            Int32 | UInt32 | Undefined4 => 4,
            Int64 | UInt64 | Undefined8 => 8,
            IntPtr | UIntPtr => org.pointer_size,
            Float => org.float_size,
            Double => org.double_size,
            LongDouble => org.long_double.0,
        })
    }

    /// Size and alignment under `org` (Ghidra's size/alignment map); `None`
    /// for `void`, which has no by-value layout.
    pub fn layout(self, org: &DataOrganization) -> Option<Layout> {
        let size = self.size(org)?;
        let align = if self == LongDouble {
            org.long_double.1
        } else {
            org.size_alignment(size)
        };
        Some(Layout { size, align })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discriminants_are_stable_and_names_unique() {
        for (i, b) in BuiltinId::ALL.into_iter().enumerate() {
            assert_eq!(b as usize, i);
            assert_eq!(BuiltinId::from_name(b.name()), Some(b));
        }
    }
}
