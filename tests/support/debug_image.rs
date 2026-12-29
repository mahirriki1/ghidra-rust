//! Original type-only DWARF 5 for the linked AArch64 ELF fixture. Construct
//! records directly so malformed references and a missing child terminator
//! are reproducible without relying on a compiler to emit invalid data.
#[allow(dead_code)]
#[path = "../common/mod.rs"]
mod common;

// Abbreviation codes 1..7: compilation unit, unsigned base, class,
// aligned member, expression member, enum with base, and enumerator.
// 8..12: function type, argument, pointer, ellipsis, unspecified prototype.
#[rustfmt::skip]
const ABBREV: &[u8] = &[
    1, 0x11, 1, 0, 0,
    2, 0x24, 0, 0x0b, 0x0b, 0x3e, 0x0b, 0, 0,
    3, 0x02, 1, 0x03, 8, 0x0b, 0x0b, 0, 0,
    4, 0x0d, 0, 0x03, 8, 0x49, 0x13, 0x38, 0x0b, 0x88, 1, 0x0b, 0, 0,
    5, 0x0d, 0, 0x03, 8, 0x49, 0x13, 0x38, 0x18, 0, 0,
    6, 0x04, 1, 0x03, 8, 0x0b, 0x0b, 0x3e, 0x0b, 0x49, 0x13, 0, 0,
    7, 0x28, 0, 0x03, 8, 0x1c, 0x0b, 0, 0,
    8, 0x15, 1, 0x49, 0x13, 0x27, 0x19, 0, 0,
    9, 0x05, 0, 0x49, 0x13, 0, 0,
    10, 0x0f, 0, 0x49, 0x13, 0, 0,
    11, 0x18, 0, 0, 0,
    12, 0x15, 1, 0x49, 0x13, 0, 0,
    0,
];

pub fn elf() -> Vec<u8> {
    let header = [0, 0, 0, 0, 5, 0, 1, 8, 0, 0, 0, 0, 1];
    let mut unit = header.to_vec();
    let base = unit.len() as u32;
    unit.extend_from_slice(&[2, 4, 7]);
    for (name, ty, alignment) in [
        ("Shelf", base, 16),
        ("InvalidAlignment", base, 3),
        ("InsideAttribute", base + 1, 4),
    ] {
        unit.push(3);
        unit.extend_from_slice(name.as_bytes());
        unit.extend_from_slice(b"\0\x20\x04value\0");
        unit.extend_from_slice(&ty.to_le_bytes());
        unit.extend_from_slice(&[16, alignment, 0]);
    }
    for (name, expression) in [
        ("Counter", &[0x23_u8, 8][..]), // DW_OP_plus_uconst
        ("Indirect", &[0x06][..]),      // DW_OP_deref
        ("ExtraOp", &[0x23, 8, 0x06][..]),
    ] {
        unit.push(3);
        unit.extend_from_slice(name.as_bytes());
        unit.extend_from_slice(b"\0\x0c\x05count\0");
        unit.extend_from_slice(&base.to_le_bytes());
        unit.push(expression.len() as u8);
        unit.extend_from_slice(expression);
        unit.push(0);
    }
    for (name, tag, variadic) in [
        ("Handler", 8, false),
        ("VarArgs", 8, true),
        ("Unspecified", 12, false),
    ] {
        let callback = unit.len() as u32;
        unit.push(tag);
        unit.extend_from_slice(&base.to_le_bytes());
        if tag == 8 {
            unit.push(9);
            unit.extend_from_slice(&base.to_le_bytes());
        }
        if variadic {
            unit.push(11);
        }
        unit.push(0);
        let pointer = unit.len() as u32;
        unit.push(10);
        unit.extend_from_slice(&callback.to_le_bytes());
        unit.push(3);
        unit.extend_from_slice(name.as_bytes());
        unit.extend_from_slice(b"\0\x08\x04invoke\0");
        unit.extend_from_slice(&pointer.to_le_bytes());
        unit.extend_from_slice(&[0, 8, 0]);
    }
    // Encoded width conflicts with the referenced unsigned 32-bit base.
    unit.extend_from_slice(b"\x06WrongBase\0\x02\x07");
    unit.extend_from_slice(&base.to_le_bytes());
    unit.extend_from_slice(b"\x07OK\0\x01\0\0");
    let length = (unit.len() - 4) as u32;
    unit[..4].copy_from_slice(&length.to_le_bytes());

    let mut damaged = header.to_vec();
    damaged.extend_from_slice(b"\x03Unfinished\0\x08");
    let length = (damaged.len() - 4) as u32;
    damaged[..4].copy_from_slice(&length.to_le_bytes());
    unit.extend(damaged);
    common::replace_elf_dwarf(common::dwarf_prototype(false, 0).0, &unit, ABBREV)
}
