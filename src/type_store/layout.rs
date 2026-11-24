//! Per-ABI data organisations and the composite packer.
//!
//! The packer ports Ghidra 12.2's `AlignedStructurePacker`,
//! `AlignedComponentPacker`, `CompositeAlignmentHelper`, `BitFieldPackingImpl`
//! and `UnionDataType.repack` (see `NOTICE`). The organisation values mirror the
//! pinned engine's `.cspec` `<data_organization>` blocks; where compilers
//! disagree with a cspec, an explicit correction below records why. Layouts
//! are checked against real compilers in `tests/type_layouts.rs`, never
//! against this port. Only little-endian targets are modelled.

/// Supported ABIs, one per engine language/compiler pair the loader selects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Abi {
    X86Gcc,
    X86Windows,
    X64Gcc,
    X64Windows,
    Aarch64Default,
    Aarch64Windows,
    Aarch64Apple,
}

impl Abi {
    pub const ALL: [Abi; 7] = [
        Abi::X86Gcc,
        Abi::X86Windows,
        Abi::X64Gcc,
        Abi::X64Windows,
        Abi::Aarch64Default,
        Abi::Aarch64Windows,
        Abi::Aarch64Apple,
    ];

    /// The engine language/compiler ID `architecture::Target` selects.
    pub fn language(self) -> &'static str {
        match self {
            Abi::X86Gcc => "x86:LE:32:default:gcc",
            Abi::X86Windows => "x86:LE:32:default:windows",
            Abi::X64Gcc => "x86:LE:64:default:gcc",
            Abi::X64Windows => "x86:LE:64:default:windows",
            Abi::Aarch64Default => "AARCH64:LE:64:v8A:default",
            Abi::Aarch64Windows => "AARCH64:LE:64:v8A:windows",
            Abi::Aarch64Apple => "AARCH64:LE:64:AppleSilicon:default",
        }
    }

    pub fn from_language(language: &str) -> Option<Abi> {
        Abi::ALL.into_iter().find(|abi| abi.language() == language)
    }

    /// The engine compiler specification the organisation mirrors.
    pub fn cspec(self) -> &'static str {
        match self {
            Abi::X86Gcc => "x86gcc.cspec",
            Abi::X86Windows => "x86win.cspec",
            Abi::X64Gcc => "x86-64-gcc.cspec",
            Abi::X64Windows => "x86-64-win.cspec",
            Abi::Aarch64Default => "AARCH64.cspec",
            Abi::Aarch64Windows => "AARCH64_win.cspec",
            Abi::Aarch64Apple => "AARCH64_apple.cspec",
        }
    }

    pub fn organization(self) -> &'static DataOrganization {
        &ORGANIZATIONS[self as usize]
    }
}

/// Ghidra's `BitFieldPacking`, plus one clang/AAPCS knob Ghidra lacks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BitFieldPacking {
    pub use_ms_convention: bool,
    pub type_alignment_enabled: bool,
    pub zero_length_boundary: u32,
    /// AAPCS64 (not Apple): a `:0` bitfield raises the composite's alignment
    /// to its declared type's alignment (clang `UseZeroLengthBitfieldAlignment`).
    /// Ghidra 12.2 has no equivalent; added because the compilers disagree.
    pub zero_length_aligns_composite: bool,
    /// Unnamed bitfields raise the composite's alignment. True for MSVC and
    /// AAPCS64; the Itanium ABI (x86 GCC, Apple) ignores them. Ghidra 12.2
    /// always counts them.
    pub unnamed_aligns_composite: bool,
}

impl BitFieldPacking {
    fn ms(self) -> bool {
        self.use_ms_convention
    }
    fn type_alignment(self) -> bool {
        self.use_ms_convention || self.type_alignment_enabled
    }
    fn zero_boundary(self) -> i64 {
        if self.use_ms_convention {
            0
        } else {
            self.zero_length_boundary as i64
        }
    }
}

/// Ghidra's `DataOrganization` for one ABI. Sizes are in bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataOrganization {
    pub abi: Abi,
    /// `absolute_max_alignment`; 0 means unlimited.
    pub absolute_max_alignment: u32,
    pub machine_alignment: u32,
    pub default_alignment: u32,
    pub default_pointer_alignment: u32,
    pub pointer_size: u32,
    pub wchar_size: u32,
    pub short_size: u32,
    pub int_size: u32,
    pub long_size: u32,
    pub long_long_size: u32,
    pub float_size: u32,
    pub double_size: u32,
    /// The cspec's raw `long_double_size` (encoding size), kept for drift checks.
    pub cspec_long_double_size: u32,
    /// `sizeof`/`_Alignof(long double)` as compilers lay it out.
    pub long_double: (u32, u32),
    /// `(size, alignment)` floor map, sorted by size.
    pub size_alignment: &'static [(u32, u32)],
    pub bitfields: BitFieldPacking,
}

const GCC_BITFIELDS: BitFieldPacking = BitFieldPacking {
    use_ms_convention: false,
    type_alignment_enabled: true,
    zero_length_boundary: 0,
    zero_length_aligns_composite: false,
    unnamed_aligns_composite: false,
};
const MS_BITFIELDS: BitFieldPacking = BitFieldPacking {
    use_ms_convention: true,
    unnamed_aligns_composite: true,
    ..GCC_BITFIELDS
};

const MAP_X86_GCC: &[(u32, u32)] = &[(1, 1), (2, 2), (4, 4), (8, 4), (16, 16)];
const MAP_8: &[(u32, u32)] = &[(1, 1), (2, 2), (4, 4), (8, 8)];
const MAP_16: &[(u32, u32)] = &[(1, 1), (2, 2), (4, 4), (8, 8), (16, 16)];

static ORGANIZATIONS: [DataOrganization; 7] = [
    DataOrganization {
        abi: Abi::X86Gcc,
        absolute_max_alignment: 0,
        machine_alignment: 2,
        default_alignment: 1,
        default_pointer_alignment: 4,
        pointer_size: 4,
        wchar_size: 4,
        short_size: 2,
        int_size: 4,
        long_size: 4,
        long_long_size: 8,
        float_size: 4,
        double_size: 8,
        cspec_long_double_size: 10,
        long_double: (12, 4),
        size_alignment: MAP_X86_GCC,
        bitfields: GCC_BITFIELDS,
    },
    DataOrganization {
        abi: Abi::X86Windows,
        absolute_max_alignment: 0,
        machine_alignment: 8,
        default_alignment: 1,
        default_pointer_alignment: 4,
        pointer_size: 4,
        wchar_size: 2,
        short_size: 2,
        int_size: 4,
        long_size: 4,
        long_long_size: 8,
        float_size: 4,
        double_size: 8,
        cspec_long_double_size: 8,
        long_double: (8, 8),
        size_alignment: MAP_8,
        bitfields: MS_BITFIELDS,
    },
    DataOrganization {
        abi: Abi::X64Gcc,
        absolute_max_alignment: 0,
        machine_alignment: 2,
        default_alignment: 1,
        default_pointer_alignment: 8,
        pointer_size: 8,
        wchar_size: 4,
        short_size: 2,
        int_size: 4,
        long_size: 8,
        long_long_size: 8,
        float_size: 4,
        double_size: 8,
        cspec_long_double_size: 10,
        // Correction: Ghidra aligns the 10-byte x87 type by the 8-byte map
        // entry; SysV x86-64 gives it 16-byte size and alignment.
        long_double: (16, 16),
        size_alignment: MAP_16,
        bitfields: GCC_BITFIELDS,
    },
    DataOrganization {
        abi: Abi::X64Windows,
        absolute_max_alignment: 0,
        machine_alignment: 2,
        default_alignment: 1,
        default_pointer_alignment: 8,
        pointer_size: 8,
        wchar_size: 2,
        short_size: 2,
        int_size: 4,
        long_size: 4,
        long_long_size: 8,
        float_size: 4,
        double_size: 8,
        cspec_long_double_size: 8,
        long_double: (8, 8),
        size_alignment: MAP_8,
        bitfields: MS_BITFIELDS,
    },
    DataOrganization {
        abi: Abi::Aarch64Default,
        absolute_max_alignment: 0,
        machine_alignment: 4,
        default_alignment: 1,
        default_pointer_alignment: 8,
        pointer_size: 8,
        wchar_size: 4,
        short_size: 2,
        int_size: 4,
        long_size: 8,
        long_long_size: 8,
        float_size: 4,
        double_size: 8,
        cspec_long_double_size: 8,
        // Correction: AAPCS64 `long double` is IEEE binary128.
        long_double: (16, 16),
        size_alignment: MAP_16,
        // Correction: AAPCS64 zero-length and unnamed bitfields align the
        // composite.
        bitfields: BitFieldPacking {
            zero_length_aligns_composite: true,
            unnamed_aligns_composite: true,
            ..GCC_BITFIELDS
        },
    },
    DataOrganization {
        abi: Abi::Aarch64Windows,
        absolute_max_alignment: 0,
        machine_alignment: 4,
        default_alignment: 1,
        default_pointer_alignment: 8,
        pointer_size: 8,
        wchar_size: 2,
        short_size: 2,
        int_size: 4,
        long_size: 4,
        long_long_size: 8,
        float_size: 4,
        double_size: 8,
        cspec_long_double_size: 16,
        // Correction: MSVC on ARM64 makes `long double` the same as `double`.
        long_double: (8, 8),
        size_alignment: MAP_16,
        bitfields: MS_BITFIELDS,
    },
    DataOrganization {
        abi: Abi::Aarch64Apple,
        absolute_max_alignment: 0,
        machine_alignment: 4,
        default_alignment: 1,
        default_pointer_alignment: 8,
        pointer_size: 8,
        wchar_size: 4,
        short_size: 2,
        int_size: 4,
        long_size: 8,
        long_long_size: 8,
        float_size: 4,
        double_size: 8,
        cspec_long_double_size: 8,
        long_double: (8, 8),
        size_alignment: MAP_16,
        bitfields: GCC_BITFIELDS,
    },
];

impl DataOrganization {
    /// `getSizeAlignment`: the floor entry of the size/alignment map.
    pub fn size_alignment(&self, size: u32) -> u32 {
        let alignment = self
            .size_alignment
            .iter()
            .rev()
            .find(|(s, _)| *s <= size)
            .map_or(self.default_alignment, |(_, a)| *a);
        match self.absolute_max_alignment {
            0 => alignment,
            max => alignment.min(max),
        }
    }

    /// `getAlignment` for a pointer of `size` bytes.
    pub fn pointer_alignment(&self, size: u32) -> u32 {
        if self.size_alignment.iter().any(|(s, _)| *s == size) {
            self.size_alignment(size)
        } else {
            self.default_pointer_alignment
        }
    }
}

/// Size and alignment of a complete type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub size: u32,
    pub align: u32,
}

/// Ghidra's packing modes (`PackingType`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Packing {
    /// Explicit offsets and size, as Ghidra imports DWARF and PDB.
    Disabled,
    /// The ABI's natural packing.
    Default,
    /// `#pragma pack(n)`, n in 1, 2, 4, 8, 16.
    Value(u8),
}

/// Ghidra's minimum-alignment modes (`AlignmentType`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Alignment {
    Default,
    /// Ghidra's machine alignment (the cspec value; no compiler spelling).
    Machine,
    /// Minimum alignment, a power of two up to 4096.
    Explicit(u32),
}

/// One member as the packer sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Member {
    /// A complete type; `size` 0 is a flexible array. `required` is the
    /// alignment explicit attributes force on it (MSVC keeps it under
    /// `#pragma pack`; 1 if none).
    Plain {
        size: u32,
        align: u32,
        required: u32,
    },
    /// A bitfield of `width` bits (0 for `:0`) on an integer base type.
    /// Unnamed bitfields do not align GCC composites (Itanium ABI).
    Bits {
        width: u8,
        base_size: u32,
        base_align: u32,
        named: bool,
    },
}

/// A member's placement: byte offset, storage bytes, and the least
/// significant bit within the first storage byte for bitfields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placement {
    pub offset: u32,
    pub length: u32,
    pub first_bit: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompositeLayout {
    pub layout: Layout,
    pub members: Vec<Placement>,
}

fn aligned_offset(alignment: i64, offset: i64) -> i64 {
    if alignment <= 0 {
        return offset;
    }
    offset.div_euclid(alignment) * alignment
        + if offset.rem_euclid(alignment) == 0 {
            0
        } else {
            alignment
        }
}

fn gcd(mut a: i64, mut b: i64) -> i64 {
    // Same recursion (and sign behaviour) as Ghidra's getGreatestCommonDenominator.
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

fn lcm(a: i64, b: i64) -> i64 {
    let g = gcd(a, b);
    if g == 0 { 0 } else { (a / g) * b }
}

/// `CompositeAlignmentHelper.getPackedAlignment`.
fn packed_alignment(alignment: i64, pack: i64) -> i64 {
    if pack > 0 && pack < alignment {
        pack
    } else {
        alignment
    }
}

fn pack_value(packing: Packing) -> i64 {
    match packing {
        Packing::Value(n) => n as i64,
        _ => 0,
    }
}

fn minimum_alignment(alignment: Alignment, org: &DataOrganization) -> Option<i64> {
    match alignment {
        Alignment::Default => None,
        Alignment::Machine => Some(org.machine_alignment as i64),
        Alignment::Explicit(n) => Some(n as i64),
    }
}

#[derive(Clone, Copy)]
struct Comp {
    member: Member,
    offset: i64,
    length: i64,
    bit_offset: i64,
}

impl Comp {
    fn is_bitfield(&self) -> bool {
        matches!(self.member, Member::Bits { .. })
    }
    fn is_zero(&self) -> bool {
        matches!(self.member, Member::Bits { width: 0, .. })
    }
    fn bits(&self) -> (i64, i64, i64) {
        match self.member {
            Member::Bits {
                width,
                base_size,
                base_align,
                ..
            } => {
                // BitFieldDataType.getEffectiveBitSize
                (
                    (width as i64).min(8 * base_size as i64),
                    base_size as i64,
                    base_align as i64,
                )
            }
            Member::Plain { .. } => unreachable!("bitfield expected"),
        }
    }
}

/// `AlignedComponentPacker`, little-endian.
struct Packer<'a> {
    org: &'a DataOrganization,
    bf: BitFieldPacking,
    pack: i64,
    comps: Vec<Comp>,
    zero_alignment: i64,
    last_alignment: i64,
    group_offset: i64,
    last: Option<usize>,
    default_alignment: i64,
    /// Largest MSVC required alignment among members.
    required: i64,
    /// A non-final `:0` waits for the next member to be placed.
    pending_zero: bool,
    pending_base_align: i64,
    /// `:0`s merged into the pending one before them: (index, pending index).
    merged: Vec<(usize, usize)>,
}

impl Packer<'_> {
    fn add(&mut self, i: usize, is_last: bool) {
        if self.pending_zero && self.comps[i].is_zero() {
            // Deviation from Ghidra, which measures the second of two
            // consecutive `:0`s from the unplaced first one: merge them. GCC
            // honours the strictest; MSVC ignores the second.
            let first = self.last.expect("pending zero-length bitfield");
            self.merged.push((i, first));
            if !self.bf.ms() {
                let base_align = self.comps[i].bits().2;
                self.zero_alignment = self
                    .zero_alignment
                    .max(self.zero_alignment_for(base_align, false));
                self.pending_base_align = self.pending_base_align.max(base_align);
            }
            if is_last {
                self.trailing_zero(first, self.zero_alignment, self.pending_base_align);
            }
        } else {
            if !self.pack_component(i) {
                self.init_group(i, is_last);
            }
            self.last = Some(i);
        }
        self.default_alignment = self.component_alignment_lcm(self.default_alignment);
    }

    /// A `:0` that ends the composite. Deviation from Ghidra, matching the
    /// compilers: GCC pads to the unpacked type alignment without raising
    /// the composite's alignment; MSVC pads to the packed alignment and
    /// conveys it, or ignores the field entirely after a non-bitfield.
    fn trailing_zero(&mut self, i: usize, alignment: i64, base_align: i64) {
        let (offset, conveyed) = if alignment < 0 {
            (self.group_offset, 1)
        } else if self.bf.ms() {
            (aligned_offset(alignment, self.group_offset), alignment)
        } else {
            (aligned_offset(base_align, self.group_offset), 1)
        };
        self.update(i, offset, 0, conveyed);
        self.group_offset = -1;
        self.pending_zero = false;
    }

    fn length(&self) -> i64 {
        let Some(last) = self.last.map(|i| self.comps[i]) else {
            return 0;
        };
        if self.group_offset >= 0 && last.is_bitfield() && self.bf.ms() {
            return self.group_offset + last.bits().1;
        }
        let mut offset = last.offset + last.length;
        if !self.bf.ms() && last.is_zero() {
            offset = aligned_offset(last.bits().2, offset);
        }
        offset
    }

    fn bitfield_alignment(&self, base_align: i64) -> i64 {
        if !self.bf.ms() && self.pack != 0 {
            // GCC always uses 1 when packing regardless of pack value.
            return 1;
        }
        packed_alignment(base_align, self.pack)
    }

    fn ignored_zero(&self) -> bool {
        self.bf.ms() && !self.last.is_some_and(|i| self.comps[i].is_bitfield())
    }

    fn zero_alignment_for(&self, base_align: i64, is_last: bool) -> i64 {
        if self.ignored_zero() {
            return -1;
        }
        if !self.bf.type_alignment() {
            let boundary = self.bf.zero_boundary();
            return if boundary > 0 { boundary } else { 1 };
        }
        // GCC ignores the pack value for `:0` alignment except at the end.
        let pack = if !self.bf.ms() && !is_last {
            -1
        } else {
            self.pack
        };
        packed_alignment(base_align, pack)
    }

    fn init_group(&mut self, i: usize, is_last: bool) {
        self.group_offset = self.length();
        self.last_alignment = 1;
        let comp = self.comps[i];
        if comp.is_zero() {
            let base_align = comp.bits().2;
            let alignment = self.zero_alignment_for(base_align, is_last);
            self.comps[i].bit_offset = 0;
            if is_last {
                self.trailing_zero(i, alignment, base_align);
            } else {
                self.pending_zero = true;
                self.pending_base_align = base_align;
                self.zero_alignment = alignment;
                if self.bf.ms() {
                    self.last_alignment = alignment;
                }
            }
        } else if comp.is_bitfield() {
            self.last = None;
            self.pack_bitfield(i);
        } else {
            self.last = None;
            let group = self.group_offset;
            self.pack_plain(i, group);
        }
    }

    /// Places a deferred `:0` once the next member's alignment is known.
    /// `conveyed` is what the composite's alignment learns from it.
    fn adjust_zero(&mut self, minimum_alignment: i64, conveyed: i64) {
        let min_offset = aligned_offset(minimum_alignment, self.group_offset);
        let zero_offset = aligned_offset(self.zero_alignment, self.group_offset);
        self.group_offset = min_offset.max(zero_offset);
        let last = self.last.expect("zero-length bitfield");
        let group = self.group_offset;
        self.update(last, group, 0, conveyed);
        self.pending_zero = false;
    }

    fn pack_component(&mut self, i: usize) -> bool {
        let comp = self.comps[i];
        let Some(last) = self.last.map(|l| self.comps[l]) else {
            return false;
        };
        if comp.is_zero() {
            return false;
        }
        if comp.is_bitfield() {
            if !last.is_zero()
                && self.bf.ms()
                && (!last.is_bitfield() || comp.bits().1 != last.bits().1)
            {
                return false;
            }
            self.pack_bitfield(i);
            return true;
        }
        if !last.is_zero() && self.bf.ms() {
            return false;
        }
        let offset = if last.is_zero() {
            self.group_offset
        } else {
            last.offset + last.length
        };
        self.pack_plain(i, offset);
        true
    }

    fn pack_plain(&mut self, i: usize, min_offset: i64) {
        let Member::Plain {
            size,
            align,
            required,
        } = self.comps[i].member
        else {
            unreachable!("plain member expected")
        };
        let mut alignment = packed_alignment(align as i64, self.pack);
        if self.bf.ms() {
            // Deviation from Ghidra: `__declspec(align)` survives `#pragma pack`.
            alignment = alignment.max(required as i64);
            self.required = self.required.max(required as i64);
        }
        let offset = if self.last.is_some_and(|l| self.comps[l].is_zero()) {
            self.adjust_zero(alignment, alignment);
            self.group_offset
        } else {
            let offset = aligned_offset(alignment, min_offset);
            if self.last.is_none() {
                self.group_offset = offset;
            }
            offset
        };
        self.update(i, offset, size as i64, alignment);
    }

    fn pack_bitfield(&mut self, i: usize) {
        let (bit_size, base_size, base_align) = self.comps[i].bits();
        let last = self.last.map(|l| self.comps[l]);
        if last.is_some_and(|l| l.is_zero()) {
            if self.bf.ms() {
                let alignment = self.bitfield_alignment(base_align);
                self.adjust_zero(alignment, alignment);
            } else {
                // Deviation from Ghidra: GCC places the bitfield after a `:0`
                // at the `:0` type's alignment but does not convey it.
                self.adjust_zero(self.zero_alignment, 1);
            }
        }
        let mut alignment = packed_alignment(base_align, self.pack);
        // Deviation from Ghidra: unnamed Itanium bitfields convey no alignment.
        let conveys = self.bf.unnamed_aligns_composite
            || matches!(self.comps[i].member, Member::Bits { named: true, .. });
        if conveys {
            self.last_alignment = self.last_alignment.max(alignment);
        }
        let offset;
        let mut bits_consumed = 0;
        match last {
            None => {
                offset = aligned_offset(alignment, self.group_offset);
                self.group_offset = offset;
            }
            Some(l) if l.is_zero() => {
                let mut start = self.group_offset;
                // Deviation from Ghidra: GCC still keeps the bitfield after a
                // `:0` inside one unit of its type unless packing is in effect.
                if !self.bf.ms() && self.pack == 0 {
                    let byte_size = (bit_size + 7) / 8;
                    let aligned_base = aligned_offset(alignment, start) - alignment;
                    if (start % alignment != 0 || byte_size > base_size)
                        && start + byte_size > aligned_base + base_size
                    {
                        start = aligned_offset(alignment, start + 1);
                        self.group_offset = start;
                    }
                }
                offset = start;
            }
            Some(l) if self.bf.ms() && l.is_bitfield() && self.group_offset >= 0 => {
                // Deviation from Ghidra, matching MSVC under any packing: a
                // bitfield shares the current unit of its type only if all
                // its bits fit; otherwise a new unit starts after this one.
                alignment = self.bitfield_alignment(base_align);
                let unit = self.group_offset;
                let used = (l.offset - unit) * 8 + l.bit_offset + l.bits().0;
                if used + bit_size <= 8 * base_size {
                    offset = unit + used / 8;
                    bits_consumed = used % 8;
                } else {
                    offset = aligned_offset(alignment, unit + base_size);
                    self.group_offset = offset;
                }
            }
            Some(l) => {
                alignment = self.bitfield_alignment(base_align);
                let mut start;
                let mut last_base = None;
                if l.is_bitfield() {
                    let (last_bits, last_base_size, _) = l.bits();
                    last_base = Some(last_base_size);
                    start = l.offset + l.length - 1;
                    bits_consumed = (last_bits + l.bit_offset) % 8;
                    if bits_consumed == 0 {
                        start += 1;
                    }
                } else {
                    start = l.offset + l.length;
                }
                let byte_size = (bit_size + bits_consumed + 7) / 8;
                let mut end = start + byte_size - 1;
                // With `#pragma pack`, GCC never pads to keep a bitfield
                // inside one allocation unit (clang: no `AllowPadding`).
                let gcc_packed = !self.bf.ms() && self.pack != 0;
                if !gcc_packed && (start % alignment != 0 || byte_size > base_size) {
                    let aligned_base = aligned_offset(alignment, start) - alignment;
                    if end >= aligned_base + base_size {
                        start = aligned_offset(alignment, start + 1);
                        end = start + byte_size - 1;
                        bits_consumed = 0;
                    }
                }
                if let Some(last_base) = last_base
                    && self.group_offset >= 0
                    && end >= self.group_offset + last_base
                {
                    self.group_offset = if self.bf.ms() { start } else { -1 };
                }
                offset = start;
            }
        }
        self.comps[i].bit_offset = bits_consumed;
        let byte_size = (bit_size + bits_consumed + 7) / 8;
        self.update(i, offset, byte_size, if conveys { alignment } else { 1 });
    }

    fn update(&mut self, i: usize, offset: i64, length: i64, alignment: i64) {
        self.comps[i].offset = offset;
        self.comps[i].length = length;
        self.last_alignment = self.last_alignment.max(alignment);
    }

    fn component_alignment_lcm(&self, acc: i64) -> i64 {
        if self.last_alignment == 0 {
            return 0;
        }
        let mut alignment = self.last_alignment;
        if self.pack > 0 && alignment > self.pack {
            alignment = self.pack;
        }
        lcm(acc, alignment)
    }
}

fn finish(comps: Vec<Comp>, size: i64, align: i64) -> Result<CompositeLayout, String> {
    let limit = super::MAX_TYPE_SIZE as i64;
    if !(0..=limit).contains(&size) || !(1..=limit).contains(&align) {
        return Err(format!(
            "Composite layout exceeds the {} MiB type size limit",
            limit >> 20
        ));
    }
    let members = comps
        .iter()
        .map(|c| Placement {
            offset: c.offset as u32,
            length: c.length as u32,
            first_bit: c.bit_offset as u8,
        })
        .collect();
    Ok(CompositeLayout {
        layout: Layout {
            size: size as u32,
            align: align as u32,
        },
        members,
    })
}

/// `AlignedStructurePacker.pack` for a packed (`Default`/`Value`) structure.
pub fn pack_struct(
    members: &[Member],
    packing: Packing,
    alignment: Alignment,
    org: &DataOrganization,
) -> Result<CompositeLayout, String> {
    debug_assert!(packing != Packing::Disabled);
    let mut packer = Packer {
        org,
        bf: org.bitfields,
        pack: pack_value(packing),
        comps: members
            .iter()
            .map(|&member| Comp {
                member,
                offset: 0,
                length: 0,
                bit_offset: 0,
            })
            .collect(),
        zero_alignment: 0,
        last_alignment: 0,
        group_offset: -1,
        last: None,
        default_alignment: 1,
        required: 1,
        pending_zero: false,
        pending_base_align: 1,
        merged: Vec::new(),
    };
    for i in 0..members.len() {
        packer.add(i, i + 1 == members.len());
    }
    for (i, first) in std::mem::take(&mut packer.merged) {
        packer.comps[i].offset = packer.comps[first].offset;
    }
    let mut align = packer.default_alignment;
    if org.bitfields.zero_length_aligns_composite {
        // AAPCS64: every `:0` conveys its declared type's alignment, even
        // under `#pragma pack`.
        for comp in packer.comps.iter().filter(|c| c.is_zero()) {
            align = lcm(align, comp.bits().2);
        }
    }
    if let Some(min) = minimum_alignment(alignment, packer.org) {
        align = align.max(min);
    }
    align = align.max(packer.required);
    let mut size = packer.length();
    if size != 0 {
        size = aligned_offset(align, size);
    }
    finish(packer.comps, size, align)
}

/// `UnionDataType.repack` with `CompositeAlignmentHelper.getAlignment`,
/// corrected where compilers disagree with Ghidra 12.2 (noted inline).
pub fn pack_union(
    members: &[Member],
    packing: Packing,
    alignment: Alignment,
    org: &DataOrganization,
) -> Result<CompositeLayout, String> {
    debug_assert!(packing != Packing::Disabled);
    let bf = org.bitfields;
    let pack = pack_value(packing);
    let mut size = 0;
    let mut align = 1;
    let mut required = 1;
    let mut comps = Vec::with_capacity(members.len());
    let mut after_bitfield = false;
    for &member in members {
        let mut comp = Comp {
            member,
            offset: 0,
            length: 0,
            bit_offset: 0,
        };
        match member {
            Member::Plain {
                size: length,
                align: member_align,
                required: member_required,
            } => {
                comp.length = length as i64;
                size = size.max(length as i64);
                let mut a = packed_alignment(member_align as i64, pack);
                if bf.ms() {
                    a = a.max(member_required as i64);
                    required = required.max(member_required as i64);
                }
                align = lcm(align, a);
                after_bitfield = false;
            }
            Member::Bits {
                width,
                base_size,
                base_align,
                named,
            } => {
                let bits = (width as i64).min(8 * base_size as i64);
                if bits == 0 {
                    // GCC ignores `:0` in unions; AAPCS64 still conveys its
                    // type alignment. MSVC sizes the union by the `:0` type
                    // only right after a non-zero bitfield (clang's MS layout).
                    if bf.ms() && after_bitfield {
                        size = size.max(base_size as i64);
                    }
                    if bf.zero_length_aligns_composite {
                        align = lcm(align, base_align as i64);
                    }
                } else {
                    comp.length = (bits + 7) / 8;
                    if bf.ms() {
                        // MSVC allocates the whole type but ignores bitfield
                        // alignment in unions; Ghidra counts the alignment.
                        size = size.max(base_size as i64);
                    } else {
                        // GCC allocates only the bytes the bits need; Ghidra
                        // uses the type size.
                        size = size.max(comp.length);
                        if named || bf.unnamed_aligns_composite {
                            align = lcm(align, packed_alignment(base_align as i64, pack));
                        }
                    }
                }
                after_bitfield = bits != 0;
            }
        }
        comps.push(comp);
    }
    if let Some(min) = minimum_alignment(alignment, org)
        && align % min != 0
    {
        align = lcm(align, min);
    }
    if org.absolute_max_alignment != 0 {
        align = align.min(org.absolute_max_alignment as i64);
    }
    align = align.max(required);
    size = aligned_offset(align, size);
    finish(comps, size, align)
}

/// Alignment of a composite whose packing is disabled (Ghidra's
/// non-packed alignment).
pub fn unpacked_alignment(alignment: Alignment, org: &DataOrganization) -> u32 {
    minimum_alignment(alignment, org).map_or(1, |a| a as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghidra_decompiler::embedded_languages::EMBEDDED_FILES;

    fn embedded(path: &str) -> &'static str {
        let file = EMBEDDED_FILES
            .iter()
            .find(|f| f.path == path)
            .unwrap_or_else(|| panic!("engine does not embed {path}"));
        std::str::from_utf8(file.data).expect("UTF-8 spec")
    }

    fn attribute<'t>(tag: &'t str, name: &str) -> Option<&'t str> {
        let start = tag.find(&format!("{name}=\""))? + name.len() + 2;
        tag[start..].split('"').next()
    }

    /// The organisation must mirror the engine's own cspec, so an engine
    /// update that changes one is noticed here. Corrections are listed.
    #[test]
    fn organisations_mirror_the_engine_cspecs() {
        for abi in Abi::ALL {
            let org = abi.organization();
            let (language, compiler) = abi.language().rsplit_once(':').expect("language:compiler");
            let ldefs = EMBEDDED_FILES
                .iter()
                .filter(|f| f.path.ends_with(".ldefs"))
                .map(|f| std::str::from_utf8(f.data).expect("UTF-8 ldefs"))
                .find_map(|text| {
                    let at = text.find(&format!("id=\"{language}\""))?;
                    Some(&text[at..at + text[at..].find("</language>")?])
                })
                .unwrap_or_else(|| panic!("{language} is not in the engine's ldefs"));
            let spec = ldefs
                .split("<compiler ")
                .skip(1)
                .find(|c| attribute(c, "id") == Some(compiler))
                .and_then(|c| attribute(c, "spec"))
                .expect("compiler entry");
            assert_eq!(spec, abi.cspec(), "{abi:?}");

            let cspec = embedded(abi.cspec());
            let start = cspec
                .find("<data_organization>")
                .expect("data organisation");
            let block =
                &cspec[start..start + cspec[start..].find("</data_organization>").expect("end")];
            let value = |tag: &str, default: u32| {
                block
                    .find(&format!("<{tag} "))
                    .and_then(|at| attribute(&block[at..], "value"))
                    .map_or(default, |v| v.parse().expect("number"))
            };
            // Ghidra DataOrganizationImpl defaults apply to absent elements.
            let mirrored = [
                (
                    value("absolute_max_alignment", 0),
                    org.absolute_max_alignment,
                ),
                (value("machine_alignment", 8), org.machine_alignment),
                (value("default_alignment", 1), org.default_alignment),
                (
                    value("default_pointer_alignment", 4),
                    org.default_pointer_alignment,
                ),
                (value("pointer_size", 4), org.pointer_size),
                (value("wchar_size", 2), org.wchar_size),
                (value("short_size", 2), org.short_size),
                (value("integer_size", 4), org.int_size),
                (value("long_size", 4), org.long_size),
                (value("long_long_size", 8), org.long_long_size),
                (value("float_size", 4), org.float_size),
                (value("double_size", 8), org.double_size),
                (value("long_double_size", 8), org.cspec_long_double_size),
            ];
            for (i, (cspec, ours)) in mirrored.into_iter().enumerate() {
                assert_eq!(cspec, ours, "{abi:?} value {i}");
            }
            let map: Vec<(u32, u32)> = block
                .split("<entry ")
                .skip(1)
                .map(|e| {
                    let n = |a| attribute(e, a).expect("entry").parse().expect("number");
                    (n("size"), n("alignment"))
                })
                .collect();
            assert_eq!(map, org.size_alignment, "{abi:?}");
            let ms = block.contains("<use_MS_convention value=\"true\"");
            assert_eq!(ms, org.bitfields.use_ms_convention, "{abi:?}");
            assert!(
                !block.contains("type_alignment_enabled")
                    && !block.contains("zero_length_boundary")
            );
        }
    }

    #[test]
    fn languages_round_trip() {
        for abi in Abi::ALL {
            assert_eq!(Abi::from_language(abi.language()), Some(abi));
            assert_eq!(abi.organization().abi, abi);
        }
        assert_eq!(Abi::from_language("x86:LE:16:Real Mode:default"), None);
    }
}
