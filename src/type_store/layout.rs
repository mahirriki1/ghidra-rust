//! Per-ABI data organisations and the composite packer.
//!
//! The packer ports Ghidra 12.2's `AlignedStructurePacker`,
//! `AlignedComponentPacker`, `CompositeAlignmentHelper`, `BitFieldPackingImpl`
//! and `UnionDataType.repack` (see `NOTICE`). The organisation values mirror the
//! pinned engine's `.cspec` `<data_organization>` blocks; where compilers
//! disagree with a cspec, an explicit correction below records why. Layouts
//! are checked against real compilers in `tests/type_layouts.rs`, never
//! against this port. Only little-endian targets are modelled.

/// Supported type-layout ABIs. Each is selected by binary container and
/// architecture ([`Abi::for_container`]); several can share one engine
/// language (i386 ELF and Mach-O both use `x86:LE:32:default:gcc`).
#[derive(
    serde::Serialize, serde::Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord,
)]
#[serde(rename_all = "snake_case")]
pub enum Abi {
    X86Gcc,
    /// Thin i386 Mach-O: the i686 GCC organisation with Darwin's 16-byte
    /// `long double`.
    X86Darwin,
    X86Windows,
    X64Gcc,
    X64Windows,
    Aarch64Default,
    Aarch64Windows,
    Aarch64Apple,
    /// Thin x86-64 Mach-O. Keep the container in library and source identities
    /// even when the supported LP64 layouts agree with ELF.
    X64Darwin,
    /// RVC-capable ELF, double-precision hardware floating point.
    Riscv32D,
    Riscv64D,
}

impl Abi {
    pub const ALL: [Abi; 11] = [
        Abi::X86Gcc,
        Abi::X86Darwin,
        Abi::X86Windows,
        Abi::X64Gcc,
        Abi::X64Windows,
        Abi::Aarch64Default,
        Abi::Aarch64Windows,
        Abi::Aarch64Apple,
        Abi::X64Darwin,
        Abi::Riscv32D,
        Abi::Riscv64D,
    ];

    /// The layout ABI of an accepted binary: `architecture` is the display
    /// name `architecture::Target` reports (`x86`, `x86-64`, `AArch64`).
    /// Combinations without a compiler-checked organisation are rejected
    /// rather than given another container's layout.
    pub fn for_container(architecture: &str, format: object::BinaryFormat) -> Result<Abi, String> {
        use object::BinaryFormat::{Elf, MachO, Pe};
        Ok(match (architecture, format) {
            ("x86", Elf) => Abi::X86Gcc,
            ("x86", MachO) => Abi::X86Darwin,
            ("x86", Pe) => Abi::X86Windows,
            ("x86-64", Elf) => Abi::X64Gcc,
            ("x86-64", MachO) => Abi::X64Darwin,
            ("x86-64", Pe) => Abi::X64Windows,
            ("AArch64", Elf) => Abi::Aarch64Default,
            ("AArch64", Pe) => Abi::Aarch64Windows,
            ("AArch64" | crate::architecture::ARM64E | crate::architecture::ARM64_V8, MachO) => {
                Abi::Aarch64Apple
            }
            (crate::architecture::RV32, Elf) => Abi::Riscv32D,
            (crate::architecture::RV64, Elf) => Abi::Riscv64D,
            (architecture, format) => {
                return Err(format!(
                    "Type layouts for {architecture} {format:?} binaries are not supported yet"
                ));
            }
        })
    }

    /// The engine language/compiler ID `architecture::Target` selects for
    /// this ABI's container.
    pub fn language(self) -> &'static str {
        match self {
            Abi::X86Gcc | Abi::X86Darwin => "x86:LE:32:default:gcc",
            Abi::X86Windows => "x86:LE:32:default:windows",
            Abi::X64Gcc | Abi::X64Darwin => "x86:LE:64:default:gcc",
            Abi::X64Windows => "x86:LE:64:default:windows",
            Abi::Aarch64Default => "AARCH64:LE:64:v8A:default",
            Abi::Aarch64Windows => "AARCH64:LE:64:v8A:windows",
            Abi::Aarch64Apple => "AARCH64:LE:64:AppleSilicon:default",
            Abi::Riscv32D => "RISCV:LE:32:default:gcc",
            Abi::Riscv64D => "RISCV:LE:64:default:gcc",
        }
    }

    /// The engine compiler specification the organisation mirrors.
    pub fn cspec(self) -> &'static str {
        match self {
            Abi::X86Gcc | Abi::X86Darwin => "x86gcc.cspec",
            Abi::X86Windows => "x86win.cspec",
            Abi::X64Gcc | Abi::X64Darwin => "x86-64-gcc.cspec",
            Abi::X64Windows => "x86-64-win.cspec",
            Abi::Aarch64Default => "AARCH64.cspec",
            Abi::Aarch64Windows => "AARCH64_win.cspec",
            Abi::Aarch64Apple => "AARCH64_apple.cspec",
            Abi::Riscv32D => "riscv32-fp.cspec",
            Abi::Riscv64D => "riscv64-fp.cspec",
        }
    }

    pub fn organization(self) -> &'static DataOrganization {
        &ORGANIZATIONS[self as usize]
    }
}

/// Ghidra's `BitFieldPacking`, plus clang/AAPCS knobs Ghidra lacks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BitFieldPacking {
    pub(super) use_ms_convention: bool,
    pub(super) type_alignment_enabled: bool,
    pub(super) zero_length_boundary: u32,
    /// AAPCS64 (not Apple): a `:0` bitfield raises the composite's alignment
    /// to its declared type's alignment (clang `UseZeroLengthBitfieldAlignment`).
    /// Ghidra 12.2 has no equivalent; added because the compilers disagree.
    pub(super) zero_length_aligns_composite: bool,
    /// Unnamed bitfields raise the composite's alignment. True for MSVC and
    /// AAPCS64; the Itanium ABI (x86 GCC, Apple) ignores them. Ghidra 12.2
    /// always counts them.
    pub(super) unnamed_aligns_composite: bool,
}

impl BitFieldPacking {
    pub fn uses_ms_convention(self) -> bool {
        self.use_ms_convention
    }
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

/// How explicit alignment survives `#pragma pack` in an enclosing record,
/// for computed records; explicit layouts store their floor
/// ([`super::Composite::align_floor`]). Ghidra 12.2 has no equivalent: it
/// lets packing lower every alignment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AlignFloor {
    /// GCC and clang outside MS mode: `#pragma pack` caps every member,
    /// including explicitly aligned ones.
    None,
    /// Clang's MS emulation (the only oracle for Windows on ARM64): a type
    /// with an alignment attribute keeps its whole alignment, and a member
    /// attribute keeps its requested value.
    WholeType,
    /// Native `cl` (x86 and x64): a `__declspec(align(N))` keeps N itself as
    /// a floor under `#pragma pack`, even when N is below the natural
    /// alignment (measured with `cl` 19.44: `align(2)` on a `long long`
    /// member under `pack(1)` lands at offset 2).
    Request,
}

/// Ghidra's `DataOrganization` for one ABI. Sizes are in bytes. Values are
/// fixed per [`Abi`]; callers read them but cannot construct or change one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataOrganization {
    pub(super) abi: Abi,
    /// `absolute_max_alignment`; 0 means unlimited.
    pub(super) absolute_max_alignment: u32,
    pub(super) machine_alignment: u32,
    pub(super) default_alignment: u32,
    pub(super) default_pointer_alignment: u32,
    pub(super) pointer_size: u32,
    pub(super) wchar_size: u32,
    pub(super) short_size: u32,
    pub(super) int_size: u32,
    pub(super) long_size: u32,
    pub(super) long_long_size: u32,
    pub(super) float_size: u32,
    pub(super) double_size: u32,
    /// The cspec's raw `long_double_size` (encoding size), kept for drift checks.
    pub(super) cspec_long_double_size: u32,
    /// `sizeof`/`_Alignof(long double)` as compilers lay it out.
    pub(super) long_double: (u32, u32),
    /// `(size, alignment)` floor map, sorted by size.
    pub(super) size_alignment: &'static [(u32, u32)],
    pub(super) bitfields: BitFieldPacking,
    pub(super) align_floor: AlignFloor,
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

const X86_GCC: DataOrganization = DataOrganization {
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
    align_floor: AlignFloor::None,
};

const X64_GCC: DataOrganization = DataOrganization {
    abi: Abi::X64Gcc,
    // Both SysV and Darwin use LP64 and store the 10-byte x87 value in
    // a 16-byte, 16-aligned slot. Check each independently with Clang.
    default_pointer_alignment: 8,
    pointer_size: 8,
    long_size: 8,
    long_double: (16, 16),
    size_alignment: MAP_16,
    ..X86_GCC
};

static ORGANIZATIONS: [DataOrganization; Abi::ALL.len()] = [
    X86_GCC,
    DataOrganization {
        abi: Abi::X86Darwin,
        // Correction: i386 Darwin gives `long double` 16-byte size and
        // alignment; everything else follows the i686 GCC organisation.
        long_double: (16, 16),
        ..X86_GCC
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
        align_floor: AlignFloor::Request,
    },
    X64_GCC,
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
        align_floor: AlignFloor::Request,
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
        align_floor: AlignFloor::None,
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
        // Provisional: only clang's MS emulation has been measured here.
        align_floor: AlignFloor::WholeType,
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
        align_floor: AlignFloor::None,
    },
    DataOrganization {
        abi: Abi::X64Darwin,
        ..X64_GCC
    },
    // Both RISC-V cspecs omit wchar and long double. Clang's Linux ABI
    // uses a 4-byte wchar_t and 16-byte, 16-aligned IEEE binary128.
    DataOrganization {
        abi: Abi::Riscv32D,
        machine_alignment: 4,
        long_double: (16, 16),
        cspec_long_double_size: 8,
        size_alignment: MAP_8,
        ..X86_GCC
    },
    DataOrganization {
        abi: Abi::Riscv64D,
        machine_alignment: 8,
        cspec_long_double_size: 8,
        size_alignment: MAP_8,
        ..X64_GCC
    },
];

impl DataOrganization {
    pub fn abi(&self) -> Abi {
        self.abi
    }
    pub fn pointer_size(&self) -> u32 {
        self.pointer_size
    }
    pub fn machine_alignment(&self) -> u32 {
        self.machine_alignment
    }
    pub fn default_alignment(&self) -> u32 {
        self.default_alignment
    }
    pub fn absolute_max_alignment(&self) -> u32 {
        self.absolute_max_alignment
    }
    pub fn wchar_size(&self) -> u32 {
        self.wchar_size
    }
    pub fn short_size(&self) -> u32 {
        self.short_size
    }
    pub fn int_size(&self) -> u32 {
        self.int_size
    }
    pub fn long_size(&self) -> u32 {
        self.long_size
    }
    pub fn long_long_size(&self) -> u32 {
        self.long_long_size
    }
    pub fn float_size(&self) -> u32 {
        self.float_size
    }
    pub fn double_size(&self) -> u32 {
        self.double_size
    }
    /// `sizeof` and alignment of `long double`.
    pub fn long_double(&self) -> (u32, u32) {
        self.long_double
    }
    pub fn size_alignment_map(&self) -> &'static [(u32, u32)] {
        self.size_alignment
    }
    pub fn bitfields(&self) -> BitFieldPacking {
        self.bitfields
    }
    pub(crate) fn is_ms(&self) -> bool {
        self.align_floor != AlignFloor::None
    }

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

/// Ghidra's packing modes (`PackingType`), plus the GNU `packed` attribute.
#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Packing {
    /// Explicit offsets and size, as Ghidra imports DWARF and PDB.
    Disabled,
    /// The ABI's natural packing.
    Default,
    /// `#pragma pack(n)`, n in 1, 2, 4, 8, 16. It caps every member,
    /// including explicitly aligned ones (GCC; MSVC keeps `__declspec(align)`).
    Value(u8),
    /// GNU `struct __attribute__((packed))`: every member is aligned to 1
    /// unless the member itself declares an alignment. GNU ABIs only.
    GnuPacked,
}

/// Ghidra's minimum-alignment modes (`AlignmentType`).
#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Alignment {
    Default,
    /// Ghidra's machine alignment (the cspec value; no compiler spelling).
    Machine,
    /// Minimum alignment, a power of two up to 4096.
    Explicit(u32),
}

/// One member as the packer sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Member {
    /// A complete type; `size` 0 is a flexible array. `align` is the
    /// member's alignment before packing; `floor` is the alignment packing
    /// cannot lower (MSVC `__declspec(align)`, or a GNU member attribute in
    /// a `packed` record; 1 if none).
    Plain { size: u32, align: u32, floor: u32 },
    /// A bitfield of `width` bits (0 for `:0`) on an integer base type.
    /// Unnamed bitfields do not align GCC composites (Itanium ABI).
    Bits {
        width: u8,
        base_size: u32,
        base_align: u32,
        named: bool,
    },
}

/// A member's storage: byte offset, storage bytes, and the least
/// significant bit within the first storage byte for bitfields. A flexible
/// array has length 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placement {
    pub offset: u32,
    pub length: u32,
    pub first_bit: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CompositeLayout {
    pub(super) layout: Layout,
    /// One slot per member; `None` for zero-width bitfields, which only
    /// move the cursor and own no storage.
    pub(super) members: Vec<Option<Placement>>,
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
        Packing::GnuPacked => 1,
        Packing::Default | Packing::Disabled => 0,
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
    /// Largest member floor (see [`Member::Plain`]).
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
        let Member::Plain { size, align, floor } = self.comps[i].member else {
            unreachable!("plain member expected")
        };
        // Deviation from Ghidra: a floor (`__declspec(align)`, or a GNU
        // member attribute in a `packed` record) survives packing.
        let alignment = packed_alignment(align as i64, self.pack).max(floor as i64);
        self.required = self.required.max(floor as i64);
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

/// Converts the packer's cursor arithmetic to placements, checking every
/// value and storage span before narrowing.
fn finish(comps: Vec<Comp>, size: i64, align: i64) -> Result<CompositeLayout, String> {
    let limit = i64::from(super::MAX_TYPE_SIZE);
    let too_large = || {
        format!(
            "Composite layout exceeds the {} MiB type size limit",
            limit >> 20
        )
    };
    if !(0..=limit).contains(&size) || !(1..=limit).contains(&align) {
        return Err(too_large());
    }
    let mut members = Vec::with_capacity(comps.len());
    for c in &comps {
        if c.is_zero() {
            members.push(None);
            continue;
        }
        let end = c.offset.checked_add(c.length).ok_or_else(too_large)?;
        if c.offset < 0 || c.length < 0 || end > size || !(0..8).contains(&c.bit_offset) {
            return Err("Composite member placement is outside the composite".into());
        }
        members.push(Some(Placement {
            offset: u32::try_from(c.offset).map_err(|_| too_large())?,
            length: u32::try_from(c.length).map_err(|_| too_large())?,
            first_bit: c.bit_offset as u8,
        }));
    }
    Ok(CompositeLayout {
        layout: Layout {
            size: size as u32,
            align: align as u32,
        },
        members,
    })
}

/// `AlignedStructurePacker.pack` for a computed (not `Disabled`) structure.
pub(super) fn pack_struct(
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
pub(super) fn pack_union(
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
                floor,
            } => {
                comp.length = length as i64;
                size = size.max(length as i64);
                let a = packed_alignment(member_align as i64, pack).max(floor as i64);
                required = required.max(floor as i64);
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
        && min > 0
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
pub(crate) fn unpacked_alignment(alignment: Alignment, org: &DataOrganization) -> u32 {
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
                (
                    value("wchar_size", 2),
                    if matches!(abi, Abi::Riscv32D | Abi::Riscv64D) {
                        assert_eq!(org.wchar_size(), 4);
                        2 // Absent cspec element, compiler correction above.
                    } else {
                        org.wchar_size
                    },
                ),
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
    fn organisations_are_indexed_by_abi() {
        for abi in Abi::ALL {
            assert_eq!(abi.organization().abi, abi);
        }
    }
}
