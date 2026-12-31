//! Compiler-oracle tests for the type store's layout port.
//!
//! Deterministic corpora of structs and unions are printed as C, one source
//! per suite: `c11` (`tests/fixtures/type_layouts/corpus.c`, C11) and
//! `enums` (`enums.c`, fixed-underlying enums: C23 for GCC/Clang, C++17 for
//! `cl`). Expected layouts come from real compilers, never from the port.
//! Each target has one **authority** file, `<suite dir>/<triple>.txt`:
//!
//! * x86 and x64 Windows: native `cl` runtime dumps, written on Windows by
//!   `scripts/regenerate-type-layouts-msvc.ps1`. Clang's MS emulation for
//!   those targets is kept beside them as `clang/<triple>.txt`; the records
//!   where the two compilers disagree are listed with reasons in
//!   `divergences.txt`.
//! * Every other target: Clang record-layout dumps, written on Linux by
//!   `scripts/regenerate-type-layouts.sh` (ARM64 Windows provisionally,
//!   until a native ARM64 `cl` dump exists).
//!
//! The default tests compare the port with each authority and check every
//! file's source digest. `GHIDRA_RUST_LAYOUT_ORACLE=1` additionally runs the
//! local compilers (Clang targets, native `gcc` and `gcc -m32`, or `cl` in a
//! Visual Studio developer shell) and compares each with its own file and
//! the port. `=write` regenerates the Clang files; `=write-cl` (with
//! `GHIDRA_RUST_LAYOUT_CL_ARCH=x64|x86`) regenerates one native `cl` file
//! per suite. Set `GHIDRA_RUST_LAYOUT_WRITE_TARGET` to a triple with
//! `=write` to refresh just that target against unchanged corpus sources.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use ghidra_rust::type_store::*;
use sha2::{Digest, Sha256};

const SEED: u64 = 0x5eed_7a9e_0000_0001;
const RANDOM_RECORDS: usize = 220;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/type_layouts")
}

// ---------------------------------------------------------------- targets

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Authority {
    Clang,
    /// Native `cl` for this `/arch`-style name (`x64`, `x86`).
    Cl(&'static str),
}

#[derive(Clone, Copy, Debug)]
struct Target {
    abi: Abi,
    triple: &'static str,
    /// The C source takes its `_MSC_VER` branch.
    ms: bool,
    authority: Authority,
    /// `arch` and pointer size the compiled dump must report.
    arch: &'static str,
    pointer: u32,
}

const TARGETS: [Target; Abi::ALL.len()] = [
    Target {
        abi: Abi::X86Gcc,
        triple: "i686-linux-gnu",
        ms: false,
        authority: Authority::Clang,
        arch: "x86",
        pointer: 4,
    },
    Target {
        abi: Abi::X86Darwin,
        triple: "i686-apple-darwin",
        ms: false,
        authority: Authority::Clang,
        arch: "x86",
        pointer: 4,
    },
    Target {
        abi: Abi::X86Windows,
        triple: "i686-pc-windows-msvc",
        ms: true,
        authority: Authority::Cl("x86"),
        arch: "x86",
        pointer: 4,
    },
    Target {
        abi: Abi::X64Gcc,
        triple: "x86_64-linux-gnu",
        ms: false,
        authority: Authority::Clang,
        arch: "x64",
        pointer: 8,
    },
    Target {
        abi: Abi::X64Darwin,
        triple: "x86_64-apple-darwin",
        ms: false,
        authority: Authority::Clang,
        arch: "x64",
        pointer: 8,
    },
    Target {
        abi: Abi::X64Windows,
        triple: "x86_64-pc-windows-msvc",
        ms: true,
        authority: Authority::Cl("x64"),
        arch: "x64",
        pointer: 8,
    },
    Target {
        abi: Abi::Aarch64Default,
        triple: "aarch64-linux-gnu",
        ms: false,
        authority: Authority::Clang,
        arch: "arm64",
        pointer: 8,
    },
    Target {
        abi: Abi::Aarch64Windows,
        triple: "aarch64-pc-windows-msvc",
        ms: true,
        authority: Authority::Clang,
        arch: "arm64",
        pointer: 8,
    },
    Target {
        abi: Abi::Aarch64Apple,
        triple: "aarch64-apple-darwin",
        ms: false,
        authority: Authority::Clang,
        arch: "arm64",
        pointer: 8,
    },
    Target {
        abi: Abi::Riscv32D,
        triple: "riscv32-linux-gnu",
        ms: false,
        authority: Authority::Clang,
        arch: "riscv32",
        pointer: 4,
    },
    Target {
        abi: Abi::Riscv64D,
        triple: "riscv64-linux-gnu",
        ms: false,
        authority: Authority::Clang,
        arch: "riscv64",
        pointer: 8,
    },
];

fn target_of(abi: Abi) -> &'static Target {
    TARGETS
        .iter()
        .find(|t| t.abi == abi)
        .expect("every ABI has a target")
}

// ---------------------------------------------------------------- suites

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Suite {
    C11,
    Enums,
}

const SUITES: [Suite; 2] = [Suite::C11, Suite::Enums];

impl Suite {
    fn name(self) -> &'static str {
        match self {
            Suite::C11 => "c11",
            Suite::Enums => "enums",
        }
    }
    fn source_name(self) -> &'static str {
        match self {
            Suite::C11 => "corpus.c",
            Suite::Enums => "enums.c",
        }
    }
    fn dir(self) -> PathBuf {
        self.dir_in(&fixtures())
    }
    /// The suite's directory below a fixture root laid out like `fixtures()`.
    fn dir_in(self, root: &Path) -> PathBuf {
        match self {
            Suite::C11 => root.to_path_buf(),
            Suite::Enums => root.join("enums"),
        }
    }
    fn authority_path(self, t: &Target) -> PathBuf {
        self.authority_path_in(&fixtures(), t)
    }
    fn authority_path_in(self, root: &Path, t: &Target) -> PathBuf {
        self.dir_in(root).join(format!("{}.txt", t.triple))
    }
    fn companion_path(self, t: &Target) -> PathBuf {
        self.companion_path_in(&fixtures(), t)
    }
    fn companion_path_in(self, root: &Path, t: &Target) -> PathBuf {
        self.dir_in(root)
            .join("clang")
            .join(format!("{}.txt", t.triple))
    }
    /// The file live Clang output is compared with.
    fn clang_path(self, t: &Target) -> PathBuf {
        match t.authority {
            Authority::Clang => self.authority_path(t),
            Authority::Cl(_) => self.companion_path(t),
        }
    }
    fn gnu_std(self) -> &'static str {
        match self {
            Suite::C11 => "-std=c11",
            Suite::Enums => "-std=c23",
        }
    }
    fn cl_language(self) -> [&'static str; 2] {
        match self {
            Suite::C11 => ["/TC", "/std:c11"],
            Suite::Enums => ["/TP", "/std:c++17"],
        }
    }
    fn corpus(self) -> Corpus {
        match self {
            Suite::C11 => c11_corpus(),
            Suite::Enums => enum_corpus(),
        }
    }
}

// ---------------------------------------------------------------- corpus

/// Which targets a record's compiler-specific spellings exist for. A record
/// without a spelling for a target is not declared for it at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Applies {
    All,
    /// GCC/Clang outside MS mode only (GNU `packed`, under-aligned typedefs).
    Gnu,
}

impl Applies {
    fn to(self, t: &Target) -> bool {
        match self {
            Applies::All => true,
            Applies::Gnu => !t.ms,
        }
    }
}

struct Corpus {
    suite: Suite,
    store: TypeStore,
    /// Struct and union records, in definition order.
    composites: Vec<TypeId>,
    /// Every record, in definition order.
    order: Vec<TypeId>,
    applies: BTreeMap<TypeId, Applies>,
}

impl Corpus {
    fn applicable(&self, t: &Target) -> impl Iterator<Item = TypeId> + '_ {
        let t = *t;
        self.composites
            .iter()
            .copied()
            .filter(move |id| self.applies[id].to(&t))
    }
    fn record(&self, id: TypeId) -> &TypeRecord {
        self.store.get(id).expect("corpus record")
    }
    fn composite(&self, id: TypeId) -> (&TypeRecord, &Composite) {
        let record = self.record(id);
        let (Kind::Struct(c) | Kind::Union(c)) = &record.kind else {
            unreachable!("composite")
        };
        (record, c)
    }
    fn by_name(&self, name: &str) -> TypeId {
        self.store
            .find(CategoryId::ROOT, name)
            .unwrap_or_else(|| panic!("corpus has {name}"))
            .id
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len())]
    }
}

use BuiltinId as B;

fn b(id: BuiltinId) -> Ty {
    Ty::builtin(id)
}
fn u(id: TypeId) -> Ty {
    Ty::user(id)
}
fn f(name: &str, ty: Ty) -> Field {
    Field::new(name, ty)
}
fn bf(name: &str, ty: Ty, width: u8) -> Field {
    Field::bitfield(name, ty, width)
}
fn zero(ty: Ty) -> Field {
    Field::bitfield("", ty, 0)
}

fn refs_of(ty: &Ty, out: &mut Vec<TypeId>) {
    match ty {
        Ty::Ref(TypeRef::User(id)) => out.push(*id),
        Ty::Ref(_) => {}
        Ty::Pointer { to, .. } => refs_of(to, out),
        Ty::Array { element, .. } => refs_of(element, out),
        Ty::Function(shape) => {
            refs_of(&shape.ret, out);
            shape.params.iter().for_each(|p| refs_of(&p.ty, out));
        }
    }
}

struct Builder {
    corpus: Corpus,
    /// Records usable by value (complete, no flexible array).
    by_value: Vec<TypeId>,
    enums: Vec<TypeId>,
    int_typedefs: Vec<TypeId>,
}

impl Builder {
    fn new(suite: Suite) -> Builder {
        Builder {
            corpus: Corpus {
                suite,
                store: TypeStore::new(),
                composites: Vec::new(),
                order: Vec::new(),
                applies: BTreeMap::new(),
            },
            by_value: Vec::new(),
            enums: Vec::new(),
            int_typedefs: Vec::new(),
        }
    }

    /// Adds a record; its applicability is the narrower of `applies` and
    /// that of every record it references.
    fn add_for(&mut self, record: TypeRecord, applies: Applies) -> TypeId {
        let composite = matches!(record.kind, Kind::Struct(_) | Kind::Union(_));
        let flexible = match &record.kind {
            Kind::Struct(c) => c
                .fields
                .iter()
                .any(|f| matches!(f.ty, Ty::Array { count: 0, .. })),
            _ => false,
        };
        let mut referenced = Vec::new();
        match &record.kind {
            Kind::Struct(c) | Kind::Union(c) => c
                .fields
                .iter()
                .for_each(|f| refs_of(&f.ty, &mut referenced)),
            Kind::Typedef(td) => refs_of(&td.ty, &mut referenced),
            _ => {}
        }
        let applies = referenced
            .iter()
            .fold(applies, |a, id| match self.corpus.applies.get(id) {
                Some(Applies::Gnu) => Applies::Gnu,
                _ => a,
            });
        let id = self
            .corpus
            .store
            .insert(record)
            .expect("corpus record is valid");
        self.corpus.order.push(id);
        self.corpus.applies.insert(id, applies);
        if composite {
            self.corpus.composites.push(id);
        }
        if !flexible {
            self.by_value.push(id);
        }
        id
    }

    fn add(&mut self, record: TypeRecord) -> TypeId {
        self.add_for(record, Applies::All)
    }

    fn composite_for(
        &mut self,
        name: &str,
        union: bool,
        packing: Packing,
        align: Alignment,
        fields: Vec<Field>,
        applies: Applies,
    ) -> TypeId {
        let c = Composite {
            packing,
            alignment: align,
            size: 0,
            fields,
            align_floor: 1,
        };
        let kind = if union {
            Kind::Union(c)
        } else {
            Kind::Struct(c)
        };
        let applies = if packing == Packing::GnuPacked {
            Applies::Gnu
        } else {
            applies
        };
        self.add_for(TypeRecord::new(name, kind), applies)
    }

    fn composite(
        &mut self,
        name: &str,
        union: bool,
        packing: Packing,
        align: Alignment,
        fields: Vec<Field>,
    ) -> TypeId {
        self.composite_for(name, union, packing, align, fields, Applies::All)
    }

    fn st(&mut self, name: &str, fields: Vec<Field>) -> TypeId {
        self.composite(name, false, Packing::Default, Alignment::Default, fields)
    }

    fn typedef(&mut self, name: &str, ty: Ty, align: Option<u32>, applies: Applies) -> TypeId {
        self.add_for(
            TypeRecord::new(name, Kind::Typedef(Typedef { ty, align })),
            applies,
        )
    }

    fn enumeration(
        &mut self,
        name: &str,
        size: u8,
        signed: bool,
        values: &[(&str, i64)],
    ) -> TypeId {
        let id = self.add(TypeRecord::new(
            name,
            Kind::Enum {
                size,
                signed,
                values: values
                    .iter()
                    .map(|(name, value)| EnumValue {
                        name: (*name).into(),
                        value: *value,
                    })
                    .collect(),
            },
        ));
        self.enums.push(id);
        id
    }
}

const PACKS: [u8; 5] = [1, 2, 4, 8, 16];
const PLAIN: [BuiltinId; 24] = [
    B::Char,
    B::SChar,
    B::UChar,
    B::Short,
    B::UShort,
    B::Int,
    B::UInt,
    B::Long,
    B::ULong,
    B::LongLong,
    B::ULongLong,
    B::Bool,
    B::WChar,
    B::Float,
    B::Double,
    B::LongDouble,
    B::Int8,
    B::UInt16,
    B::Int32,
    B::UInt64,
    B::IntPtr,
    B::UIntPtr,
    B::Int16,
    B::UInt8,
];
/// Bitfield bases with the widest width valid on every ABI.
const BITS: [(BuiltinId, u8); 14] = [
    (B::Char, 8),
    (B::SChar, 8),
    (B::UChar, 8),
    (B::Short, 16),
    (B::UShort, 16),
    (B::Int, 32),
    (B::UInt, 32),
    (B::Long, 32),
    (B::ULong, 32),
    (B::LongLong, 64),
    (B::ULongLong, 64),
    (B::Bool, 1),
    (B::UInt8, 8),
    (B::Int64, 64),
];

/// The original 50 hand-written records. Their order and content are fixed
/// so the seeded random records that follow stay stable.
fn hand_written(bld: &mut Builder) {
    use Alignment::Explicit;
    let e = bld.enumeration("tl_enum", 4, false, &[("TL_A", 0), ("TL_B", 1000)]);
    let tint = bld.add(TypeRecord::new("tl_uint", Kind::typedef(b(B::UInt))));
    bld.int_typedefs.push(tint);
    let tshort = bld.add(TypeRecord::new("tl_short", Kind::typedef(b(B::Short))));
    bld.int_typedefs.push(tshort);

    // The planner's hand-guessed cases (sizes differ per ABI).
    bld.st(
        "h_zero_mid",
        vec![f("a", b(B::Char)), zero(b(B::Int)), f("b", b(B::Char))],
    );
    bld.st(
        "h_mixed_bits",
        vec![
            f("a", b(B::Char)),
            bf("b", b(B::Int), 3),
            bf("c", b(B::LongLong), 5),
            f("d", b(B::Char)),
        ],
    );
    bld.composite(
        "h_mixed_bits_pack2",
        false,
        Packing::Value(2),
        Alignment::Default,
        vec![
            f("a", b(B::Char)),
            bf("b", b(B::Int), 3),
            bf("c", b(B::LongLong), 5),
            f("d", b(B::Char)),
            f("e", b(B::Double)),
            f("g", b(B::LongDouble)),
        ],
    );
    bld.composite(
        "h_union_bits",
        true,
        Packing::Default,
        Alignment::Default,
        vec![
            f("a", b(B::Char)),
            bf("b", b(B::Int), 3),
            bf("c", b(B::LongLong), 5),
        ],
    );
    // Zero-length bitfields in every position.
    bld.st(
        "h_zero_first",
        vec![zero(b(B::Int)), f("a", b(B::Char)), f("b", b(B::Char))],
    );
    bld.st("h_zero_last", vec![f("a", b(B::Char)), zero(b(B::Int))]);
    bld.st(
        "h_zero_after_bits",
        vec![
            bf("a", b(B::Char), 3),
            zero(b(B::Int)),
            bf("b", b(B::Char), 2),
        ],
    );
    bld.st(
        "h_zero_between_bits",
        vec![
            bf("a", b(B::Int), 3),
            zero(b(B::LongLong)),
            bf("b", b(B::Int), 2),
            f("c", b(B::Char)),
        ],
    );
    bld.st(
        "h_zero_bits_last",
        vec![
            f("x", b(B::Short)),
            bf("a", b(B::Int), 4),
            zero(b(B::Short)),
        ],
    );
    bld.st(
        "h_zero_char",
        vec![f("a", b(B::Char)), zero(b(B::Char)), f("b", b(B::Char))],
    );
    bld.composite(
        "h_zero_pack1",
        false,
        Packing::Value(1),
        Alignment::Default,
        vec![
            f("a", b(B::Char)),
            bf("b", b(B::Int), 3),
            zero(b(B::Int)),
            bf("c", b(B::Int), 3),
            f("d", b(B::Char)),
        ],
    );
    bld.composite(
        "h_zero_pack2_last",
        false,
        Packing::Value(2),
        Alignment::Default,
        vec![bf("a", b(B::Int), 3), zero(b(B::LongLong))],
    );
    bld.composite(
        "h_union_zero",
        true,
        Packing::Default,
        Alignment::Default,
        vec![f("a", b(B::Char)), zero(b(B::LongLong))],
    );
    // MSVC groups only same-size bitfields; GCC packs across types.
    bld.st(
        "h_ms_groups",
        vec![
            bf("a", b(B::Char), 3),
            bf("b", b(B::Int), 3),
            bf("c", b(B::Short), 3),
            bf("d", b(B::Int), 30),
        ],
    );
    bld.st(
        "h_straddle",
        vec![
            bf("a", b(B::Int), 30),
            bf("b", b(B::Int), 4),
            bf("c", b(B::LongLong), 40),
        ],
    );
    bld.st(
        "h_unnamed_pad",
        vec![
            bf("a", b(B::UInt), 3),
            bf("", b(B::UInt), 5),
            bf("b", b(B::UInt), 7),
            f("c", b(B::Char)),
        ],
    );
    bld.st(
        "h_bool_bits",
        vec![
            bf("a", b(B::Bool), 1),
            bf("b", b(B::Bool), 1),
            bf("c", b(B::UChar), 7),
            f("d", b(B::Bool)),
        ],
    );
    bld.st(
        "h_enum_bits",
        vec![
            bf("a", u(e), 3),
            bf("b", b(B::Int), 3),
            f("c", u(e)),
            bf("d", u(tshort), 9),
        ],
    );
    bld.st(
        "h_typedef_bits",
        vec![
            bf("a", u(tint), 12),
            bf("b", b(B::UInt), 12),
            bf("c", u(tint), 12),
        ],
    );
    for pack in PACKS {
        bld.composite(
            &format!("h_bits_pack{pack}"),
            false,
            Packing::Value(pack),
            Alignment::Default,
            vec![
                f("a", b(B::Char)),
                bf("b", b(B::Short), 9),
                bf("c", b(B::Int), 17),
                bf("d", b(B::LongLong), 33),
                f("e", b(B::Char)),
                f("g", b(B::Double)),
            ],
        );
    }
    let inner = bld.composite(
        "h_aligned16",
        false,
        Packing::Default,
        Explicit(16),
        vec![f("a", b(B::Char))],
    );
    bld.st(
        "h_holds_aligned",
        vec![f("c", b(B::Char)), f("in", u(inner)), f("d", b(B::Char))],
    );
    bld.composite(
        "h_pack2_holds_aligned",
        false,
        Packing::Value(2),
        Alignment::Default,
        vec![f("c", b(B::Char)), f("in", u(inner)), f("d", b(B::Char))],
    );
    bld.composite(
        "h_pack1_align8",
        false,
        Packing::Value(1),
        Explicit(8),
        vec![f("c", b(B::Char)), f("i", b(B::Int))],
    );
    bld.composite(
        "h_align1_noop",
        false,
        Packing::Default,
        Explicit(1),
        vec![f("c", b(B::Char)), f("i", b(B::Int))],
    );
    bld.composite(
        "h_union_align32",
        true,
        Packing::Default,
        Explicit(32),
        vec![f("c", b(B::Char)), f("d", b(B::Double))],
    );
    bld.composite(
        "h_union_pack1",
        true,
        Packing::Value(1),
        Alignment::Default,
        vec![
            f("c", b(B::Char)),
            bf("i", b(B::Int), 9),
            f("d", b(B::Double)),
        ],
    );
    // Rules where Ghidra 12.2 and the compilers disagree.
    bld.st(
        "h_zero_zero",
        vec![
            f("a", b(B::SChar)),
            zero(b(B::UShort)),
            zero(b(B::LongLong)),
        ],
    );
    bld.st(
        "h_bits_zero_zero",
        vec![
            bf("a", b(B::Int), 3),
            zero(b(B::LongLong)),
            zero(b(B::Short)),
            f("b", b(B::Char)),
        ],
    );
    bld.st(
        "h_bits_zero_zero_last",
        vec![bf("a", b(B::Int), 3), zero(b(B::LongLong)), zero(b(B::Int))],
    );
    bld.st(
        "h_unnamed_align",
        vec![
            bf("a", b(B::UInt), 15),
            bf("", b(B::ULongLong), 9),
            f("b", b(B::Char)),
        ],
    );
    bld.st(
        "h_zero_then_wide",
        vec![
            f("a", b(B::Char)),
            f("b", b(B::Char)),
            zero(b(B::Short)),
            bf("c", b(B::ULong), 26),
        ],
    );
    bld.composite(
        "h_ms_straddle_pack1",
        false,
        Packing::Value(1),
        Alignment::Default,
        vec![
            bf("a", b(B::Int64), 45),
            bf("", b(B::LongLong), 20),
            f("b", b(B::Short)),
        ],
    );
    bld.composite(
        "h_union_bits_pack1",
        true,
        Packing::Value(1),
        Alignment::Default,
        vec![bf("a", b(B::LongLong), 9), f("b", b(B::Char))],
    );
    // `cl` keeps only the requested 1-byte floor of a `__declspec(align(1))`
    // type under pack; Clang's MS emulation keeps its whole alignment (see
    // divergences.txt).
    let weak = bld.composite(
        "h_align1_wide",
        false,
        Packing::Default,
        Explicit(1),
        vec![f("x", b(B::LongLong))],
    );
    let wrap = bld.st("h_wraps_align1", vec![f("w", u(weak))]);
    bld.composite(
        "h_pack2_holds_align1",
        false,
        Packing::Value(2),
        Alignment::Default,
        vec![
            f("c", b(B::Char)),
            f("a", u(weak)),
            f("w", Ty::array(u(wrap), 2)),
        ],
    );
    bld.composite(
        "h_union_pack2_align1",
        true,
        Packing::Value(2),
        Alignment::Default,
        vec![f("c", b(B::Char)), f("a", u(weak))],
    );
    // Self- and mutually-referential structs, function pointers, arrays.
    let node = bld
        .corpus
        .store
        .insert(TypeRecord::new("h_node", Kind::Opaque(OpaqueTag::Struct)))
        .expect("placeholder");
    bld.corpus.applies.insert(node, Applies::All);
    let list = bld.st(
        "h_list",
        vec![f("head", Ty::pointer(u(node))), f("count", b(B::Long))],
    );
    let mut node_record = bld.corpus.store.get(node).expect("placeholder").clone();
    node_record.kind = Kind::Struct(Composite::packed(vec![
        f("next", Ty::pointer(u(node))),
        f("owner", Ty::pointer(u(list))),
        f("value", b(B::Short)),
        f(
            "visit",
            Ty::pointer(Ty::Function(Box::new(FunctionShape {
                ret: b(B::Int),
                params: vec![
                    Param {
                        name: "n".into(),
                        ty: Ty::pointer(u(node)),
                    },
                    Param {
                        name: "depth".into(),
                        ty: b(B::Long),
                    },
                ],
                varargs: false,
                convention: Convention::Default,
            }))),
        ),
        f("tag", Ty::array(b(B::Char), 3)),
    ]));
    bld.corpus
        .store
        .replace(node_record)
        .expect("node definition");
    bld.corpus.order.push(node);
    bld.corpus.composites.push(node);
    bld.by_value.push(node);
    bld.st(
        "h_arrays",
        vec![
            f("grid", Ty::array(Ty::array(b(B::Short), 3), 2)),
            f("c", b(B::Char)),
            f("nodes", Ty::array(u(node), 2)),
            f("row", Ty::pointer(Ty::array(b(B::Int), 4))),
            f("ld", Ty::array(b(B::LongDouble), 2)),
        ],
    );
    bld.st(
        "h_flexible",
        vec![
            f("n", b(B::Short)),
            f("c", b(B::Char)),
            f("data", Ty::array(b(B::Int), 0)),
        ],
    );
    bld.composite(
        "h_flexible_pack1",
        false,
        Packing::Value(1),
        Alignment::Default,
        vec![f("c", b(B::Char)), f("data", Ty::array(b(B::Double), 0))],
    );
    let td = bld.add(TypeRecord::new("tl_list", Kind::typedef(u(list))));
    bld.st(
        "h_typedef_member",
        vec![f("c", b(B::Char)), f("l", u(td)), f("e", u(e))],
    );
    bld.st(
        "h_long_double",
        vec![
            f("c", b(B::Char)),
            f("ld", b(B::LongDouble)),
            f("d", b(B::Char)),
        ],
    );
    bld.st(
        "h_wide",
        vec![
            f("c", b(B::Char)),
            f("w", b(B::WChar)),
            f("p", b(B::UIntPtr)),
            f("l", b(B::Long)),
        ],
    );
}

fn random_field(rng: &mut Rng, bld: &Builder, index: usize, self_id: Option<TypeId>) -> Field {
    let name = format!("f{index}");
    match rng.below(100) {
        0..=34 => f(&name, b(rng.pick(&PLAIN))),
        35..=44 => {
            let to = if rng.chance(50) || bld.by_value.is_empty() {
                b(B::Void)
            } else if let Some(id) = self_id.filter(|_| rng.chance(30)) {
                u(id)
            } else {
                u(rng.pick(&bld.by_value))
            };
            f(&name, Ty::pointer(to))
        }
        45..=52 => {
            let element = b(rng.pick(&PLAIN));
            let ty = if rng.chance(25) {
                Ty::array(
                    Ty::array(element, 1 + rng.below(3) as u32),
                    1 + rng.below(3) as u32,
                )
            } else {
                Ty::array(element, 1 + rng.below(5) as u32)
            };
            f(&name, ty)
        }
        53..=62 if !bld.by_value.is_empty() => {
            let id = rng.pick(&bld.by_value);
            let ty = if rng.chance(20) {
                Ty::array(u(id), 2)
            } else {
                u(id)
            };
            f(&name, ty)
        }
        63..=65 => f(
            &name,
            Ty::pointer(Ty::Function(Box::new(FunctionShape {
                ret: b(rng.pick(&[B::Void, B::Int, B::Double])),
                params: vec![Param {
                    name: String::new(),
                    ty: b(B::Long),
                }],
                varargs: rng.chance(30),
                convention: Convention::Default,
            }))),
        ),
        _ => {
            let (ty, max) = if rng.chance(10) && !bld.enums.is_empty() {
                (u(rng.pick(&bld.enums)), 32)
            } else if rng.chance(10) && !bld.int_typedefs.is_empty() {
                (u(rng.pick(&bld.int_typedefs)), 16)
            } else {
                let (base, max) = rng.pick(&BITS);
                (b(base), max)
            };
            match rng.below(100) {
                0..=9 => zero(ty),
                10..=14 => bf("", ty, 1 + rng.below(max as usize) as u8),
                _ => bf(&name, ty, 1 + rng.below(max as usize) as u8),
            }
        }
    }
}

/// Records added after the original 270, so adding them never changes the
/// seeded selections: declaration alignment, typedef alignment, GNU
/// `packed`, flexible arrays, zero-width barriers and stride mirrors.
fn extras(bld: &mut Builder) {
    use Alignment::Explicit;
    let pack1 = Packing::Value(1);
    let none = Alignment::Default;
    let c = || f("c", b(B::Char));

    // `struct __declspec(align(N)) A { long long x; }` after a byte under
    // pack 1, 2 and default, in a union, a plain wrapper, an array, a
    // typedef, and behind a pointer. N = 2 and 4 under pack 1 show that `cl`
    // keeps N as a floor below the natural alignment; N = 8 is the
    // equal-to-natural case.
    for n in [1u32, 2, 4, 8, 16] {
        let a = bld.composite(
            &format!("p_req{n}"),
            false,
            Packing::Default,
            Explicit(n),
            vec![f("x", b(B::LongLong))],
        );
        for (tag, packing) in [
            ("pack1", pack1),
            ("pack2", Packing::Value(2)),
            ("default", Packing::Default),
        ] {
            bld.composite(
                &format!("p_req{n}_{tag}"),
                false,
                packing,
                none,
                vec![c(), f("a", u(a))],
            );
        }
        bld.composite(
            &format!("p_req{n}_union_pack1"),
            true,
            pack1,
            none,
            vec![c(), f("a", u(a))],
        );
        let wrap = bld.st(&format!("p_req{n}_wrap"), vec![f("w", u(a))]);
        bld.composite(
            &format!("p_req{n}_wrap_pack1"),
            false,
            pack1,
            none,
            vec![c(), f("w", u(wrap))],
        );
        bld.composite(
            &format!("p_req{n}_array_pack1"),
            false,
            pack1,
            none,
            vec![c(), f("a", Ty::array(u(a), 2))],
        );
        let alias = bld.typedef(&format!("p_req{n}_t"), u(a), None, Applies::All);
        bld.composite(
            &format!("p_req{n}_typedef_pack1"),
            false,
            pack1,
            none,
            vec![c(), f("a", u(alias))],
        );
        bld.composite(
            &format!("p_req{n}_pointer_pack1"),
            false,
            pack1,
            none,
            vec![c(), f("p", Ty::pointer(u(a)))],
        );
    }

    // Member alignment attributes, against the record attribute and plain
    // members.
    let tail = || f("tail", b(B::Char));
    bld.composite(
        "d_field16_pack1",
        false,
        pack1,
        none,
        vec![c(), f("x", b(B::Int)).aligned(16), tail()],
    );
    bld.st("d_field8", vec![c(), f("x", b(B::Int)).aligned(8), tail()]);
    bld.composite(
        "d_field8_pack1",
        false,
        pack1,
        none,
        vec![c(), f("x", b(B::Int)).aligned(8), tail()],
    );
    bld.composite(
        "d_field8_gnu_packed",
        false,
        Packing::GnuPacked,
        none,
        vec![c(), f("x", b(B::Int)).aligned(8), tail()],
    );
    bld.composite(
        "d_plain_gnu_packed",
        false,
        Packing::GnuPacked,
        none,
        vec![c(), f("x", b(B::Int)), tail()],
    );
    bld.st("d_field2_ll", vec![c(), f("x", b(B::LongLong)).aligned(2)]);
    bld.composite(
        "d_field2_ll_pack1",
        false,
        pack1,
        none,
        vec![c(), f("x", b(B::LongLong)).aligned(2)],
    );
    bld.composite(
        "d_union_field16",
        true,
        Packing::Default,
        none,
        vec![c(), f("x", b(B::Int)).aligned(16)],
    );
    bld.composite(
        "d_union_field8_pack1",
        true,
        pack1,
        none,
        vec![c(), f("x", b(B::Int)).aligned(8)],
    );
    let rec16 = bld.composite(
        "d_rec16",
        false,
        Packing::Default,
        Explicit(16),
        vec![c(), f("x", b(B::Int))],
    );
    let member16 = bld.st("d_member16", vec![c(), f("x", b(B::Int)).aligned(16)]);
    bld.composite(
        "d_holds_rec16_pack1",
        false,
        pack1,
        none,
        vec![c(), f("r", u(rec16))],
    );
    bld.composite(
        "d_holds_member16_pack1",
        false,
        pack1,
        none,
        vec![c(), f("r", u(member16))],
    );
    bld.composite(
        "d_holds_member16_pack2",
        false,
        Packing::Value(2),
        none,
        vec![c(), f("r", u(member16))],
    );

    // Typedef alignment: a plain typedef, raised and (GNU) lowered ones, in
    // default and packed containers, with a member attribute on top, and
    // arrays whose stride stays legal.
    let int16 = bld.typedef("tl_int16", b(B::Int), Some(16), Applies::All);
    let int_plain = bld.typedef("tl_int_plain", b(B::Int), None, Applies::All);
    let d = || f("d", b(B::Char));
    bld.st("t_int16", vec![c(), f("x", u(int16)), d()]);
    bld.composite(
        "t_int16_pack1",
        false,
        pack1,
        none,
        vec![c(), f("x", u(int16)), d()],
    );
    bld.composite(
        "t_int16_gnu_packed",
        false,
        Packing::GnuPacked,
        none,
        vec![c(), f("x", u(int16)), d()],
    );
    bld.st("t_int_plain", vec![c(), f("x", u(int_plain)), d()]);
    bld.st("t_int16_field32", vec![c(), f("x", u(int16)).aligned(32)]);
    let ll1 = bld.typedef("tl_ll_a1", b(B::LongLong), Some(1), Applies::Gnu);
    bld.st("t_ll_a1", vec![c(), f("x", u(ll1))]);
    bld.composite(
        "t_ll_a1_pack2",
        false,
        Packing::Value(2),
        none,
        vec![c(), f("x", u(ll1))],
    );
    let pair = bld.st(
        "p_pair",
        vec![f("a", b(B::LongLong)), f("b", b(B::LongLong))],
    );
    let pair16 = bld.typedef("tl_pair16", u(pair), Some(16), Applies::All);
    bld.st("t_pair16_array", vec![c(), f("a", Ty::array(u(pair16), 2))]);
    bld.composite(
        "t_pair16_array_pack1",
        false,
        pack1,
        none,
        vec![c(), f("a", Ty::array(u(pair16), 2))],
    );
    let rec16_t = bld.typedef("tl_rec16", u(rec16), None, Applies::All);
    bld.st("t_rec16_array", vec![c(), f("a", Ty::array(u(rec16_t), 2))]);

    // Flexible array members: a named bitfield before it, a typedef
    // element, a pointer to a flexible struct, a union holding one.
    let flexible = bld.corpus.by_name("h_flexible");
    let tshort = bld.corpus.by_name("tl_short");
    bld.st(
        "h_flex_bits",
        vec![bf("a", b(B::Int), 3), f("data", Ty::array(b(B::Int), 0))],
    );
    bld.st(
        "h_flex_typedef",
        vec![f("n", b(B::Short)), f("data", Ty::array(u(tshort), 0))],
    );
    bld.st(
        "h_flex_pointer",
        vec![c(), f("p", Ty::pointer(u(flexible)))],
    );
    bld.composite(
        "h_flex_union",
        true,
        Packing::Default,
        none,
        vec![c(), f("s", u(flexible))],
    );

    // Zero-width barriers: a pair, reversed, leading, trailing, and after
    // a nonzero bitfield under pack.
    let x = || f("x", b(B::Char));
    bld.st(
        "h_barrier_pair",
        vec![
            x(),
            zero(b(B::UShort)),
            zero(b(B::UInt)),
            f("y", b(B::Double)),
        ],
    );
    bld.st(
        "h_barrier_reversed",
        vec![
            x(),
            zero(b(B::UInt)),
            zero(b(B::UShort)),
            f("y", b(B::Double)),
        ],
    );
    bld.st(
        "h_barrier_lead",
        vec![zero(b(B::UInt)), zero(b(B::Char)), x(), f("y", b(B::Short))],
    );
    bld.st(
        "h_barrier_trail",
        vec![x(), f("y", b(B::Short)), zero(b(B::UInt)), zero(b(B::Char))],
    );
    bld.composite(
        "h_barrier_bits_pack2",
        false,
        Packing::Value(2),
        none,
        vec![
            bf("a", b(B::Int), 3),
            zero(b(B::UShort)),
            f("b", b(B::Char)),
            bf("c", b(B::Int), 5),
            zero(b(B::LongLong)),
        ],
    );

    // Containers for the explicit-layout stride mirrors.
    let aligned16 = bld.corpus.by_name("h_aligned16");
    let union32 = bld.corpus.by_name("h_union_align32");
    bld.st(
        "h_aligned16_array",
        vec![c(), f("a", Ty::array(u(aligned16), 2)), d()],
    );
    bld.st(
        "h_union_align32_array",
        vec![c(), f("u", Ty::array(u(union32), 2))],
    );

    // GNU `packed` with bitfields, a zero-width barrier, an alignment
    // attribute and a union.
    bld.composite(
        "g_packed_bits",
        false,
        Packing::GnuPacked,
        none,
        vec![
            f("a", b(B::Char)),
            bf("b", b(B::Int), 3),
            zero(b(B::Int)),
            bf("c", b(B::Int), 5),
            bf("d", b(B::LongLong), 40),
            f("e", b(B::Char)),
        ],
    );
    bld.composite(
        "g_packed_align8",
        false,
        Packing::GnuPacked,
        Explicit(8),
        vec![c(), f("i", b(B::Int))],
    );
    bld.composite(
        "g_packed_union",
        true,
        Packing::GnuPacked,
        none,
        vec![c(), f("x", b(B::LongLong)), bf("b", b(B::Int), 3)],
    );

    // Explicit-layout floor mirrors: an unannotated 8-aligned record by
    // value under pack(1), as a struct and a union member.
    let plain = bld.st("m_plain", vec![f("x", b(B::LongLong))]);
    bld.composite(
        "m_plain_pack1",
        false,
        pack1,
        none,
        vec![c(), f("n", u(plain)), tail()],
    );
    bld.composite(
        "m_plain_union_pack1",
        true,
        pack1,
        none,
        vec![c(), f("n", u(plain))],
    );

    // Flexible tails after anonymous members (C11 6.7.2.1p13): a struct, a
    // union, and a struct holding only an anonymous union.
    let anon_s = bld.st("h_anon_int", vec![f("n", b(B::Int))]);
    let anon_u = bld.composite(
        "h_anon_int_short",
        true,
        Packing::Default,
        none,
        vec![f("n", b(B::Int)), f("s", b(B::Short))],
    );
    let anon_n = bld.st("h_anon_nest", vec![f("", u(anon_u))]);
    let data = || f("data", Ty::array(b(B::Char), 0));
    bld.st("h_flex_anon_struct", vec![f("", u(anon_s)), data()]);
    bld.st("h_flex_anon_union", vec![f("", u(anon_u)), data()]);
    bld.st("h_flex_anon_nested", vec![f("", u(anon_n)), data()]);
}

fn c11_corpus() -> Corpus {
    let mut bld = Builder::new(Suite::C11);
    hand_written(&mut bld);
    let mut rng = Rng(SEED);
    for n in 0..RANDOM_RECORDS {
        let union = rng.chance(15);
        let packing = if rng.chance(55) {
            Packing::Default
        } else {
            Packing::Value(rng.pick(&PACKS))
        };
        let alignment = if rng.chance(85) {
            Alignment::Default
        } else {
            Alignment::Explicit(rng.pick(&[1, 2, 4, 8, 16, 32]))
        };
        let count = 1 + rng.below(10);
        let mut fields: Vec<Field> = Vec::new();
        // Pointers to the record itself need its identity first.
        let next_id = TypeId(
            bld.corpus
                .store
                .records()
                .map(|r| r.id.0)
                .max()
                .unwrap_or(0)
                + 1,
        );
        for i in 0..count {
            fields.push(random_field(&mut rng, &bld, i, (!union).then_some(next_id)));
        }
        if !fields.iter().any(|f| !f.name.is_empty()) {
            fields.push(f("last", b(rng.pick(&PLAIN))));
        }
        let id = bld.composite(&format!("r{n:03}"), union, packing, alignment, fields);
        assert_eq!(id, next_id);
    }
    assert_eq!(bld.corpus.composites.len(), 270, "original corpus size");
    extras(&mut bld);
    bld.corpus
}

/// Fixed-underlying enums: narrow and wide bases as fields, named and
/// unnamed bitfields, neighbouring widths, a union and packing.
fn enum_corpus() -> Corpus {
    let mut bld = Builder::new(Suite::Enums);
    let u8e = bld.enumeration("e_u8", 1, false, &[("E8_A", 1), ("E8_B", 200)]);
    let s8e = bld.enumeration("e_s8", 1, true, &[("S8_A", -3), ("S8_B", 7)]);
    let u16e = bld.enumeration("e_u16", 2, false, &[("E16_A", 0x1234)]);
    let s16e = bld.enumeration("e_s16", 2, true, &[("S16_A", -300)]);
    let u32e = bld.enumeration("e_u32", 4, false, &[("E32_A", 0x8000_0000)]);
    let u64e = bld.enumeration("e_u64", 8, false, &[("E64_A", 1 << 40)]);
    let s64e = bld.enumeration("e_s64", 8, true, &[("S64_A", -(1 << 40))]);
    let plain = bld.enumeration("e_plain", 4, false, &[("P0", 0), ("P1", 1)]);
    // C++ reads `enum e_u16 : 5;` as an opaque enum declaration, so unnamed
    // enum bitfields go through typedefs that C23 and cl /TP both accept.
    let u16t = bld.typedef("tl_e_u16", u(u16e), None, Applies::All);
    let u64t = bld.typedef("tl_e_u64", u(u64e), None, Applies::All);
    let c = || f("c", b(B::Char));
    bld.st(
        "en_fields",
        vec![
            c(),
            f("a", u(u8e)),
            f("b", u(u16e)),
            f("w", u(u64e)),
            f("d", b(B::Char)),
            f("s", u(s8e)),
            f("p", u(plain)),
        ],
    );
    bld.st(
        "en_bits8",
        vec![
            bf("a", u(u8e), 3),
            bf("b", u(u8e), 5),
            bf("c", u(u8e), 2),
            f("d", b(B::Char)),
        ],
    );
    bld.st(
        "en_bits_mixed",
        vec![
            bf("a", u(u8e), 3),
            bf("b", u(u16e), 4),
            bf("c", u(u32e), 5),
            bf("d", u(u64e), 40),
            f("e", b(B::Char)),
        ],
    );
    bld.st(
        "en_bits_unnamed",
        vec![
            bf("a", u(s8e), 2),
            bf("", u(u16t), 5),
            bf("b", u(u8e), 3),
            bf("c", u(s16e), 9),
        ],
    );
    bld.st(
        "en_bits64",
        vec![
            bf("a", u(u64e), 33),
            bf("b", u(s64e), 31),
            bf("c", u(u64e), 1),
        ],
    );
    bld.st(
        "en_zero",
        vec![bf("a", u(u8e), 3), zero(u(u64t)), bf("b", u(u8e), 2)],
    );
    bld.st(
        "en_neighbors",
        vec![
            bf("a", u(u16e), 3),
            bf("b", b(B::Int), 3),
            bf("c", u(u8e), 2),
            bf("d", u(u32e), 20),
            bf("e", u(s64e), 12),
        ],
    );
    bld.composite(
        "en_union",
        true,
        Packing::Default,
        Alignment::Default,
        vec![bf("a", u(u8e), 3), bf("b", u(u64e), 40), f("c", u(u16e))],
    );
    for pack in [1u8, 2] {
        bld.composite(
            &format!("en_pack{pack}"),
            false,
            Packing::Value(pack),
            Alignment::Default,
            vec![
                c(),
                bf("a", u(u64e), 7),
                f("b", u(u16e)),
                bf("d", u(u8e), 2),
            ],
        );
    }
    bld.corpus
}

// ---------------------------------------------------------------- C output

fn spelling(store: &TypeStore, r: TypeRef) -> String {
    match r {
        TypeRef::Builtin(b) => b.c_spelling().into(),
        TypeRef::User(id) => {
            let record = store.get(id).expect("corpus reference");
            match record.kind {
                Kind::Struct(_) | Kind::Opaque(OpaqueTag::Struct) => {
                    format!("struct {}", record.name)
                }
                Kind::Union(_) | Kind::Opaque(OpaqueTag::Union) => {
                    format!("union {}", record.name)
                }
                Kind::Enum { .. } => format!("enum {}", record.name),
                Kind::Opaque(OpaqueTag::Unknown) => unreachable!("corpus tags are known"),
                _ => record.name.clone(),
            }
        }
        TypeRef::Archive(_) => unreachable!("corpus has no archives"),
    }
}

fn declare(store: &TypeStore, ty: &Ty, inner: String) -> String {
    match ty {
        Ty::Ref(r) => {
            let base = spelling(store, *r);
            if inner.is_empty() {
                base
            } else {
                format!("{base} {inner}")
            }
        }
        Ty::Pointer { to, .. } => match **to {
            Ty::Array { .. } | Ty::Function(_) => declare(store, to, format!("(*{inner})")),
            _ => declare(store, to, format!("*{inner}")),
        },
        Ty::Array { element, count } => {
            let n = if *count == 0 {
                String::new()
            } else {
                count.to_string()
            };
            declare(store, element, format!("{inner}[{n}]"))
        }
        Ty::Function(shape) => {
            let mut params: Vec<String> = shape
                .params
                .iter()
                .map(|p| declare(store, &p.ty, p.name.clone()))
                .collect();
            if shape.varargs {
                params.push("...".into());
            }
            if params.is_empty() {
                params.push("void".into());
            }
            declare(store, &shape.ret, format!("{inner}({})", params.join(", ")))
        }
    }
}

/// `decl` with an alignment attribute in each dialect's spelling.
fn aligned_decl(decl: String, align: Option<u32>) -> String {
    match align {
        Some(n) => format!("TL_PRE_ALIGN({n}) {decl} TL_POST_ALIGN({n})"),
        None => decl,
    }
}

fn enum_base(size: u8, signed: bool) -> &'static str {
    match (size, signed) {
        (1, true) => "signed char",
        (1, false) => "unsigned char",
        (2, true) => "short",
        (2, false) => "unsigned short",
        (4, true) => "int",
        (4, false) => "unsigned int",
        (8, true) => "long long",
        (8, false) => "unsigned long long",
        _ => unreachable!("enum sizes are checked"),
    }
}

const C_HEADER: &str = "#include <stddef.h>\n#include <stdint.h>\n\
#if defined(_MSC_VER)\n#define TL_MS 1\n#define TL_ALIGN(n) __declspec(align(n))\n#define TL_ALIGNOF(t) __alignof(t)\n\
#define TL_PRE_ALIGN(n) __declspec(align(n))\n#define TL_POST_ALIGN(n)\n\
#else\n#define TL_MS 0\n#define TL_ALIGN(n) __attribute__((aligned(n)))\n#define TL_ALIGNOF(t) _Alignof(t)\n\
#define TL_PRE_ALIGN(n)\n#define TL_POST_ALIGN(n) __attribute__((aligned(n)))\n#define TL_PACKED __attribute__((packed))\n#endif\n\
#if defined(_M_X64) || defined(__x86_64__)\n#define TL_ARCH \"x64\"\n\
#elif defined(_M_IX86) || defined(__i386__)\n#define TL_ARCH \"x86\"\n\
#elif defined(_M_ARM64) || defined(__aarch64__)\n#define TL_ARCH \"arm64\"\n\
#else\n#define TL_ARCH \"unknown\"\n#endif\n\n";

fn guard(c: &mut String, applies: Applies, open: bool) {
    match (applies, open) {
        (Applies::All, _) => {}
        (Applies::Gnu, true) => c.push_str("#if !TL_MS\n"),
        (Applies::Gnu, false) => c.push_str("#endif\n"),
    }
}

/// A composite's fields. An unnamed non-bitfield member of a struct or
/// union type is emitted inline as an anonymous struct or union, which C11
/// allows only untagged; such members appear only in unpacked, unaligned
/// containers, so the inline body cannot pick up a `#pragma pack`.
fn emit_fields(c: &mut String, store: &TypeStore, comp: &Composite, indent: &str) {
    for field in &comp.fields {
        if field.name.is_empty() && field.bits.is_none() {
            let Ty::Ref(TypeRef::User(id)) = field.ty else {
                panic!("an unnamed member must name a struct or union");
            };
            let inner = store.get(id).expect("record");
            let (keyword, body) = match &inner.kind {
                Kind::Struct(body) => ("struct", body),
                Kind::Union(body) => ("union", body),
                _ => panic!("an unnamed member must name a struct or union"),
            };
            for unpacked in [comp, body] {
                assert!(
                    unpacked.packing == Packing::Default
                        && unpacked.alignment == Alignment::Default
                        && field.align.is_none(),
                    "anonymous members are emitted only in unpacked containers"
                );
            }
            assert!(
                body.fields.iter().all(|f| f.align.is_none()),
                "anonymous member bodies carry no alignment attributes"
            );
            writeln!(c, "{indent}{keyword} {{").unwrap();
            emit_fields(c, store, body, &format!("{indent}    "));
            writeln!(c, "{indent}}};").unwrap();
            continue;
        }
        let decl = aligned_decl(declare(store, &field.ty, field.name.clone()), field.align);
        match field.bits {
            Some(bits) => writeln!(c, "{indent}{decl} : {};", bits.width).unwrap(),
            None => writeln!(c, "{indent}{decl};").unwrap(),
        }
    }
}

fn c_source(corpus: &Corpus) -> String {
    let store = &corpus.store;
    let fixed_enums = corpus.suite == Suite::Enums;
    let mut c = format!(
        "/* Generated by tests/type_layouts.rs (scripts/regenerate-type-layouts.sh). Do not edit. */\n\
         /* Suite {}: {} */\n",
        corpus.suite.name(),
        match corpus.suite {
            Suite::C11 => "C11 (-std=c11, cl /TC /std:c11).",
            Suite::Enums => "fixed-underlying enums (-std=c23, cl /TP /std:c++17).",
        }
    );
    c.push_str(C_HEADER);
    for id in &corpus.order {
        let record = store.get(*id).expect("record");
        let applies = corpus.applies[id];
        let keyword = match record.kind {
            Kind::Struct(_) => "struct",
            Kind::Union(_) => "union",
            _ => continue,
        };
        guard(&mut c, applies, true);
        writeln!(c, "{keyword} {};", record.name).unwrap();
        guard(&mut c, applies, false);
    }
    c.push('\n');
    for id in &corpus.order {
        let record = store.get(*id).expect("record");
        let applies = corpus.applies[id];
        guard(&mut c, applies, true);
        match &record.kind {
            Kind::Enum {
                values,
                size,
                signed,
            } => {
                let values: Vec<String> = values
                    .iter()
                    .map(|v| format!("{} = {}", v.name, v.value))
                    .collect();
                if fixed_enums {
                    let base = enum_base(*size, *signed);
                    writeln!(
                        c,
                        "enum {} : {base} {{ {} }};",
                        record.name,
                        values.join(", ")
                    )
                    .unwrap();
                    writeln!(
                        c,
                        "static_assert(sizeof(enum {0}) == {size}, \"enum {0} size\");",
                        record.name
                    )
                    .unwrap();
                } else {
                    writeln!(c, "enum {} {{ {} }};", record.name, values.join(", ")).unwrap();
                }
            }
            Kind::Typedef(td) => writeln!(
                c,
                "typedef {};",
                aligned_decl(declare(store, &td.ty, record.name.clone()), td.align)
            )
            .unwrap(),
            Kind::Struct(comp) | Kind::Union(comp) => {
                let keyword = if matches!(record.kind, Kind::Struct(_)) {
                    "struct"
                } else {
                    "union"
                };
                if let Packing::Value(n) = comp.packing {
                    writeln!(c, "#pragma pack(push, {n})").unwrap();
                }
                let mut attributes = String::new();
                if comp.packing == Packing::GnuPacked {
                    attributes.push_str("TL_PACKED ");
                }
                if let Alignment::Explicit(n) = comp.alignment {
                    write!(attributes, "TL_ALIGN({n}) ").unwrap();
                }
                writeln!(c, "{keyword} {attributes}{} {{", record.name).unwrap();
                emit_fields(&mut c, store, comp, "    ");
                c.push_str("};\n");
                if let Packing::Value(_) = comp.packing {
                    c.push_str("#pragma pack(pop)\n");
                }
            }
            _ => {}
        }
        guard(&mut c, applies, false);
    }
    c.push_str(
        "\n#ifdef TL_DUMP\n#include <stdio.h>\n#include <string.h>\n\
         static void tl_bits(const char *name, const unsigned char *p, size_t n) {\n\
         \x20   size_t first = (size_t)-1, last = 0, count = 0, i;\n\
         \x20   for (i = 0; i < n * 8; i++) {\n\
         \x20       if ((p[i / 8] >> (i % 8)) & 1) { if (first == (size_t)-1) first = i; last = i; count++; }\n\
         \x20   }\n\
         \x20   if (count == 0 || last - first + 1 != count) { printf(\"%s error\\n\", name); return; }\n\
         \x20   printf(\"%s bit=%u width=%u\\n\", name, (unsigned)first, (unsigned)count);\n\
         }\n\
         int main(void) {\n\
         \x20   unsigned tl_records = 0;\n\
         \x20   printf(\"tl_target arch=%s pointer=%u\\n\", TL_ARCH, (unsigned)sizeof(void *));\n",
    );
    for id in &corpus.composites {
        let (record, comp) = corpus.composite(*id);
        let applies = corpus.applies[id];
        guard(&mut c, applies, true);
        let t = spelling(store, TypeRef::User(*id));
        let n = &record.name;
        writeln!(
            c,
            "    printf(\"{n} size=%u align=%u\\n\", (unsigned)sizeof({t}), (unsigned)TL_ALIGNOF({t})); tl_records++;"
        )
        .unwrap();
        for field in comp.fields.iter().filter(|f| !f.name.is_empty()) {
            let m = &field.name;
            match field.bits {
                None => writeln!(
                    c,
                    "    printf(\"{n}.{m} byte=%u\\n\", (unsigned)offsetof({t}, {m}));"
                )
                .unwrap(),
                Some(_) => {
                    let set = if is_bool(store, &field.ty) {
                        format!("u.v.{m} = 1;")
                    } else if fixed_enums {
                        format!(
                            "u.v.{m} = ({})-1;",
                            declare(store, &field.ty, String::new())
                        )
                    } else {
                        format!("u.v.{m} = 0; u.v.{m} = ~u.v.{m};")
                    };
                    writeln!(
                        c,
                        "    {{ union {{ {t} v; unsigned char b[sizeof({t})]; }} u; memset(&u, 0, sizeof u); {set} tl_bits(\"{n}.{m}\", u.b, sizeof u.b); }}"
                    )
                    .unwrap();
                }
            }
        }
        guard(&mut c, applies, false);
    }
    c.push_str("    printf(\"tl_summary records=%u\\n\", tl_records);\n    return 0;\n}\n#endif\n");
    c
}

fn is_bool(store: &TypeStore, ty: &Ty) -> bool {
    match ty {
        Ty::Ref(TypeRef::Builtin(B::Bool)) => true,
        Ty::Ref(TypeRef::User(id)) => {
            matches!(&store.get(*id).expect("record").kind, Kind::Typedef(t) if is_bool(store, &t.ty))
        }
        _ => false,
    }
}

fn digest(source: &str) -> String {
    Sha256::digest(source.replace("\r\n", "\n").as_bytes())
        .iter()
        .fold(String::new(), |mut s, b| {
            write!(s, "{b:02x}").unwrap();
            s
        })
}

// ---------------------------------------------------------------- layouts

/// One record's layout in the shared text form: `name size= align=`, then
/// `name.field byte=` or `name.field bit= width=` for named fields, in
/// field order. `name.#i bit= width=` rows (unnamed nonzero bitfield `i`)
/// come only from Clang's AST dump and the port; runtime dumps cannot
/// address unnamed members.
type Lines = BTreeMap<String, Vec<String>>;

fn is_ast_only(line: &str) -> bool {
    line.contains(".#")
}

/// The rows a runtime dump can produce.
fn runtime_view(lines: &Lines) -> Lines {
    lines
        .iter()
        .map(|(k, v)| {
            (
                k.clone(),
                v.iter().filter(|l| !is_ast_only(l)).cloned().collect(),
            )
        })
        .collect()
}

fn port_lines(corpus: &Corpus, t: &Target) -> Lines {
    port_lines_in(corpus, &corpus.store, t)
}

fn port_lines_in(corpus: &Corpus, store: &TypeStore, t: &Target) -> Lines {
    let mut layouts = store.layouts(t.abi);
    let mut out = Lines::new();
    for id in corpus.applicable(t) {
        let record = store.get(id).expect("record");
        let (Kind::Struct(comp) | Kind::Union(comp)) = &record.kind else {
            unreachable!()
        };
        let layout = layouts
            .record(TypeRef::User(id))
            .unwrap_or_else(|e| panic!("{} lays out on {}: {e}", record.name, t.triple));
        assert_eq!(
            layout.members.len(),
            comp.fields.len(),
            "one slot per field"
        );
        let mut lines = vec![format!(
            "{} size={} align={}",
            record.name, layout.layout.size, layout.layout.align
        )];
        for (i, (field, place)) in comp.fields.iter().zip(&layout.members).enumerate() {
            let barrier = field.bits.is_some_and(|b| b.width == 0);
            assert_eq!(place.is_none(), barrier, "{}: barrier slots", record.name);
            let Some(place) = place else { continue };
            let label = if field.name.is_empty() {
                format!("#{i}")
            } else {
                field.name.clone()
            };
            lines.push(match field.bits {
                None if field.name.is_empty() => continue,
                None => format!("{}.{label} byte={}", record.name, place.offset),
                Some(bits) => format!(
                    "{}.{label} bit={} width={}",
                    record.name,
                    place.offset * 8 + u32::from(place.first_bit),
                    bits.width
                ),
            });
        }
        out.insert(record.name.clone(), lines);
    }
    out
}

fn render(lines: &Lines) -> String {
    lines.values().flatten().fold(String::new(), |mut s, l| {
        s.push_str(l);
        s.push('\n');
        s
    })
}

/// Records whose rows differ, present on one side only included.
fn differing(a: &Lines, b: &Lines) -> BTreeSet<String> {
    a.keys()
        .chain(b.keys())
        .filter(|k| a.get(*k) != b.get(*k))
        .cloned()
        .collect()
}

/// A labelled report of the records that differ, describing at most
/// `limit` of them; `None` if the two agree.
fn differences(a_label: &str, a: &Lines, b_label: &str, b: &Lines, limit: usize) -> Option<String> {
    let names = differing(a, b);
    if names.is_empty() {
        return None;
    }
    let mut out = format!(
        "{a_label} vs {b_label}: {} record(s) differ{}",
        names.len(),
        if names.len() > limit {
            format!("; first {limit} shown")
        } else {
            String::new()
        }
    );
    let show =
        |l: Option<&Vec<String>>| l.map_or_else(|| "missing".to_owned(), |v| format!("{v:?}"));
    for name in names.iter().take(limit) {
        write!(
            out,
            "\n{name}:\n  {a_label:<28} {}\n  {b_label:<28} {}",
            show(a.get(name)),
            show(b.get(name))
        )
        .unwrap();
    }
    Some(out)
}

/// The expected named-member rows of a record: (field, is bitfield, width).
fn named_members(c: &Composite) -> Vec<(&str, Option<u8>)> {
    c.fields
        .iter()
        .filter(|f| !f.name.is_empty())
        .map(|f| (f.name.as_str(), f.bits.map(|b| b.width)))
        .collect()
}

/// The record a runtime dump is listing: its name, expected named members
/// and how many have been seen.
type OpenRecord<'c> = Option<(&'c str, Vec<(&'c str, Option<u8>)>, usize)>;

/// Parses and fully validates a compiled `TL_DUMP` program's output: the
/// compiled target, exactly one summary row per applicable record, every
/// named member in order with its declared width, no duplicate, missing or
/// unknown record, no bitfield read-back error, and the final count.
fn parse_runtime(text: &str, corpus: &Corpus, t: &Target) -> Result<Lines, String> {
    let expected: BTreeMap<&str, TypeId> = corpus
        .applicable(t)
        .map(|id| (corpus.record(id).name.as_str(), id))
        .collect();
    let mut out = Lines::new();
    let mut target = None;
    let mut summary = None;
    let mut current: OpenRecord = None;
    let close = |current: &mut OpenRecord| match current.take() {
        Some((name, members, seen)) if seen != members.len() => Err(format!(
            "{name}: {} of {} named members reported",
            seen,
            members.len()
        )),
        _ => Ok(()),
    };
    for line in text
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.is_empty())
    {
        if line.ends_with(" error") {
            return Err(format!(
                "{line}: a bitfield did not read back as one contiguous run"
            ));
        }
        if let Some(rest) = line.strip_prefix("tl_target ") {
            if target.replace(rest.to_owned()).is_some() {
                return Err("more than one tl_target row".into());
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("tl_summary records=") {
            close(&mut current)?;
            if summary.replace(rest.to_owned()).is_some() {
                return Err("more than one tl_summary row".into());
            }
            continue;
        }
        if summary.is_some() {
            return Err(format!("{line}: output after the summary"));
        }
        let (head, value) = line
            .split_once(' ')
            .ok_or_else(|| format!("{line}: malformed row"))?;
        match head.split_once('.') {
            None => {
                close(&mut current)?;
                let id = expected
                    .get(head)
                    .ok_or_else(|| format!("{head}: not an expected record for {}", t.triple))?;
                if out.contains_key(head) {
                    return Err(format!("{head}: reported twice"));
                }
                let mut parts = value.split(' ');
                let ok = |p: Option<&str>, key: &str| {
                    p.and_then(|p| p.strip_prefix(key))
                        .is_some_and(|v| v.parse::<u32>().is_ok())
                };
                if !(ok(parts.next(), "size=")
                    && ok(parts.next(), "align=")
                    && parts.next().is_none())
                {
                    return Err(format!("{line}: malformed size row"));
                }
                let (record, comp) = corpus.composite(*id);
                current = Some((record.name.as_str(), named_members(comp), 0));
                out.insert(head.to_owned(), vec![line.to_owned()]);
            }
            Some((name, member)) => {
                let Some((record, members, seen)) = current.as_mut() else {
                    return Err(format!("{line}: member row outside a record"));
                };
                if name != *record {
                    return Err(format!("{line}: member row of another record"));
                }
                let Some(&(want, bits)) = members.get(*seen) else {
                    return Err(format!("{line}: unexpected extra member"));
                };
                if member != want {
                    return Err(format!("{line}: expected member {want}"));
                }
                let valid = match bits {
                    None => value
                        .strip_prefix("byte=")
                        .is_some_and(|v| v.parse::<u32>().is_ok()),
                    Some(width) => value.split_once(' ').is_some_and(|(bit, w)| {
                        bit.strip_prefix("bit=")
                            .is_some_and(|v| v.parse::<u32>().is_ok())
                            && w == format!("width={width}")
                    }),
                };
                if !valid {
                    return Err(format!("{line}: malformed member row"));
                }
                *seen += 1;
                out.get_mut(name)
                    .expect("open record")
                    .push(line.to_owned());
            }
        }
    }
    let target = target.ok_or("no tl_target row: the dump did not run to completion")?;
    let want = format!("arch={} pointer={}", t.arch, t.pointer);
    if target != want {
        return Err(format!(
            "compiled for `{target}`, expected `{want}` ({})",
            t.triple
        ));
    }
    let summary = summary.ok_or("no tl_summary row: the dump was truncated")?;
    if summary != out.len().to_string() || out.len() != expected.len() {
        return Err(format!(
            "dump reports {summary} records and lists {}; {} expected",
            out.len(),
            expected.len()
        ));
    }
    Ok(out)
}

/// Parses clang's `-fdump-record-layouts` output for the applicable corpus
/// records: named members, AST-only rows for unnamed nonzero bitfields,
/// and a `byte:-` row exactly where the corpus has a zero-width barrier.
fn parse_clang(dump: &str, corpus: &Corpus, t: &Target) -> Result<Lines, String> {
    let by_name: BTreeMap<&str, TypeId> = corpus
        .applicable(t)
        .map(|id| (corpus.record(id).name.as_str(), id))
        .collect();
    let mut out = Lines::new();
    for block in dump.split("*** Dumping AST Record Layout").skip(1) {
        let mut rows = block.lines().filter(|l| l.contains('|'));
        let Some(header) = rows.next() else { continue };
        let title = header.split('|').nth(1).unwrap_or("").trim();
        let Some(name) = title
            .strip_prefix("struct ")
            .or_else(|| title.strip_prefix("union "))
        else {
            continue;
        };
        let Some(id) = by_name.get(name) else {
            continue;
        };
        if out.contains_key(name) {
            continue;
        }
        let (_, comp) = corpus.composite(*id);
        let mut members = Vec::new();
        let mut summary = None;
        for row in rows {
            let (offset, text) = row.split_once('|').expect("row has a bar");
            let text = text.strip_prefix(' ').unwrap_or(text);
            if let Some(s) = text.trim().strip_prefix("[sizeof=") {
                summary = Some(s.to_owned());
                break;
            }
            let indent = text.len() - text.trim_start().len();
            if indent == 2 {
                members.push((offset.trim().to_owned(), text.trim_end().to_owned()));
            }
        }
        let summary = summary.ok_or_else(|| format!("{name}: no size line"))?;
        let mut parts = summary.trim_end_matches(']').split(',');
        let size = parts.next().unwrap_or("").trim();
        let align = parts
            .next()
            .and_then(|p| p.trim().strip_prefix("align="))
            .ok_or_else(|| format!("{name}: no alignment"))?;
        if members.len() != comp.fields.len() {
            return Err(format!(
                "{name}: clang lists {} members, corpus has {}",
                members.len(),
                comp.fields.len()
            ));
        }
        let mut lines = vec![format!("{name} size={size} align={align}")];
        for (i, (field, (offset, text))) in comp.fields.iter().zip(members).enumerate() {
            let barrier = field.bits.is_some_and(|b| b.width == 0);
            if offset.ends_with(":-") != barrier {
                return Err(format!(
                    "{name}: member {i} ({text:?} at {offset}) does not match the corpus barrier layout"
                ));
            }
            if barrier || (field.name.is_empty() && field.bits.is_none()) {
                continue;
            }
            let label = if field.name.is_empty() {
                format!("#{i}")
            } else {
                if !text.ends_with(&format!(" {}", field.name)) {
                    return Err(format!(
                        "{name}: expected member {} but clang printed {text:?}",
                        field.name
                    ));
                }
                field.name.clone()
            };
            let parse = |s: &str| {
                s.parse::<u32>()
                    .map_err(|_| format!("{name}: bad offset {offset}"))
            };
            lines.push(match offset.split_once(':') {
                None => format!("{name}.{label} byte={}", parse(&offset)?),
                Some((byte, range)) => {
                    let (lo, hi) = range
                        .split_once('-')
                        .ok_or_else(|| format!("{name}: bad range {offset}"))?;
                    let (byte, lo, hi) = (parse(byte)?, parse(lo)?, parse(hi)?);
                    format!("{name}.{label} bit={} width={}", byte * 8 + lo, hi - lo + 1)
                }
            });
        }
        out.insert(name.to_owned(), lines);
    }
    if out.len() != by_name.len() {
        return Err(format!(
            "clang dumped {} of {} corpus records",
            out.len(),
            by_name.len()
        ));
    }
    Ok(out)
}

// ---------------------------------------------------------------- fixture files

#[derive(Clone, Debug, PartialEq, Eq)]
struct Header {
    compiler: String,
    producer: String,
    target: String,
    flags: String,
    suite: String,
    source: String,
    records: usize,
}

const HEADER_KEYS: [&str; 7] = [
    "compiler",
    "producer",
    "target",
    "flags",
    "suite",
    "source-sha256",
    "records",
];

fn render_fixture(header: &Header, lines: &Lines) -> String {
    let generator = if header.compiler == "cl" {
        "scripts/regenerate-type-layouts-msvc.ps1"
    } else {
        "scripts/regenerate-type-layouts.sh"
    };
    format!(
        "# Generated by {generator}. Do not edit.\n\
         # compiler: {}\n# producer: {}\n# target: {}\n# flags: {}\n# suite: {}\n# source-sha256: {}\n# records: {}\n{}",
        header.compiler,
        header.producer,
        header.target,
        header.flags,
        header.suite,
        header.source,
        header.records,
        render(lines)
    )
}

fn parse_fixture(text: &str) -> Result<(Header, Lines), String> {
    let mut values = BTreeMap::new();
    let mut body = String::new();
    for line in text.lines().map(|l| l.trim_end_matches('\r')) {
        if let Some(comment) = line.strip_prefix("# ") {
            if let Some((key, value)) = comment.split_once(": ")
                && HEADER_KEYS.contains(&key)
                && values.insert(key, value.to_owned()).is_some()
            {
                return Err(format!("duplicate header {key}"));
            }
        } else if !line.is_empty() {
            body.push_str(line);
            body.push('\n');
        }
    }
    let mut get = |key: &str| {
        values
            .remove(key)
            .ok_or_else(|| format!("missing header {key}"))
    };
    let header = Header {
        compiler: get("compiler")?,
        producer: get("producer")?,
        target: get("target")?,
        flags: get("flags")?,
        suite: get("suite")?,
        source: get("source-sha256")?,
        records: get("records")?
            .parse()
            .map_err(|_| "bad records header".to_owned())?,
    };
    let mut lines = Lines::new();
    for line in body.lines() {
        let key = line
            .split([' ', '.'])
            .next()
            .expect("record name")
            .to_owned();
        lines.entry(key).or_default().push(line.to_owned());
    }
    if lines.len() != header.records {
        return Err(format!(
            "header says {} records, file has {}",
            header.records,
            lines.len()
        ));
    }
    Ok((header, lines))
}

/// Reads a fixture and checks it belongs to this suite, target, compiler
/// and current source.
fn load_fixture(
    path: &Path,
    corpus: &Corpus,
    t: &Target,
    compiler: &str,
    source: &str,
) -> Result<Lines, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let (header, lines) = parse_fixture(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    check_header(&header, corpus, t, compiler, source)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(lines)
}

fn check_header(
    header: &Header,
    corpus: &Corpus,
    t: &Target,
    compiler: &str,
    source: &str,
) -> Result<(), String> {
    if header.compiler != compiler
        || header.target != t.triple
        || header.suite != corpus.suite.name()
    {
        return Err(format!(
            "is a {} {} {} file, expected {compiler} {} {}",
            header.compiler,
            header.target,
            header.suite,
            t.triple,
            corpus.suite.name()
        ));
    }
    if header.source != digest(source) {
        return Err(format!(
            "is stale: generated from source {} but {} is now {}; regenerate it",
            header.source,
            corpus.suite.source_name(),
            digest(source)
        ));
    }
    let want = corpus.applicable(t).count();
    if header.records != want {
        return Err(format!("lists {} records, {want} expected", header.records));
    }
    Ok(())
}

/// Writes a complete file next to its destination and renames it into place.
fn publish(path: &Path, contents: &str) {
    let dir = path.parent().expect("fixture directory");
    std::fs::create_dir_all(dir).expect("create fixture directory");
    let staged = dir.join(format!(
        ".{}.staged",
        path.file_name()
            .and_then(|n| n.to_str())
            .expect("file name")
    ));
    std::fs::write(&staged, contents).expect("stage fixture");
    std::fs::rename(&staged, path).expect("publish fixture");
}

/// `(suite, triple) -> {record: reason}` from `divergences.txt`: records
/// where native `cl` and Clang's MS emulation deliberately disagree.
type Divergences = BTreeMap<(String, String), BTreeMap<String, String>>;

fn divergences() -> Divergences {
    let text =
        std::fs::read_to_string(fixtures().join("divergences.txt")).expect("divergences.txt");
    parse_divergences(&text).unwrap_or_else(|e| panic!("divergences.txt: {e}"))
}

/// Parses the manifest. Every group must name a suite and a target whose
/// authority is native `cl`, so a mistyped group cannot be silently unused.
fn parse_divergences(text: &str) -> Result<Divergences, String> {
    let mut out = Divergences::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let mut parts = line.splitn(4, ' ');
        let (Some(suite), Some(triple), Some(record), Some(reason)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(format!("malformed line {line:?}"));
        };
        if !SUITES.iter().any(|s| s.name() == suite) {
            return Err(format!("unknown suite {suite:?} in {line:?}"));
        }
        if !TARGETS
            .iter()
            .any(|t| t.triple == triple && matches!(t.authority, Authority::Cl(_)))
        {
            return Err(format!(
                "{triple:?} is not a target with a native cl authority, in {line:?}"
            ));
        }
        let previous = out
            .entry((suite.into(), triple.into()))
            .or_default()
            .insert(record.into(), reason.into());
        if previous.is_some() {
            return Err(format!("{suite} {triple} lists {record} twice"));
        }
    }
    Ok(out)
}

/// Checks that exactly the manifest's records differ between two layout
/// sets, failing on a new divergence or an obsolete exception.
fn check_divergences(
    corpus: &Corpus,
    t: &Target,
    manifest: &Divergences,
    a_label: &str,
    a: &Lines,
    b_label: &str,
    b: &Lines,
) -> Result<(), String> {
    let listed: BTreeSet<String> = manifest
        .get(&(corpus.suite.name().into(), t.triple.into()))
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    let found = differing(a, b);
    if found == listed {
        return Ok(());
    }
    let new: Vec<_> = found.difference(&listed).collect();
    let obsolete: Vec<_> = listed.difference(&found).collect();
    Err(format!(
        "{a_label} vs {b_label}: divergences.txt does not match. New: {new:?}. Obsolete: {obsolete:?}.{}",
        differences(a_label, a, b_label, b, 8)
            .map(|d| format!("\n{d}"))
            .unwrap_or_default()
    ))
}

/// Checks live `cl` output against the Clang companion and the manifest; a
/// companion that fails to load is itself a failure.
fn live_divergences(
    corpus: &Corpus,
    t: &Target,
    manifest: &Divergences,
    label: &str,
    lines: &Lines,
    companion_path: &Path,
    text: &str,
) -> Option<String> {
    match load_fixture(companion_path, corpus, t, "clang", text) {
        Err(e) => Some(format!("{label}: companion clang/{}: {e}", t.triple)),
        Ok(companion) => check_divergences(
            corpus,
            t,
            manifest,
            label,
            lines,
            &format!("fixture clang/{}", t.triple),
            &runtime_view(&companion),
        )
        .err(),
    }
}

// ---------------------------------------------------------------- offline tests

#[test]
fn corpus_sources_are_current() {
    for suite in SUITES {
        let corpus = suite.corpus();
        let path = suite.dir().join(suite.source_name());
        let checked_in =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert!(
            checked_in.replace("\r\n", "\n") == c_source(&corpus),
            "{} is stale; run scripts/regenerate-type-layouts.sh",
            path.display()
        );
    }
    assert!(c11_corpus().composites.len() > 270);
}

/// Compares the port with one target's authority below `root`, and for
/// native `cl` authorities checks the manifest against the Clang companion.
fn compare_target(
    corpus: &Corpus,
    source: &str,
    t: &Target,
    manifest: &Divergences,
    root: &Path,
) -> Vec<String> {
    let suite = corpus.suite;
    let mut failures = Vec::new();
    let port = port_lines(corpus, t);
    let port_label = format!("Rust {:?}", t.abi);
    match t.authority {
        Authority::Clang => {
            let path = suite.authority_path_in(root, t);
            match load_fixture(&path, corpus, t, "clang", source) {
                Err(e) => failures.push(e),
                Ok(file) => failures.extend(differences(
                    &format!("fixture {}/{}", suite.name(), t.triple),
                    &file,
                    &port_label,
                    &port,
                    8,
                )),
            }
        }
        Authority::Cl(arch) => {
            let path = suite.authority_path_in(root, t);
            if !path.exists() {
                failures.push(format!(
                    "{}: the adopted native cl authority is missing; run scripts/regenerate-type-layouts-msvc.ps1 -Arch {arch}",
                    path.display()
                ));
                return failures;
            }
            let companion = match load_fixture(
                &suite.companion_path_in(root, t),
                corpus,
                t,
                "clang",
                source,
            ) {
                Ok(lines) => lines,
                Err(e) => {
                    failures.push(e);
                    return failures;
                }
            };
            match load_fixture(&path, corpus, t, "cl", source) {
                Err(e) => failures.push(e),
                Ok(cl) => {
                    let cl_label = format!("fixture cl {arch} {}", t.triple);
                    failures.extend(differences(
                        &cl_label,
                        &cl,
                        &port_label,
                        &runtime_view(&port),
                        8,
                    ));
                    if let Err(e) = check_divergences(
                        corpus,
                        t,
                        manifest,
                        &cl_label,
                        &cl,
                        &format!("fixture clang/{}", t.triple),
                        &runtime_view(&companion),
                    ) {
                        failures.push(e);
                    }
                }
            }
        }
    }
    failures
}

#[test]
fn port_matches_compiler_expectations() {
    let manifest = divergences();
    let mut failures = Vec::new();
    for suite in SUITES {
        let corpus = suite.corpus();
        let source = c_source(&corpus);
        corpus
            .store
            .validate(Abi::X64Gcc)
            .expect("the corpus validates");
        for t in &TARGETS {
            failures.extend(compare_target(&corpus, &source, t, &manifest, &fixtures()));
        }
    }
    eprintln!(
        "aarch64-pc-windows-msvc layouts are Clang-only (provisional) until a native ARM64 cl dump is adopted"
    );
    assert!(
        failures.is_empty(),
        "layout mismatches:\n{}",
        failures.join("\n\n")
    );
}

#[test]
fn missing_native_authority_is_a_failure() {
    let corpus = c11_corpus();
    let source = c_source(&corpus);
    let t = target_of(Abi::X64Windows);
    let root = tempfile::tempdir().expect("temporary directory");
    let companion = Suite::C11.companion_path_in(root.path(), t);
    std::fs::create_dir_all(companion.parent().expect("clang dir")).expect("clang dir");
    std::fs::copy(Suite::C11.companion_path(t), &companion).expect("copy companion");
    let failures = compare_target(&corpus, &source, t, &divergences(), root.path());
    assert!(
        failures
            .iter()
            .any(|f| f.contains("regenerate-type-layouts-msvc.ps1")),
        "{failures:?}"
    );
}

#[test]
fn divergence_manifest_rejects_unknown_groups() {
    for bad in [
        "enum x86_64-pc-windows-msvc en_zero r",
        "c11 x86_64-linux-gnu r001 r",
        "c11 aarch64-pc-windows-msvc r001 r",
        "c11 x86_64-pc-windows-msvc",
        "c11 x86_64-pc-windows-msvc r001 one\nc11 x86_64-pc-windows-msvc r001 two",
    ] {
        assert!(parse_divergences(bad).is_err(), "{bad}");
    }
    let real = std::fs::read_to_string(fixtures().join("divergences.txt")).expect("manifest");
    parse_divergences(&real).expect("the real manifest");
}

#[test]
fn divergence_check_reports_new_and_obsolete() {
    // Synthetic rows exercise the checker only; they are not expectations.
    let corpus = c11_corpus();
    let t = target_of(Abi::X64Windows);
    let text = std::fs::read_to_string(Suite::C11.companion_path(t)).expect("companion");
    let (_, b) = parse_fixture(&text).expect("companion rows");
    let mut names = b.keys();
    let (altered, other) = (
        names.next().expect("record").clone(),
        names.next().expect("record").clone(),
    );
    let mut a = b.clone();
    a.get_mut(&altered).expect("rows")[0] = format!("{altered} size=99999 align=1");
    let manifest = |records: &[&String]| -> Divergences {
        let mut m = Divergences::new();
        m.insert(
            ("c11".into(), t.triple.into()),
            records
                .iter()
                .map(|r| ((*r).clone(), "reason".into()))
                .collect(),
        );
        m
    };
    let check = |m: &Divergences| check_divergences(&corpus, t, m, "a", &a, "b", &b);
    let err = check(&Divergences::new()).expect_err("a new divergence");
    assert!(err.contains(&format!("New: [{altered:?}]")), "{err}");
    let err = check(&manifest(&[&other])).expect_err("an obsolete entry");
    assert!(err.contains(&format!("Obsolete: [{other:?}]")), "{err}");
    check(&manifest(&[&altered])).expect("exactly the listed record");
}

#[test]
fn live_companion_load_errors_are_reported() {
    let corpus = c11_corpus();
    let source = c_source(&corpus);
    let t = target_of(Abi::X64Windows);
    let missing = tempfile::tempdir()
        .expect("temporary directory")
        .path()
        .join("clang/none.txt");
    let err = live_divergences(
        &corpus,
        t,
        &divergences(),
        "cl x64 measured",
        &Lines::new(),
        &missing,
        &source,
    )
    .expect("a load error is reported");
    assert!(err.contains("companion"), "{err}");
}

/// Explicit-offset mirrors of aligned and plain records, built from the
/// compiler output, must lay out in arrays and containers exactly like the
/// computed originals do in the compiler. Each mirror's pack floor is the
/// importer's evidence (the declaration's own request, read from the
/// computed original), not an expected layout.
#[test]
fn explicit_mirrors_lay_out_like_compilers() {
    let corpus = c11_corpus();
    let source = c_source(&corpus);
    let mirrored = ["h_aligned16", "h_union_align32", "p_req2", "m_plain"];
    let containers = [
        "h_aligned16_array",
        "h_holds_aligned",
        "h_pack2_holds_aligned",
        "h_union_align32_array",
        "p_req2_pack1",
        "p_req2_pack2",
        "p_req2_union_pack1",
        "p_req2_wrap_pack1",
        "p_req2_array_pack1",
        "p_req2_typedef_pack1",
        "m_plain_pack1",
        "m_plain_union_pack1",
    ];
    let mut checked = 0;
    let mut failures = Vec::new();
    for t in &TARGETS {
        let compiler = match t.authority {
            Authority::Clang => "clang",
            Authority::Cl(_) => "cl",
        };
        let path = Suite::C11.authority_path(t);
        let file = match load_fixture(&path, &corpus, t, compiler, &source) {
            Ok(file) => file,
            Err(e) => {
                failures.push(e);
                continue;
            }
        };
        let mut store = corpus.store.clone();
        let mut computed = corpus.store.layouts(t.abi);
        for name in mirrored {
            let id = corpus.by_name(name);
            let rows = &file[name];
            let number = |row: &str, key: &str| -> u32 {
                row.split(' ')
                    .find_map(|p| p.strip_prefix(key))
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(|| panic!("{row}: {key}"))
            };
            let mut record = store.get(id).expect("record").clone();
            let (Kind::Struct(c) | Kind::Union(c)) = &mut record.kind else {
                unreachable!()
            };
            // The floor follows from the declared request and the measured
            // alignment alone (the mirrored records hold no floor-carrying
            // members): none outside MS ABIs or without a request, the
            // requested value for `cl`, and the whole alignment for Clang's
            // MS mode. The port's computed floor must agree.
            let align = number(&rows[0], "align=");
            let floor = match (t.ms, c.alignment, t.authority) {
                (false, ..) | (true, Alignment::Default | Alignment::Machine, _) => 1,
                (true, Alignment::Explicit(n), Authority::Cl(_)) => n,
                (true, Alignment::Explicit(_), Authority::Clang) => align,
            };
            let computed_floor = computed
                .record(TypeRef::User(id))
                .expect("computed original")
                .align_floor;
            assert_eq!(computed_floor, floor, "{} {name} floor", t.triple);
            c.packing = Packing::Disabled;
            c.size = number(&rows[0], "size=");
            c.alignment = Alignment::Explicit(align);
            c.align_floor = floor;
            for field in &mut c.fields {
                let row = rows
                    .iter()
                    .find(|r| r.starts_with(&format!("{name}.{} ", field.name)))
                    .expect("named field row");
                field.offset = number(row, "byte=");
            }
            store.replace(record).expect("explicit mirror");
        }
        let port = port_lines_in(&corpus, &store, t);
        for name in containers {
            let want = &file[name];
            let got = &port[name];
            let got: Vec<String> = if compiler == "cl" {
                got.iter().filter(|l| !is_ast_only(l)).cloned().collect()
            } else {
                got.clone()
            };
            if &got != want {
                failures.push(format!(
                    "{} {name} with explicit mirrors: port {got:?}, {compiler} {want:?}",
                    t.triple
                ));
            }
            checked += 1;
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert_eq!(checked, TARGETS.len() * containers.len());
}

#[test]
fn oracle_parsers_reject_bad_input() {
    let corpus = c11_corpus();
    let t = target_of(Abi::X64Gcc);
    // A synthetic but complete dump, built from the port's rows: this test
    // checks the parser, not layouts.
    let port = runtime_view(&port_lines(&corpus, t));
    let mut good = String::from("tl_target arch=x64 pointer=8\n");
    good.push_str(&render(&port));
    let good_summary = format!("{good}tl_summary records={}\n", port.len());
    assert_eq!(parse_runtime(&good_summary, &corpus, t), Ok(port.clone()));

    let reject = |text: &str, what: &str| {
        let e = parse_runtime(text, &corpus, t).expect_err(what);
        eprintln!("{what}: {e}");
    };
    reject(&good, "truncated: no summary");
    let half: String = good_summary
        .lines()
        .take(40)
        .map(|l| format!("{l}\n"))
        .collect();
    reject(&half, "truncated mid-way");
    reject(
        &good_summary.replace("arch=x64 pointer=8", "arch=x86 pointer=4"),
        "wrong-target cl",
    );
    let first = port.values().next().expect("record").join("\n");
    reject(&format!("{first}\n{good_summary}"), "duplicate record");
    reject(
        &good_summary.replace("h_zero_mid ", "h_unknown "),
        "unknown record",
    );
    reject(
        &good_summary.replace("h_mixed_bits.c ", "h_mixed_bits.zz "),
        "wrong member",
    );
    let missing: String = good_summary
        .lines()
        .filter(|l| !l.starts_with("h_mixed_bits.d "))
        .map(|l| format!("{l}\n"))
        .collect();
    reject(&missing, "missing member");
    let bit_row = good_summary
        .lines()
        .find(|l| l.contains(" bit="))
        .expect("a bitfield row");
    let (bit_head, _) = bit_row.split_once(' ').expect("row");
    reject(
        &good_summary.replace(bit_row, &format!("{bit_head} error")),
        "bit read-back error",
    );

    // Fixture headers bind the suite, target, compiler and source digest.
    let source = c_source(&corpus);
    let lines = port_lines(&corpus, t);
    let header = Header {
        compiler: "clang".into(),
        producer: "clang version test".into(),
        target: t.triple.into(),
        flags: "-x c -std=c11".into(),
        suite: "c11".into(),
        source: digest(&source),
        records: lines.len(),
    };
    let (parsed, parsed_lines) =
        parse_fixture(&render_fixture(&header, &lines)).expect("round trip");
    assert_eq!((&parsed, &parsed_lines), (&header, &lines));
    check_header(&parsed, &corpus, t, "clang", &source).expect("current");
    let stale = check_header(&parsed, &corpus, t, "clang", &format!("{source} "))
        .expect_err("stale source digest");
    assert!(stale.contains("stale"), "{stale}");
    assert!(
        check_header(&parsed, &corpus, t, "cl", &source).is_err(),
        "wrong compiler"
    );
    assert!(
        check_header(&parsed, &corpus, target_of(Abi::X86Gcc), "clang", &source).is_err(),
        "wrong target"
    );

    // Labels follow their own side whichever way round they are passed.
    let mut changed = lines.clone();
    changed.get_mut("h_zero_mid").expect("record")[0] = "h_zero_mid size=99 align=1".into();
    let ab =
        differences("cl x64 measured", &lines, "Rust X64Windows", &changed, 8).expect("differ");
    let ba =
        differences("Rust X64Windows", &changed, "cl x64 measured", &lines, 8).expect("differ");
    for report in [&ab, &ba] {
        assert!(report.contains("1 record(s) differ"), "{report}");
        let measured = report
            .lines()
            .find(|l| l.trim_start().starts_with("cl x64 measured "))
            .expect("measured row");
        assert!(!measured.contains("size=99"), "{report}");
    }
}

// ---------------------------------------------------------------- live oracles

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Compare,
    WriteClang,
    WriteCl(&'static str),
}

fn mode() -> Option<Mode> {
    let value = std::env::var("GHIDRA_RUST_LAYOUT_ORACLE").ok()?;
    Some(match value.as_str() {
        "" => return None,
        "1" => Mode::Compare,
        "write" => Mode::WriteClang,
        "write-cl" => match std::env::var("GHIDRA_RUST_LAYOUT_CL_ARCH").as_deref() {
            Ok("x64") => Mode::WriteCl("x64"),
            Ok("x86") => Mode::WriteCl("x86"),
            other => panic!("write-cl needs GHIDRA_RUST_LAYOUT_CL_ARCH=x64 or x86, got {other:?}"),
        },
        other => {
            panic!("unknown GHIDRA_RUST_LAYOUT_ORACLE mode {other:?}; use 1, write or write-cl")
        }
    })
}

fn run(cmd: &mut Command) -> Result<String, String> {
    let out = cmd.output().map_err(|e| format!("{cmd:?}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{cmd:?} failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
                .lines()
                .chain(String::from_utf8_lossy(&out.stdout).lines())
                .take(20)
                .collect::<Vec<_>>()
                .join("\n")
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn clang_flags(suite: Suite, t: &Target) -> Vec<String> {
    vec![
        format!("--target={}", t.triple),
        "-x".into(),
        "c".into(),
        suite.gnu_std().into(),
        "-ffreestanding".into(),
        "-fsyntax-only".into(),
        // Attribute spellings must not be silently ignored.
        "-Wno-everything".into(),
        "-Werror=ignored-attributes".into(),
        "-Werror=unknown-attributes".into(),
        "-Xclang".into(),
        "-fdump-record-layouts-complete".into(),
    ]
}

/// Clang flags that parse a suite's declarations the way `cl` reads them,
/// when that differs from the C dump: the enums suite is C++17 under `cl`
/// (`/TP`), where C-only spellings such as `enum e : 5;` fail.
fn cl_dialect_flags(suite: Suite, t: &Target) -> Option<Vec<String>> {
    if suite.cl_language()[0] != "/TP" {
        return None;
    }
    Some(vec![
        format!("--target={}", t.triple),
        "-x".into(),
        "c++".into(),
        "-std=c++17".into(),
        "-fms-compatibility".into(),
        "-ffreestanding".into(),
        "-fsyntax-only".into(),
        "-Wno-everything".into(),
    ])
}

fn clang_lines(clang: &str, source: &Path, corpus: &Corpus, t: &Target) -> Result<Lines, String> {
    let dump = run(Command::new(clang)
        .arg("--no-default-config")
        .args(clang_flags(corpus.suite, t))
        .arg(source))?;
    parse_clang(&dump, corpus, t)
}

/// Builds and runs the corpus's dump program with a native compiler.
fn runtime_lines(
    compiler: &[&str],
    source: &Path,
    dir: &Path,
    corpus: &Corpus,
    t: &Target,
) -> Result<Lines, String> {
    let tag = format!("{}-{}", corpus.suite.name(), t.triple);
    let exe = dir.join(format!("oracle-{tag}{}", std::env::consts::EXE_SUFFIX));
    let mut cmd = Command::new(compiler[0]);
    cmd.args(&compiler[1..]).current_dir(dir);
    if compiler[0] == "cl" {
        cmd.args(["/nologo", "/W0"])
            .args(corpus.suite.cl_language())
            .arg("/DTL_DUMP")
            .arg(source)
            .arg(format!("/Fe:{}", exe.display()))
            .arg(format!("/Fo:{}\\", dir.display()));
    } else {
        cmd.args([corpus.suite.gnu_std(), "-w", "-DTL_DUMP"])
            .arg(source)
            .arg("-o")
            .arg(&exe);
    }
    run(&mut cmd)?;
    let text = run(&mut Command::new(&exe))?;
    parse_runtime(&text, corpus, t)
}

fn tool_version(tool: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(tool).args(args).output().ok()?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    text.lines()
        .find(|l| !l.trim().is_empty())
        .map(|l| l.trim().to_owned())
}

/// `cl`'s banner and target ABI, if `cl` is on PATH. The banner is on
/// stderr; stdout has a `usage:` line.
fn cl_banner() -> Option<(String, Abi)> {
    let run = Command::new("cl").output().ok()?;
    let stderr = String::from_utf8_lossy(&run.stderr);
    let banner = stderr
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("Microsoft (R) C/C++"))
        .unwrap_or_else(|| panic!("cl ran but printed no compiler banner: {stderr}"))
        .to_owned();
    let abi = if banner.ends_with("for x64") {
        Abi::X64Windows
    } else if banner.ends_with("for x86") {
        Abi::X86Windows
    } else if banner.ends_with("for ARM64") {
        Abi::Aarch64Windows
    } else {
        panic!("unrecognised cl target: {banner}")
    };
    Some((banner, abi))
}

/// Compiles, links and runs a tiny `gcc -m32` program using the headers
/// `TL_DUMP` needs. `Err` says why i386 is unavailable; execution blocked
/// by a host sandbox is reported as such.
fn gcc_m32_probe(dir: &Path) -> Result<(), String> {
    let probe = dir.join("probe32.c");
    std::fs::write(
        &probe,
        "#include <stddef.h>\n#include <stdint.h>\n#include <stdio.h>\n#include <string.h>\n\
         int main(void) { char b[4]; memset(b, 0, sizeof b); printf(\"%u\\n\", (unsigned)sizeof(void *)); return 0; }\n",
    )
    .expect("write probe");
    let exe = dir.join("probe32");
    run(Command::new("gcc")
        .args(["-m32", "-std=c11"])
        .arg(&probe)
        .arg("-o")
        .arg(&exe))
    .map_err(|e| format!("gcc -m32 cannot build programs: {e}"))?;
    let out = Command::new(&exe)
        .output()
        .map_err(|e| format!("i386 programs cannot be started: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "i386 execution failed ({}); a host sandbox may forbid it",
            out.status
        ));
    }
    if String::from_utf8_lossy(&out.stdout).trim() != "4" {
        return Err("gcc -m32 did not build a 32-bit program".into());
    }
    Ok(())
}

#[test]
fn compilers_agree_with_port() {
    let Some(mode) = mode() else {
        eprintln!(
            "skipped: set GHIDRA_RUST_LAYOUT_ORACLE=1 to compare local compilers, =write (Linux, clang) or =write-cl (Windows, cl) to regenerate"
        );
        return;
    };
    let manifest = divergences();
    let dir = tempfile::tempdir().expect("temporary directory");
    let corpora: Vec<Corpus> = SUITES.iter().map(|s| s.corpus()).collect();
    let mut sources = BTreeMap::new();
    for corpus in &corpora {
        let text = c_source(corpus);
        let path = dir.path().join(corpus.suite.source_name());
        std::fs::write(&path, &text).expect("write source");
        sources.insert(corpus.suite, (path, text));
    }
    let mut failures = Vec::new();
    let mut checked = Vec::new();

    let clang = std::env::var("CLANG").unwrap_or_else(|_| "clang".into());
    let clang_version = tool_version(&clang, &["--no-default-config", "--version"]);
    let cl = if cfg!(windows) { cl_banner() } else { None };

    match mode {
        Mode::Compare => {}
        Mode::WriteClang => {
            let version = clang_version
                .clone()
                .expect("regeneration needs clang on PATH (or CLANG=...)");
            let filter = std::env::var("GHIDRA_RUST_LAYOUT_WRITE_TARGET").ok();
            let targets: Vec<_> = TARGETS
                .iter()
                .filter(|t| filter.as_ref().is_none_or(|s| s == t.triple))
                .collect();
            assert!(!targets.is_empty(), "unknown layout target {filter:?}");
            for corpus in &corpora {
                let (path, text) = &sources[&corpus.suite];
                let source = corpus.suite.dir().join(corpus.suite.source_name());
                if filter.is_some() {
                    let old = std::fs::read_to_string(&source).expect("existing corpus");
                    assert!(
                        old.replace("\r\n", "\n") == *text,
                        "regenerate all targets after changing the corpus"
                    );
                } else {
                    publish(&source, text);
                }
                for &t in &targets {
                    let lines = clang_lines(&clang, path, corpus, t).unwrap_or_else(|e| {
                        panic!("clang {} {}: {e}", corpus.suite.name(), t.triple)
                    });
                    let header = Header {
                        compiler: "clang".into(),
                        producer: version.clone(),
                        target: t.triple.into(),
                        flags: clang_flags(corpus.suite, t)
                            .into_iter()
                            .filter(|f| !f.starts_with("--target"))
                            .collect::<Vec<_>>()
                            .join(" "),
                        suite: corpus.suite.name().into(),
                        source: digest(text),
                        records: lines.len(),
                    };
                    publish(
                        &corpus.suite.clang_path(t),
                        &render_fixture(&header, &lines),
                    );
                }
            }
            eprintln!(
                "regenerated {} Clang files from {version}; native cl files untouched",
                corpora.len() * targets.len()
            );
            // A single cross target can be regenerated on a host with
            // only a Clang frontend. The offline corpus comparison checks
            // all generated files, including the newly written target.
            if filter.is_some() {
                return;
            }
        }
        Mode::WriteCl(arch) => {
            let (banner, abi) = cl
                .clone()
                .expect("write-cl needs cl on PATH (a Visual Studio developer shell)");
            let t = target_of(abi);
            assert_eq!(
                t.authority,
                Authority::Cl(arch),
                "the developer shell's cl ({banner}) does not target {arch}"
            );
            for corpus in &corpora {
                let (path, text) = &sources[&corpus.suite];
                let checked_in = corpus.suite.dir().join(corpus.suite.source_name());
                let current = std::fs::read_to_string(&checked_in)
                    .is_ok_and(|s| s.replace("\r\n", "\n") == *text);
                assert!(
                    current,
                    "{} is stale; regenerate it on Linux first",
                    checked_in.display()
                );
                let lines = runtime_lines(&["cl"], path, dir.path(), corpus, t)
                    .unwrap_or_else(|e| panic!("cl {} {}: {e}", corpus.suite.name(), t.triple));
                let [language, standard] = corpus.suite.cl_language();
                let header = Header {
                    compiler: "cl".into(),
                    producer: banner.clone(),
                    target: t.triple.into(),
                    flags: format!("/nologo /W0 {language} {standard} /DTL_DUMP"),
                    suite: corpus.suite.name().into(),
                    source: digest(text),
                    records: lines.len(),
                };
                publish(
                    &corpus.suite.authority_path(t),
                    &render_fixture(&header, &lines),
                );
                eprintln!(
                    "wrote {} from {banner}: {} records",
                    corpus.suite.authority_path(t).display(),
                    lines.len()
                );
            }
        }
    }

    // Clang: every target against its own file; the port where Clang is
    // the authority.
    match &clang_version {
        Some(version) => {
            for corpus in &corpora {
                let (path, text) = &sources[&corpus.suite];
                for t in &TARGETS {
                    let label = format!("clang {} measured ({})", t.triple, corpus.suite.name());
                    let lines = match clang_lines(&clang, path, corpus, t) {
                        Ok(lines) => lines,
                        Err(e) => {
                            failures.push(format!("{label}: {e}"));
                            continue;
                        }
                    };
                    let file_path = corpus.suite.clang_path(t);
                    match load_fixture(&file_path, corpus, t, "clang", text) {
                        Err(e) => failures.push(e),
                        Ok(file) => failures.extend(differences(
                            &label,
                            &lines,
                            &format!("fixture {}", file_path.display()),
                            &file,
                            8,
                        )),
                    }
                    if t.authority == Authority::Clang {
                        failures.extend(differences(
                            &label,
                            &lines,
                            &format!("Rust {:?}", t.abi),
                            &port_lines(corpus, t),
                            8,
                        ));
                    }
                    checked.push(format!("{label}: {} records ({version})", lines.len()));
                }
                for t in TARGETS
                    .iter()
                    .filter(|t| matches!(t.authority, Authority::Cl(_)))
                {
                    if let Some(flags) = cl_dialect_flags(corpus.suite, t) {
                        let label = format!(
                            "clang {} cl-dialect parse ({})",
                            t.triple,
                            corpus.suite.name()
                        );
                        match run(Command::new(&clang).args(flags).arg(path)) {
                            Ok(_) => checked.push(label),
                            Err(e) => failures.push(format!("{label}: {e}")),
                        }
                    }
                }
            }
        }
        None if cfg!(windows) => eprintln!("clang not found; Clang targets not checked"),
        None => failures.push("clang not found on PATH (or CLANG=...)".into()),
    }

    // Native compilers: the runtime dump against the authority and the port.
    let mut natives: Vec<(Abi, Vec<&'static str>, String)> = Vec::new();
    if cfg!(windows) {
        match &cl {
            None => failures.push(
                "Windows oracle runs need a native cl compile and run: open a Visual Studio developer shell".into(),
            ),
            Some((banner, abi)) => {
                if let Ok(arch) = std::env::var("GHIDRA_RUST_LAYOUT_CL_ARCH")
                    && target_of(*abi).arch != arch
                {
                    failures.push(format!("cl targets {:?}, but GHIDRA_RUST_LAYOUT_CL_ARCH={arch}", abi));
                }
                natives.push((*abi, vec!["cl"], banner.clone()));
            }
        }
    } else if let Some(machine) = tool_version("gcc", &["-dumpmachine"]) {
        let version = tool_version("gcc", &["--version"]).unwrap_or_default();
        if machine.starts_with("x86_64-") {
            natives.push((Abi::X64Gcc, vec!["gcc"], version.clone()));
            match gcc_m32_probe(dir.path()) {
                Ok(()) => {
                    natives.push((Abi::X86Gcc, vec!["gcc", "-m32"], format!("{version} -m32")))
                }
                Err(e) if std::env::var_os("GHIDRA_RUST_REQUIRE_GCC_M32").is_some() => {
                    failures.push(format!("gcc -m32 required here: {e}"))
                }
                Err(e) => eprintln!("skipped gcc -m32: {e}"),
            }
        } else if machine.starts_with("aarch64-") && machine.contains("linux") {
            natives.push((Abi::Aarch64Default, vec!["gcc"], version));
        }
        // Attribute spellings must not be silently ignored by GCC either.
        for corpus in &corpora {
            let (path, _) = &sources[&corpus.suite];
            if let Err(e) = run(Command::new("gcc")
                .args([
                    corpus.suite.gnu_std(),
                    "-fsyntax-only",
                    "-Werror=attributes",
                ])
                .arg(path))
            {
                failures.push(format!(
                    "gcc attribute check ({}): {e}",
                    corpus.suite.name()
                ));
            }
        }
    }
    for (abi, compiler, version) in natives {
        let t = target_of(abi);
        for corpus in &corpora {
            let (path, text) = &sources[&corpus.suite];
            let short = match compiler[0] {
                "cl" => format!("cl {}", t.arch),
                _ => compiler.join(" "),
            };
            let label = format!("{short} measured ({})", corpus.suite.name());
            let lines = match runtime_lines(&compiler, path, dir.path(), corpus, t) {
                Ok(lines) => lines,
                Err(e) => {
                    failures.push(format!("{label}: {e}"));
                    continue;
                }
            };
            let (compiler_name, file_path) = match t.authority {
                Authority::Cl(_) => ("cl", corpus.suite.authority_path(t)),
                Authority::Clang => ("clang", corpus.suite.authority_path(t)),
            };
            if t.abi == Abi::Aarch64Windows {
                eprintln!(
                    "native ARM64 cl measured: comparing with the provisional Clang-only authority"
                );
            }
            match load_fixture(&file_path, corpus, t, compiler_name, text) {
                Err(e) => failures.push(e),
                Ok(file) => failures.extend(differences(
                    &label,
                    &lines,
                    &format!("fixture {}", file_path.display()),
                    &runtime_view(&file),
                    8,
                )),
            }
            failures.extend(differences(
                &label,
                &lines,
                &format!("Rust {:?}", t.abi),
                &runtime_view(&port_lines(corpus, t)),
                8,
            ));
            if let Authority::Cl(_) = t.authority
                && let Some(e) = live_divergences(
                    corpus,
                    t,
                    &manifest,
                    &label,
                    &lines,
                    &corpus.suite.companion_path(t),
                    text,
                )
            {
                failures.push(e);
            }
            checked.push(format!("{label}: {} records ({version})", lines.len()));
        }
    }
    for line in &checked {
        eprintln!("checked {line}");
    }
    assert!(!checked.is_empty(), "no layout oracle compiler was found");
    assert!(
        failures.is_empty(),
        "compiler disagreements:\n{}",
        failures.join("\n\n")
    );
}
