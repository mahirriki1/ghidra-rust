//! Compiler-oracle tests for the type store's layout port.
//!
//! A deterministic corpus of structs and unions is printed as C
//! (`tests/fixtures/type_layouts/corpus.c`). Expected layouts in
//! `tests/fixtures/type_layouts/<target>.txt` come from real compilers, never
//! from the port: `scripts/regenerate-type-layouts.sh` rewrites them from
//! clang's record-layout dumps for all seven ABIs. The default test compares
//! the port with those files. `GHIDRA_RUST_LAYOUT_ORACLE=1` additionally runs
//! every local compiler (clang targets, native gcc and `gcc -m32`, or `cl` on
//! Windows inside a Visual Studio developer shell) and compares each with the
//! port and the checked-in files.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use ghidra_rust::type_store::*;

const SEED: u64 = 0x5eed_7a9e_0000_0001;
const RANDOM_RECORDS: usize = 220;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/type_layouts")
}

/// clang target triple for each ABI.
fn triple(abi: Abi) -> &'static str {
    match abi {
        Abi::X86Gcc => "i686-linux-gnu",
        Abi::X86Windows => "i686-pc-windows-msvc",
        Abi::X64Gcc => "x86_64-linux-gnu",
        Abi::X64Windows => "x86_64-pc-windows-msvc",
        Abi::Aarch64Default => "aarch64-linux-gnu",
        Abi::Aarch64Windows => "aarch64-pc-windows-msvc",
        Abi::Aarch64Apple => "aarch64-apple-darwin",
    }
}

// ---------------------------------------------------------------- corpus

struct Corpus {
    store: TypeStore,
    /// Struct and union records, in definition order.
    composites: Vec<TypeId>,
    /// Every record, in definition order.
    order: Vec<TypeId>,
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
fn f(name: &str, ty: Ty) -> Field {
    Field::new(name, ty)
}
fn bf(name: &str, ty: Ty, width: u8) -> Field {
    Field::bitfield(name, ty, width)
}
fn zero(ty: Ty) -> Field {
    Field::bitfield("", ty, 0)
}

struct Builder {
    corpus: Corpus,
    /// Records usable by value (complete, no flexible array), with their kind.
    by_value: Vec<TypeId>,
    enums: Vec<TypeId>,
    int_typedefs: Vec<TypeId>,
}

impl Builder {
    fn add(&mut self, record: TypeRecord) -> TypeId {
        let composite = matches!(record.kind, Kind::Struct(_) | Kind::Union(_));
        let flexible = match &record.kind {
            Kind::Struct(c) => c
                .fields
                .iter()
                .any(|f| matches!(f.ty, Ty::Array { count: 0, .. })),
            _ => false,
        };
        let id = self
            .corpus
            .store
            .insert(record)
            .expect("corpus record is valid");
        self.corpus.order.push(id);
        if composite {
            self.corpus.composites.push(id);
        }
        if !flexible {
            self.by_value.push(id);
        }
        id
    }

    fn composite(
        &mut self,
        name: &str,
        union: bool,
        packing: Packing,
        align: Alignment,
        fields: Vec<Field>,
    ) -> TypeId {
        let c = Composite {
            packing,
            alignment: align,
            size: 0,
            fields,
        };
        self.add(TypeRecord::new(
            name,
            if union {
                Kind::Union(c)
            } else {
                Kind::Struct(c)
            },
        ))
    }

    fn st(&mut self, name: &str, fields: Vec<Field>) -> TypeId {
        self.composite(name, false, Packing::Default, Alignment::Default, fields)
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

fn hand_written(bld: &mut Builder) {
    use Alignment::Explicit;
    let e = bld.add(TypeRecord::new(
        "tl_enum",
        Kind::Enum {
            size: 4,
            signed: false,
            values: vec![
                EnumValue {
                    name: "TL_A".into(),
                    value: 0,
                },
                EnumValue {
                    name: "TL_B".into(),
                    value: 1000,
                },
            ],
        },
    ));
    bld.enums.push(e);
    let tint = bld.add(TypeRecord::new("tl_uint", Kind::Typedef(b(B::UInt))));
    bld.int_typedefs.push(tint);
    let tshort = bld.add(TypeRecord::new("tl_short", Kind::Typedef(b(B::Short))));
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
            bf("a", Ty::user(e), 3),
            bf("b", b(B::Int), 3),
            f("c", Ty::user(e)),
            bf("d", Ty::user(tshort), 9),
        ],
    );
    bld.st(
        "h_typedef_bits",
        vec![
            bf("a", Ty::user(tint), 12),
            bf("b", b(B::UInt), 12),
            bf("c", Ty::user(tint), 12),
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
        vec![
            f("c", b(B::Char)),
            f("in", Ty::user(inner)),
            f("d", b(B::Char)),
        ],
    );
    bld.composite(
        "h_pack2_holds_aligned",
        false,
        Packing::Value(2),
        Alignment::Default,
        vec![
            f("c", b(B::Char)),
            f("in", Ty::user(inner)),
            f("d", b(B::Char)),
        ],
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
    let weak = bld.composite(
        "h_align1_wide",
        false,
        Packing::Default,
        Explicit(1),
        vec![f("x", b(B::LongLong))],
    );
    let wrap = bld.st("h_wraps_align1", vec![f("w", Ty::user(weak))]);
    bld.composite(
        "h_pack2_holds_align1",
        false,
        Packing::Value(2),
        Alignment::Default,
        vec![
            f("c", b(B::Char)),
            f("a", Ty::user(weak)),
            f("w", Ty::array(Ty::user(wrap), 2)),
        ],
    );
    bld.composite(
        "h_union_pack2_align1",
        true,
        Packing::Value(2),
        Alignment::Default,
        vec![f("c", b(B::Char)), f("a", Ty::user(weak))],
    );
    // Self- and mutually-referential structs, function pointers, arrays.
    let node = bld
        .corpus
        .store
        .insert(TypeRecord::new("h_node", Kind::Opaque))
        .expect("placeholder");
    let list = bld.st(
        "h_list",
        vec![
            f("head", Ty::pointer(Ty::user(node))),
            f("count", b(B::Long)),
        ],
    );
    let mut node_record = bld.corpus.store.get(node).expect("placeholder").clone();
    node_record.kind = Kind::Struct(Composite::packed(vec![
        f("next", Ty::pointer(Ty::user(node))),
        f("owner", Ty::pointer(Ty::user(list))),
        f("value", b(B::Short)),
        f(
            "visit",
            Ty::pointer(Ty::Function(Box::new(FunctionShape {
                ret: b(B::Int),
                params: vec![
                    Param {
                        name: "n".into(),
                        ty: Ty::pointer(Ty::user(node)),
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
            f("nodes", Ty::array(Ty::user(node), 2)),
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
    let td = bld.add(TypeRecord::new("tl_list", Kind::Typedef(Ty::user(list))));
    bld.st(
        "h_typedef_member",
        vec![
            f("c", b(B::Char)),
            f("l", Ty::user(td)),
            f("e", Ty::user(e)),
        ],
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
                Ty::user(id)
            } else {
                Ty::user(rng.pick(&bld.by_value))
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
                Ty::array(Ty::user(id), 2)
            } else {
                Ty::user(id)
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
                (Ty::user(rng.pick(&bld.enums)), 32)
            } else if rng.chance(10) && !bld.int_typedefs.is_empty() {
                (Ty::user(rng.pick(&bld.int_typedefs)), 16)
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

fn corpus() -> Corpus {
    let mut bld = Builder {
        corpus: Corpus {
            store: TypeStore::new(),
            composites: Vec::new(),
            order: Vec::new(),
        },
        by_value: Vec::new(),
        enums: Vec::new(),
        int_typedefs: Vec::new(),
    };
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
    bld.corpus
}

// ---------------------------------------------------------------- C output

fn spelling(store: &TypeStore, r: TypeRef) -> String {
    match r {
        TypeRef::Builtin(b) => b.c_spelling().into(),
        TypeRef::User(id) => {
            let record = store.get(id).expect("corpus reference");
            match record.kind {
                Kind::Struct(_) | Kind::Opaque => format!("struct {}", record.name),
                Kind::Union(_) => format!("union {}", record.name),
                Kind::Enum { .. } => format!("enum {}", record.name),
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

fn c_source(corpus: &Corpus) -> String {
    let store = &corpus.store;
    let mut c = String::new();
    c.push_str(
        "/* Generated by tests/type_layouts.rs (scripts/regenerate-type-layouts.sh). Do not edit. */\n\
         #include <stddef.h>\n#include <stdint.h>\n\
         #if defined(_MSC_VER)\n#define TL_ALIGN(n) __declspec(align(n))\n#define TL_ALIGNOF(t) __alignof(t)\n\
         #else\n#define TL_ALIGN(n) __attribute__((aligned(n)))\n#define TL_ALIGNOF(t) _Alignof(t)\n#endif\n\n",
    );
    for id in &corpus.order {
        let record = store.get(*id).expect("record");
        match record.kind {
            Kind::Struct(_) => writeln!(c, "struct {};", record.name).unwrap(),
            Kind::Union(_) => writeln!(c, "union {};", record.name).unwrap(),
            _ => {}
        }
    }
    c.push('\n');
    for id in &corpus.order {
        let record = store.get(*id).expect("record");
        match &record.kind {
            Kind::Enum { values, .. } => {
                let values: Vec<String> = values
                    .iter()
                    .map(|v| format!("{} = {}", v.name, v.value))
                    .collect();
                writeln!(c, "enum {} {{ {} }};", record.name, values.join(", ")).unwrap();
            }
            Kind::Typedef(ty) => {
                writeln!(c, "typedef {};", declare(store, ty, record.name.clone())).unwrap()
            }
            Kind::Struct(comp) | Kind::Union(comp) => {
                let keyword = if matches!(record.kind, Kind::Struct(_)) {
                    "struct"
                } else {
                    "union"
                };
                if let Packing::Value(n) = comp.packing {
                    writeln!(c, "#pragma pack(push, {n})").unwrap();
                }
                let align = match comp.alignment {
                    Alignment::Explicit(n) => format!("TL_ALIGN({n}) "),
                    _ => String::new(),
                };
                writeln!(c, "{keyword} {align}{} {{", record.name).unwrap();
                for field in &comp.fields {
                    let decl = declare(store, &field.ty, field.name.clone());
                    match field.bits {
                        Some(bits) => writeln!(c, "    {decl} : {};", bits.width).unwrap(),
                        None => writeln!(c, "    {decl};").unwrap(),
                    }
                }
                c.push_str("};\n");
                if comp.packing != Packing::Default {
                    c.push_str("#pragma pack(pop)\n");
                }
            }
            _ => {}
        }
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
         int main(void) {\n",
    );
    for id in &corpus.composites {
        let record = store.get(*id).expect("record");
        let (Kind::Struct(comp) | Kind::Union(comp)) = &record.kind else {
            unreachable!()
        };
        let t = spelling(store, TypeRef::User(*id));
        let n = &record.name;
        writeln!(
            c,
            "    printf(\"{n} size=%u align=%u\\n\", (unsigned)sizeof({t}), (unsigned)TL_ALIGNOF({t}));"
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
    }
    c.push_str("    return 0;\n}\n#endif\n");
    c
}

fn is_bool(store: &TypeStore, ty: &Ty) -> bool {
    match ty {
        Ty::Ref(TypeRef::Builtin(B::Bool)) => true,
        Ty::Ref(TypeRef::User(id)) => {
            matches!(&store.get(*id).expect("record").kind, Kind::Typedef(t) if is_bool(store, t))
        }
        _ => false,
    }
}

// ---------------------------------------------------------------- layouts

/// One record's layout in the shared text form: `name size= align=`, then
/// `name.field byte=` or `name.field bit= width=` for named fields.
type Lines = BTreeMap<String, Vec<String>>;

fn port_lines(corpus: &Corpus, abi: Abi) -> Lines {
    let store = &corpus.store;
    store
        .validate(abi.organization())
        .expect("corpus validates");
    let mut layouts = store.layouts(abi.organization());
    let mut out = Lines::new();
    for id in &corpus.composites {
        let record = store.get(*id).expect("record");
        let (Kind::Struct(comp) | Kind::Union(comp)) = &record.kind else {
            unreachable!()
        };
        let layout = layouts.record(TypeRef::User(*id)).expect("corpus lays out");
        let mut lines = vec![format!(
            "{} size={} align={}",
            record.name, layout.layout.size, layout.layout.align
        )];
        for (field, place) in comp.fields.iter().zip(&layout.members) {
            if field.name.is_empty() {
                continue;
            }
            lines.push(match field.bits {
                None => format!("{}.{} byte={}", record.name, field.name, place.offset),
                Some(bits) => format!(
                    "{}.{} bit={} width={}",
                    record.name,
                    field.name,
                    place.offset * 8 + u32::from(place.first_bit),
                    bits.width
                ),
            });
        }
        out.insert(record.name.clone(), lines);
    }
    out
}

fn parse_lines(text: &str) -> Lines {
    let mut out = Lines::new();
    for line in text
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let key = line
            .split([' ', '.'])
            .next()
            .expect("record name")
            .to_owned();
        out.entry(key).or_default().push(line.to_owned());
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

/// Differences between two layout sets, at most `limit` described.
fn differences(expected: &Lines, actual: &Lines, limit: usize) -> Vec<String> {
    let mut out = Vec::new();
    for (name, want) in expected {
        let got = actual.get(name);
        if got != Some(want) {
            out.push(format!("{name}:\n  expected {want:?}\n  actual   {got:?}"));
        }
    }
    for name in actual.keys().filter(|n| !expected.contains_key(*n)) {
        out.push(format!("{name}: missing from expectations"));
    }
    out.truncate(limit);
    out
}

/// Parses clang's `-fdump-record-layouts` output for the corpus records.
fn parse_clang(dump: &str, corpus: &Corpus) -> Result<Lines, String> {
    let store = &corpus.store;
    let by_name: BTreeMap<&str, TypeId> = corpus
        .composites
        .iter()
        .map(|id| (store.get(*id).expect("record").name.as_str(), *id))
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
        let record = store.get(*id).expect("record");
        let (Kind::Struct(comp) | Kind::Union(comp)) = &record.kind else {
            unreachable!()
        };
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
        for (field, (offset, text)) in comp.fields.iter().zip(members) {
            if field.name.is_empty() {
                continue;
            }
            if !text.ends_with(&format!(" {}", field.name)) {
                return Err(format!(
                    "{name}: expected member {} but clang printed {text:?}",
                    field.name
                ));
            }
            let parse = |s: &str| {
                s.parse::<u32>()
                    .map_err(|_| format!("{name}: bad offset {offset}"))
            };
            lines.push(match offset.split_once(':') {
                None => format!("{name}.{} byte={}", field.name, parse(&offset)?),
                Some((byte, range)) => {
                    let (lo, hi) = range
                        .split_once('-')
                        .ok_or_else(|| format!("{name}: bad range {offset}"))?;
                    let (byte, lo, hi) = (parse(byte)?, parse(lo)?, parse(hi)?);
                    format!(
                        "{name}.{} bit={} width={}",
                        field.name,
                        byte * 8 + lo,
                        hi - lo + 1
                    )
                }
            });
        }
        out.insert(name.to_owned(), lines);
    }
    if out.len() != corpus.composites.len() {
        return Err(format!(
            "clang dumped {} of {} corpus records",
            out.len(),
            corpus.composites.len()
        ));
    }
    Ok(out)
}

// ---------------------------------------------------------------- tests

#[test]
fn corpus_source_is_current() {
    let corpus = corpus();
    assert!(
        corpus.composites.len() >= 200,
        "corpus has {} composites",
        corpus.composites.len()
    );
    let checked_in =
        std::fs::read_to_string(fixtures().join("corpus.c")).expect("corpus.c is checked in");
    assert!(
        checked_in.replace("\r\n", "\n") == c_source(&corpus),
        "tests/fixtures/type_layouts/corpus.c is stale; run scripts/regenerate-type-layouts.sh"
    );
}

#[test]
fn port_matches_compiler_expectations() {
    let corpus = corpus();
    let mut failures = Vec::new();
    for abi in Abi::ALL {
        let path = fixtures().join(format!("{}.txt", triple(abi)));
        let text =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let diffs = differences(&parse_lines(&text), &port_lines(&corpus, abi), 8);
        if !diffs.is_empty() {
            failures.push(format!("{abi:?} ({}):\n{}", triple(abi), diffs.join("\n")));
        }
    }
    assert!(
        failures.is_empty(),
        "layout mismatches:\n{}",
        failures.join("\n\n")
    );
}

fn mode() -> Option<String> {
    std::env::var("GHIDRA_RUST_LAYOUT_ORACLE")
        .ok()
        .filter(|m| !m.is_empty())
}

fn run(cmd: &mut Command) -> Result<String, String> {
    let out = cmd.output().map_err(|e| format!("{cmd:?}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{cmd:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
                .lines()
                .take(20)
                .collect::<Vec<_>>()
                .join("\n")
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn clang_lines(clang: &str, source: &Path, abi: Abi, corpus: &Corpus) -> Result<Lines, String> {
    let dump = run(Command::new(clang)
        .arg(format!("--target={}", triple(abi)))
        .args([
            "-std=c11",
            "-ffreestanding",
            "-fsyntax-only",
            "-w",
            "-Xclang",
            "-fdump-record-layouts-complete",
        ])
        .arg(source))?;
    parse_clang(&dump, corpus)
}

/// Builds and runs the corpus's dump program with a native compiler.
fn runtime_lines(compiler: &[&str], source: &Path, dir: &Path, tag: &str) -> Result<Lines, String> {
    let exe = dir.join(format!("oracle-{tag}{}", std::env::consts::EXE_SUFFIX));
    let mut cmd = Command::new(compiler[0]);
    cmd.args(&compiler[1..]).current_dir(dir);
    if compiler[0] == "cl" {
        cmd.args(["/nologo", "/std:c11", "/W0", "/DTL_DUMP"])
            .arg(source)
            .arg(format!("/Fe:{}", exe.display()))
            .arg(format!("/Fo:{}\\", dir.display()));
    } else {
        cmd.args(["-std=c11", "-w", "-DTL_DUMP"])
            .arg(source)
            .arg("-o")
            .arg(&exe);
    }
    run(&mut cmd)?;
    let text = run(&mut Command::new(&exe))?;
    if text.lines().any(|l| l.ends_with(" error")) {
        return Err(format!(
            "{tag}: a bitfield did not read back as one contiguous run"
        ));
    }
    Ok(parse_lines(&text))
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

/// Native runtime oracles available on this host.
fn runtime_compilers() -> Vec<(Abi, Vec<&'static str>, String)> {
    let mut out = Vec::new();
    if cfg!(windows) {
        // `cl` prints its banner on stderr and a `usage:` line on stdout.
        if let Ok(run) = Command::new("cl").output() {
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
            out.push((abi, vec!["cl"], banner));
        }
    } else if let Some(machine) = tool_version("gcc", &["-dumpmachine"]) {
        let version = tool_version("gcc", &["--version"]).unwrap_or_default();
        if machine.starts_with("x86_64-") {
            out.push((Abi::X64Gcc, vec!["gcc"], version.clone()));
            out.push((Abi::X86Gcc, vec!["gcc", "-m32"], format!("{version} -m32")));
        } else if machine.starts_with("aarch64-") && machine.contains("linux") {
            out.push((Abi::Aarch64Default, vec!["gcc"], version));
        }
    }
    out
}

#[test]
fn compilers_agree_with_port() {
    let Some(mode) = mode() else {
        eprintln!(
            "skipped: set GHIDRA_RUST_LAYOUT_ORACLE=1 to compare local compilers, or =write to regenerate"
        );
        return;
    };
    let write = mode == "write";
    let corpus = corpus();
    let source_text = c_source(&corpus);
    let dir = tempfile::tempdir().expect("temporary directory");
    let source = dir.path().join("corpus.c");
    std::fs::write(&source, &source_text).expect("write corpus");
    let mut failures = Vec::new();
    let mut checked = 0;

    let clang = std::env::var("CLANG").unwrap_or_else(|_| "clang".into());
    let clang_version = tool_version(&clang, &["--version"]);
    if write {
        let version = clang_version
            .clone()
            .expect("regeneration needs clang on PATH (or CLANG=...)");
        std::fs::write(fixtures().join("corpus.c"), &source_text).expect("write corpus.c");
        for abi in Abi::ALL {
            let lines = clang_lines(&clang, &source, abi, &corpus).expect("clang layout dump");
            let header = format!(
                "# Generated by scripts/regenerate-type-layouts.sh from {version}\n# --target={} -fdump-record-layouts. Do not edit.\n",
                triple(abi)
            );
            std::fs::write(
                fixtures().join(format!("{}.txt", triple(abi))),
                header + &render(&lines),
            )
            .expect("write expectations");
        }
        eprintln!(
            "regenerated corpus.c and {} expectation files from {version}",
            Abi::ALL.len()
        );
    }
    let expected: BTreeMap<Abi, Lines> = Abi::ALL
        .into_iter()
        .map(|abi| {
            let text = std::fs::read_to_string(fixtures().join(format!("{}.txt", triple(abi))))
                .expect("expectations");
            (abi, parse_lines(&text))
        })
        .collect();
    let mut compare = |label: String, abi: Abi, lines: Result<Lines, String>| match lines {
        Err(e) => failures.push(format!("{label}: {e}")),
        Ok(lines) => {
            checked += 1;
            // "expected" is the compiler; "actual" the file or the port.
            for (what, other) in [
                ("checked-in expectations", &expected[&abi]),
                ("port", &port_lines(&corpus, abi)),
            ] {
                let diffs = differences(&lines, other, 8);
                if !diffs.is_empty() {
                    failures.push(format!("{label} vs {what}:\n{}", diffs.join("\n")));
                }
            }
            eprintln!("checked {label}: {} records", lines.len());
        }
    };
    match &clang_version {
        Some(version) => {
            for abi in Abi::ALL {
                compare(
                    format!("{version} --target={}", triple(abi)),
                    abi,
                    clang_lines(&clang, &source, abi, &corpus),
                );
            }
        }
        None => eprintln!("clang not found; clang targets not checked"),
    }
    for (abi, compiler, version) in runtime_compilers() {
        let tag = format!("{abi:?}");
        compare(
            version,
            abi,
            runtime_lines(&compiler, &source, dir.path(), &tag),
        );
    }
    assert!(checked > 0, "no layout oracle compiler was found");
    assert!(
        failures.is_empty(),
        "compiler disagreements:\n{}",
        failures.join("\n\n")
    );
}
