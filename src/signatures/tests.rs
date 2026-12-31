//! Inspect the installed engine prototype at the actual entries of original
//! compiler-produced functions. No cross-target object is ever executed.
use super::*;
use crate::type_store::{
    Abi, Composite, Convention, Field, FunctionShape, Kind, Param, TypeRecord,
};
use CallingConvention::*;
use SignatureBase::*;
use ghidra_decompiler::{fspec::ProtoParameter, program::Program};
use object::{Object, ObjectSection, ObjectSymbol};
use std::{collections::BTreeMap, process::Command};

fn compiler_available() -> bool {
    if cfg!(windows) && std::env::var_os("GHIDRA_RUST_TEST_PROTOTYPE_CLANG").is_none() {
        eprintln!("Use scripts/build-windows.ps1 for the compiled prototype fixtures");
        return false;
    }
    true
}

struct Fixture {
    program: Program,
    abi: Abi,
    functions: BTreeMap<String, u64>,
    code: Vec<u8>,
    types: ProjectTypes,
    meter: SignatureBase,
    packet: SignatureBase,
    triplet: SignatureBase,
    sample: SignatureBase,
    number: SignatureBase,
}

fn ty(base: SignatureBase) -> SignatureType {
    SignatureType {
        base,
        pointer_depth: 0,
    }
}

fn structure(fields: &[(&str, BuiltinId)]) -> Kind {
    Kind::Struct(Composite::packed(
        fields
            .iter()
            .map(|&(name, id)| Field::new(name, Ty::builtin(id)))
            .collect(),
    ))
}

impl Fixture {
    fn new(abi: Abi) -> Self {
        let triple = match abi {
            Abi::X86Gcc => "i386-pc-linux-gnu",
            Abi::X86Darwin => "i386-apple-macos10.13",
            Abi::X86Windows => "i686-pc-windows-msvc",
            Abi::X64Gcc => "x86_64-pc-linux-gnu",
            Abi::X64Darwin => "x86_64-apple-macos11",
            Abi::X64Windows => "x86_64-pc-windows-msvc",
            Abi::Aarch64Default => "aarch64-linux-gnu",
            Abi::Aarch64Windows => "aarch64-pc-windows-msvc",
            Abi::Aarch64Apple => "arm64-apple-macos11",
            Abi::Riscv32D => "riscv32-linux-gnu",
            Abi::Riscv64D => "riscv64-linux-gnu",
        };
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("prototype.o");
        let compilation = Command::new(
            std::env::var_os("GHIDRA_RUST_TEST_PROTOTYPE_CLANG").unwrap_or_else(|| "clang".into()),
        )
        .args([
            "--no-default-config",
            "-target",
            triple,
            "-O1",
            "-ffreestanding",
            "-fno-stack-protector",
            "-fno-optimize-sibling-calls",
            "-c",
        ])
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/prototype_abi.c"
        ))
        .arg("-o")
        .arg(&path)
        .output()
        .unwrap();
        assert!(
            compilation.status.success(),
            "{triple}: {}",
            String::from_utf8_lossy(&compilation.stderr)
        );
        let bytes = std::fs::read(&path).unwrap();
        Self::from_bytes(abi, &bytes)
    }

    fn from_bytes(abi: Abi, bytes: &[u8]) -> Self {
        let file = object::File::parse(bytes).unwrap();
        let text = file.section_by_name(".text").unwrap();
        let code = text.data().unwrap().to_owned();
        let mut program = Program::from_raw_bytes(code.clone(), abi.language(), 0x1000).unwrap();
        let mut functions = BTreeMap::new();
        for sym in file
            .symbols()
            .filter(|s| s.is_global() && s.section_index() == Some(text.index()))
        {
            let name = sym
                .name()
                .unwrap()
                .trim_start_matches(['_', '@'])
                .split('@')
                .next()
                .unwrap();
            let entry = sym.address() - text.address() + 0x1000;
            program.set_function_name(entry, name).unwrap();
            functions.insert(name.to_owned(), entry);
        }
        let mut types = ProjectTypes::default();
        let ([meter, packet, triplet, sample, number], _) = types
            .commit(abi, |edit| {
                use BuiltinId::{Double, Float, Int, UInt64};
                let mut insert = |name, kind| edit.insert(TypeRecord::new(name, kind)).map(Project);
                Ok([
                    insert("Meter", structure(&[("units", Int), ("bias", Int)]))?,
                    insert("Packet", structure(&[("gain", Double), ("stamp", UInt64)]))?,
                    insert(
                        "Triplet",
                        structure(&[("left", UInt64), ("middle", UInt64), ("right", UInt64)]),
                    )?,
                    insert(
                        "Sample",
                        Kind::Struct(Composite::packed(vec![Field::new(
                            "xyz",
                            Ty::array(Ty::builtin(Float), 3),
                        )])),
                    )?,
                    insert(
                        "Number",
                        Kind::Union(Composite::packed(vec![
                            Field::new("value", Ty::builtin(Double)),
                            Field::new("bits", Ty::builtin(UInt64)),
                        ])),
                    )?,
                ])
            })
            .unwrap();
        Self {
            program,
            abi,
            functions,
            code,
            types,
            meter,
            packet,
            triplet,
            sample,
            number,
        }
    }

    fn signature(
        &self,
        name: &str,
        convention: CallingConvention,
        ret: SignatureBase,
        args: &[SignatureBase],
    ) -> FunctionSignature {
        let mut signature = FunctionSignature {
            function: self.functions[name],
            engine: SIGNATURE_FINGERPRINT.into(),
            abi: self.abi.language().into(),
            convention,
            arguments: ArgumentMode::Standard,
            type_context: String::new(),
            return_type: ty(ret),
            parameters: args
                .iter()
                .enumerate()
                .map(|(i, &base)| SignatureParameter {
                    name: format!("argument_{i}"),
                    ty: ty(base),
                })
                .collect(),
        };
        signature.bind_types(&self.types).unwrap();
        signature
    }

    fn install(&mut self, signatures: &[FunctionSignature]) {
        let (_, cache) =
            crate::decompile::install_for_replay(&mut self.program, self.types.store(), self.abi)
                .unwrap();
        let mut statuses = Vec::new();
        apply_replay(
            &mut self.program,
            signatures,
            self.abi,
            Some((self.types.clone(), cache)),
            &mut statuses,
        )
        .unwrap_or_else(|e| panic!("{:?}: {e}", self.abi));
        assert!(statuses.is_empty(), "{:?}: {statuses:?}", self.abi);
    }

    fn check(&mut self, name: &str, model: &str, extra_pop: i32, output: &str, inputs: &[&str]) {
        let arch = self.program.architecture();
        let symbol = function_symbol(arch, self.functions[name]).unwrap();
        arch.with_function(symbol, |data, arch| {
            let proto = data.get_func_proto_mut();
            assert_eq!(
                arch.proto_models[proto.get_model().unwrap()].get_name(),
                model,
                "{name}"
            );
            assert_eq!(proto.get_extra_pop(), extra_pop, "{name}");
            assert_eq!(proto.has_this_pointer(), model == "__thiscall", "{name}");
            assert!(
                proto.is_model_locked()
                    && proto.is_input_locked(arch)
                    && proto.is_output_locked(arch)
            );
            check_piece(arch, proto.get_output_ref().unwrap(), output);
            assert_eq!(proto.num_params(arch) as usize, inputs.len(), "{name}");
            for (i, expected) in inputs.iter().enumerate() {
                let parameter = proto.get_param(i as i32, arch).unwrap();
                assert!(parameter.is_name_locked(arch), "{name}: parameter {i}");
                check_piece(arch, parameter, expected);
            }
            Ok(())
        })
        .unwrap();
    }

    // Verify the purge against actual x86 machine code, including the
    // difference between caller and callee cleanup and register arguments.
    fn ret(&self, name: &str, bytes: u8) {
        let entry = self.functions[name];
        let start = (entry - 0x1000) as usize;
        let end = self
            .functions
            .values()
            .copied()
            .filter(|a| *a > entry)
            .min()
            .map_or(self.code.len(), |a| (a - 0x1000) as usize);
        let code = &self.code[start..end];
        if bytes == 0 {
            assert!(code.contains(&0xc3), "{name}: {code:x?}");
        } else {
            assert!(
                code.windows(3).any(|v| v == [0xc2, bytes, 0]),
                "{name}: {code:x?}"
            );
        }
    }
}

// Expected register fragments are written from least to most significant.
// Compare physical addresses and sizes, not the planner's formatted preview.
fn check_piece(arch: &Architecture, actual: &ProtoParameter, expected: &str) {
    assert!(actual.is_type_locked(arch));
    assert_eq!(
        actual.is_hidden_return(arch),
        expected.starts_with("hidden "),
        "{expected}"
    );
    assert_eq!(
        actual.is_indirect_storage(arch),
        expected.starts_with("indirect "),
        "{expected}"
    );
    assert_eq!(
        actual.is_this_pointer(arch),
        expected.starts_with("this "),
        "{expected}"
    );
    let spec = expected.split(' ').next_back().unwrap();
    let addr = actual.get_address(arch);
    if spec == "void" {
        assert!(addr.is_invalid());
        assert_eq!(
            arch.types
                .as_ref()
                .unwrap()
                .get(actual.get_type(arch))
                .get_metatype(),
            TypeMetatype::Void
        );
        return;
    }
    if let Some(stack) = spec.strip_prefix("stack+") {
        let (offset, size) = stack.split_once(':').unwrap();
        assert_eq!(addr.get_space().unwrap().get_name(), "stack");
        assert_eq!(addr.get_offset(), offset.parse::<u64>().unwrap());
        assert_eq!(actual.get_size(arch), size.parse::<i32>().unwrap());
        return;
    }
    let pieces = spec
        .split('+')
        .map(|s| {
            let (name, size) = s.split_once(':').unwrap();
            if let Some(offset) = name.strip_prefix("sp@") {
                return (
                    ghidra_decompiler::address::Address::new(
                        arch.manager.get_stack_space().unwrap(),
                        offset.parse().unwrap(),
                    ),
                    size.parse().unwrap(),
                );
            }
            (
                arch.translate
                    .as_ref()
                    .unwrap()
                    .get_register(name)
                    .unwrap()
                    .get_addr(),
                size.parse::<u32>().unwrap(),
            )
        })
        .collect::<Vec<_>>();
    if spec.starts_with("ST0:") {
        assert!(addr.is_join());
        let join = arch.manager.find_join(addr.get_offset()).unwrap();
        assert_eq!(join.num_pieces(), 1);
        assert_eq!(join.get_piece(0).get_addr(), pieces[0].0);
        assert_eq!(join.get_piece(0).size, 10);
        assert_eq!(join.get_unified().size, pieces[0].1);
    } else if pieces.len() == 1 {
        assert_eq!(addr, pieces[0].0, "{expected}");
    } else {
        assert!(addr.is_join(), "{expected}: {addr:?}");
        let join = arch.manager.find_join(addr.get_offset()).unwrap();
        let physical: Vec<_> = join
            .get_pieces()
            .iter()
            .rev()
            .map(|v| (v.get_addr(), v.size))
            .collect();
        assert_eq!(physical, pieces, "{expected}");
    }
    assert_eq!(
        actual.get_size(arch),
        pieces.iter().map(|p| p.1 as i32).sum::<i32>(),
        "{expected}"
    );
}

#[test]
fn darwin_x64_uses_sysv_split_registers_and_hidden_results() {
    if !compiler_available() {
        return;
    }
    let mut f = Fixture::new(Abi::X64Darwin);
    f.install(&[
        f.signature("weighted", SystemV, F64, &[F32, I32, F64]),
        f.signature("rotate_packet", Default, f.packet, &[f.packet, U64]),
        f.signature("adjust_triplet", SystemV, f.triplet, &[f.triplet, U64]),
    ]);
    f.check(
        "weighted",
        "__stdcall",
        8,
        "XMM0:8",
        &["XMM0:4", "RDI:4", "XMM1:8"],
    );
    f.check(
        "rotate_packet",
        "__stdcall",
        8,
        "XMM0:8+RAX:8",
        &["XMM0:8+RDI:8", "RSI:8"],
    );
    f.check(
        "adjust_triplet",
        "__stdcall",
        8,
        "indirect RAX:8",
        &["hidden RDI:8", "stack+8:24", "RSI:8"],
    );
    assert!(MicrosoftX64.model(f.abi).is_err());
}

#[test]
fn sysv_and_microsoft_x64_use_distinct_banks_joins_and_result_pointers() {
    if !compiler_available() {
        return;
    }
    let mut f = Fixture::new(Abi::X64Gcc);
    f.install(&[
        f.signature("weighted", SystemV, F64, &[F32, I32, F64]),
        f.signature(
            "win_weighted",
            MicrosoftX64,
            F64,
            &[I32, F64, I32, F32, I32],
        ),
        f.signature("rotate_packet", Default, f.packet, &[f.packet, U64]),
        f.signature("adjust_triplet", Default, f.triplet, &[f.triplet, U64]),
        f.signature("flip", Default, f.number, &[f.number]),
        f.signature(
            "bank_limit",
            Default,
            F64,
            &[U64, U64, U64, U64, U64, U64, f.packet, F64],
        ),
    ]);
    f.check(
        "weighted",
        "__stdcall",
        8,
        "XMM0:8",
        &["XMM0:4", "RDI:4", "XMM1:8"],
    );
    f.check(
        "win_weighted",
        "MSABI",
        8,
        "XMM0:8",
        &["RCX:4", "XMM1:8", "R8:4", "XMM3:4", "stack+40:4"],
    );
    f.check(
        "rotate_packet",
        "__stdcall",
        8,
        "XMM0:8+RAX:8",
        &["XMM0:8+RDI:8", "RSI:8"],
    );
    f.check(
        "adjust_triplet",
        "__stdcall",
        8,
        "indirect RAX:8",
        &["hidden RDI:8", "stack+8:24", "RSI:8"],
    );
    f.check("flip", "__stdcall", 8, "RAX:8", &["RDI:8"]);
    // One missing GP register spills the *entire* Packet and returns XMM0 to the next float.
    f.check(
        "bank_limit",
        "__stdcall",
        8,
        "XMM0:8",
        &[
            "RDI:8",
            "RSI:8",
            "RDX:8",
            "RCX:8",
            "R8:8",
            "R9:8",
            "stack+8:16",
            "XMM0:8",
        ],
    );

    let mut f = Fixture::new(Abi::X64Windows);
    let (template, _) = f
        .types
        .commit(f.abi, |tx| {
            use BuiltinId::{Double, Float, Int};
            tx.insert(TypeRecord::new(
                "Weight",
                Kind::FunctionDef(FunctionShape {
                    ret: Ty::builtin(Double),
                    params: [Int, Double, Int, Float, Int]
                        .into_iter()
                        .map(|id| Param {
                            name: String::new(),
                            ty: Ty::builtin(id),
                        })
                        .collect(),
                    varargs: false,
                    convention: Convention::Stdcall,
                }),
            ))
        })
        .unwrap();
    let weighted =
        FunctionSignature::from_definition(f.functions["win_weighted"], &f.types, f.abi, template)
            .unwrap();
    assert_eq!(weighted.convention, MicrosoftX64);
    assert!(CallingConvention::declared(Convention::Stdcall, Abi::X64Gcc).is_err());
    let mut member = f.signature("next_meter", Thiscall, f.meter, &[f.meter, I32]);
    member.return_type.pointer_depth = 1;
    member.parameters[0].ty.pointer_depth = 1;
    f.install(&[
        member,
        f.signature("add_bias", Default, f.meter, &[f.meter, I32]),
        f.signature("rotate_packet", MicrosoftX64, f.packet, &[f.packet, U64]),
        weighted,
    ]);
    f.check(
        "next_meter",
        "__thiscall",
        8,
        "RAX:8",
        &["this RCX:8", "RDX:4"],
    );
    f.check("add_bias", "__fastcall", 8, "RAX:8", &["RCX:8", "RDX:4"]);
    f.check(
        "rotate_packet",
        "__fastcall",
        8,
        "indirect RAX:8",
        &["hidden RCX:8", "indirect RDX:8", "R8:8"],
    );
    f.check(
        "win_weighted",
        "__fastcall",
        8,
        "XMM0:8",
        &["RCX:4", "XMM1:8", "R8:4", "XMM3:4", "stack+40:4"],
    );
}

#[test]
fn arm64_uses_homogeneous_fp_registers_x8_and_container_specific_stack_slots() {
    if !compiler_available() {
        return;
    }
    for abi in [Abi::Aarch64Default, Abi::Aarch64Windows, Abi::Aarch64Apple] {
        let mut f = Fixture::new(abi);
        let signatures = [
            f.signature("weighted", Default, F64, &[F32, I32, F64]),
            f.signature("shift_sample", Default, f.sample, &[f.sample, F32]),
            f.signature("rotate_packet", Default, f.packet, &[f.packet, U64]),
            f.signature("adjust_triplet", Default, f.triplet, &[f.triplet, U64]),
            f.signature(
                "small_stack",
                Default,
                I32,
                &[I32, I32, I32, I32, I32, I32, I32, I32, U8, U8],
            ),
        ];
        f.install(&signatures);
        f.check("weighted", "__cdecl", 0, "q0:8", &["q0:4", "x0:4", "q1:8"]);
        f.check(
            "shift_sample",
            "__cdecl",
            0,
            "q0:4+q1:4+q2:4",
            &["q0:4+q1:4+q2:4", "q3:4"],
        );
        let split = f.program.architecture().split_datatype_config;
        let (text, _, _) = crate::decompile::render_with_context(
            &mut f.program,
            f.functions["shift_sample"],
            &[crate::model::SectionInfo {
                arm_mode: None,
                name: ".text".into(),
                address: 0x1000,
                size: f.code.len() as u64,
                file_offset: 0,
                file_size: f.code.len() as u64,
                executable: true,
            }],
            &[],
            &state_digest(&signatures),
            true,
        )
        .unwrap();
        assert!(
            text.contains("Sample") && text.contains("shift_sample"),
            "{text}"
        );
        assert_eq!(f.program.architecture().split_datatype_config, split);
        f.check(
            "rotate_packet",
            "__cdecl",
            0,
            "x0:8+x1:8",
            &["x0:8+x1:8", "x2:8"],
        );
        f.check(
            "adjust_triplet",
            "__cdecl",
            0,
            "indirect void",
            &["hidden x8:8", "indirect x0:8", "x1:8"],
        );
        let last = if abi == Abi::Aarch64Apple {
            "stack+1:1"
        } else {
            "stack+8:1"
        };
        f.check(
            "small_stack",
            "__cdecl",
            0,
            "x0:4",
            &[
                "x0:4",
                "x1:4",
                "x2:4",
                "x3:4",
                "x4:4",
                "x5:4",
                "x6:4",
                "x7:4",
                "stack+0:1",
                last,
            ],
        );
    }
}

#[test]
fn x86_actual_return_instructions_and_engine_purge_agree_after_replacements() {
    if !compiler_available() {
        return;
    }
    let mut f = Fixture::new(Abi::X86Windows);
    f.ret("weighted", 0);
    f.ret("std_weighted", 16);
    f.ret("fast_sum", 4);
    f.ret("fast_float", 4);
    f.ret("object_scale", 4);
    let mut member = f.signature("object_scale", Thiscall, I32, &[f.meter, I32]);
    member.parameters[0].ty.pointer_depth = 1;
    f.install(&[
        f.signature("weighted", Cdecl, F64, &[F32, I32, F64]),
        f.signature("std_weighted", Stdcall, F64, &[F32, I32, F64]),
        f.signature("fast_sum", Fastcall, I32, &[I32, I32, I32]),
        f.signature("fast_float", Fastcall, F32, &[F32, I32, I32]),
        f.signature("join_words", Cdecl, U64, &[U32, U32]),
        member,
    ]);
    f.check(
        "weighted",
        "__cdecl",
        4,
        "ST0:8",
        &["stack+4:4", "stack+8:4", "stack+12:8"],
    );
    f.check(
        "std_weighted",
        "__stdcall",
        20,
        "ST0:8",
        &["stack+4:4", "stack+8:4", "stack+12:8"],
    );
    f.check(
        "fast_sum",
        "__fastcall",
        8,
        "EAX:4",
        &["ECX:4", "EDX:4", "stack+4:4"],
    );
    f.check(
        "fast_float",
        "__fastcall",
        8,
        "ST0:4",
        &["stack+4:4", "ECX:4", "EDX:4"],
    );
    f.check(
        "join_words",
        "__cdecl",
        4,
        "EAX:4+EDX:4",
        &["stack+4:4", "stack+8:4"],
    );
    f.check(
        "object_scale",
        "__thiscall",
        8,
        "EAX:4",
        &["this ECX:4", "stack+4:4"],
    );
    let edit = f.signature("object_scale", Cdecl, I32, &[I32, I32]);
    apply(&mut f.program, &[edit], f.abi.language()).unwrap();
    f.check(
        "object_scale",
        "__cdecl",
        4,
        "EAX:4",
        &["stack+4:4", "stack+8:4"],
    );

    for (cc, model, pop, args) in [
        (
            Cdecl,
            "__cdecl",
            4,
            vec!["stack+4:4", "stack+8:4", "stack+12:4"],
        ),
        (
            Stdcall,
            "__stdcall",
            16,
            vec!["stack+4:4", "stack+8:4", "stack+12:4"],
        ),
        (
            Fastcall,
            "__fastcall",
            8,
            vec!["ECX:4", "EDX:4", "stack+4:4"],
        ),
        (Stdcall, "__stdcall", 4, vec![]),
        (Cdecl, "__cdecl", 4, vec!["stack+4:4"]),
    ] {
        let edit = f.signature("fast_sum", cc, I32, &vec![I32; args.len()]);
        apply(&mut f.program, &[edit], f.abi.language()).unwrap();
        f.check("fast_sum", model, pop, "EAX:4", &args);
    }

    let mut f = Fixture::new(Abi::X86Gcc);
    f.ret("add_bias", 4);
    f.install(&[
        f.signature("reg_one", Regparm1, I32, &[I32, I32]),
        f.signature("reg_two", Regparm2, I32, &[I32, I32, I32]),
        f.signature("reg_three", Regparm3, I32, &[I32, I32, I32, I32]),
        f.signature("reg_mixed", Regparm3, I32, &[F32, I32, F64, I32, I32]),
        f.signature("add_bias", Cdecl, f.meter, &[f.meter, I32]),
    ]);
    f.check("reg_one", "__regparm1", 4, "EAX:4", &["EAX:4", "stack+4:4"]);
    f.check(
        "reg_two",
        "__regparm2",
        4,
        "EAX:4",
        &["EAX:4", "EDX:4", "stack+4:4"],
    );
    f.check(
        "reg_three",
        "__regparm3",
        4,
        "EAX:4",
        &["EAX:4", "EDX:4", "ECX:4", "stack+4:4"],
    );
    f.check(
        "reg_mixed",
        "__regparm3",
        4,
        "EAX:4",
        &["stack+4:4", "EAX:4", "stack+8:8", "EDX:4", "ECX:4"],
    );
    f.check(
        "add_bias",
        "__cdecl",
        8,
        "indirect EAX:4",
        &["hidden stack+4:4", "stack+8:8", "stack+16:4"],
    );
}

#[test]
fn i386_darwin_and_windows_distinguish_direct_and_hidden_record_results() {
    if !compiler_available() {
        return;
    }
    for abi in [Abi::X86Darwin, Abi::X86Windows] {
        let mut f = Fixture::new(abi);
        let (gain, _) = f
            .types
            .commit(abi, |tx| {
                tx.insert(TypeRecord::new(
                    "Gain",
                    structure(&[("value", BuiltinId::Float)]),
                ))
            })
            .unwrap();
        let gain = f.signature("add_gain", Cdecl, Project(gain), &[Project(gain), F32]);
        let mut signatures = vec![
            f.signature("add_bias", Cdecl, f.meter, &[f.meter, I32]),
            f.signature("shift_sample", Cdecl, f.sample, &[f.sample, F32]),
        ];
        if abi == Abi::X86Darwin {
            assert!(
                StoragePlan::for_signature(&gain, &f.types, abi)
                    .unwrap_err()
                    .contains("x87")
            );
        } else {
            signatures.push(gain);
        }
        let purge = if abi == Abi::X86Darwin { 4 } else { 0 };
        f.ret("add_bias", 0);
        f.ret("shift_sample", purge);
        f.install(&signatures);
        f.check(
            "add_bias",
            "__cdecl",
            4,
            "EAX:4+EDX:4",
            &["stack+4:8", "stack+12:4"],
        );
        if abi == Abi::X86Windows {
            f.check(
                "add_gain",
                "__cdecl",
                4,
                "EAX:4",
                &["stack+4:4", "stack+8:4"],
            );
        }
        f.check(
            "shift_sample",
            "__cdecl",
            4 + i32::from(purge),
            "indirect EAX:4",
            &["hidden stack+4:4", "stack+8:12", "stack+20:4"],
        );
    }
}

#[test]
fn template_keeps_named_types_and_native_pointers_but_not_a_live_link_to_the_draft() {
    let abi = Abi::X64Gcc;
    let mut types = ProjectTypes::default();
    let ((meter, definition), _) = types
        .commit(abi, |edit| {
            let meter = edit.insert(TypeRecord::new(
                "Meter",
                structure(&[("units", BuiltinId::Int)]),
            ))?;
            let definition = edit.insert(TypeRecord::new(
                "Reading",
                Kind::FunctionDef(FunctionShape {
                    ret: Ty::builtin(BuiltinId::Double),
                    params: vec![
                        Param {
                            name: String::new(),
                            ty: Ty::pointer(Ty::user(meter)),
                        },
                        Param {
                            name: "param_1".into(),
                            ty: Ty::builtin(BuiltinId::Float),
                        },
                    ],
                    varargs: false,
                    convention: Convention::Cdecl,
                }),
            ))?;
            Ok((meter, definition))
        })
        .unwrap();
    let edit = FunctionSignature::from_definition(0x1000, &types, abi, definition).unwrap();
    assert_eq!(edit.return_type, ty(F64));
    assert_eq!(
        edit.parameters[0].ty,
        SignatureType {
            base: Project(meter),
            pointer_depth: 1
        }
    );
    assert_eq!(edit.parameters[0].name, "param_2");
    assert_eq!(edit.parameters[1].ty, ty(F32));
    assert!(!edit.type_context.is_empty());
    types.commit(abi, |tx| tx.remove(definition)).unwrap();
    edit.check_types(&types).unwrap();
    types
        .commit(abi, |tx| tx.rename(meter, "Temperature"))
        .unwrap();
    assert!(edit.check_types(&types).is_err());
    assert!(StoragePlan::for_signature(&edit, &types, abi).is_err());
    let updated = check_type_edit(std::slice::from_ref(&edit), &types, abi).unwrap();
    assert_ne!(state_digest(&[edit]), state_digest(&updated));
    types.commit(abi, |tx| tx.remove(meter)).unwrap();
    assert!(
        check_type_edit(&updated, &types, abi)
            .unwrap_err()
            .contains("before deleting")
    );
}

#[test]
fn incompatible_models_and_ambiguous_objects_never_silently_change_abi() {
    if !compiler_available() {
        return;
    }
    let mut f = Fixture::new(Abi::X86Windows);
    for invalid in [
        f.signature("weighted", Regparm3, F64, &[F32]),
        f.signature("weighted", Thiscall, F64, &[]),
        f.signature("weighted", Thiscall, F64, &[I32]),
        f.signature("weighted", Fastcall, f.triplet, &[I32]),
        f.signature("weighted", Cdecl, Builtin(BuiltinId::LongDouble), &[]),
    ] {
        assert!(StoragePlan::for_signature(&invalid, &f.types, f.abi).is_err());
    }
    let (array, _) = f
        .types
        .commit(f.abi, |tx| {
            tx.insert(TypeRecord::new(
                "Items",
                Kind::typedef(Ty::array(Ty::builtin(BuiltinId::Int), 4)),
            ))
        })
        .unwrap();
    let invalid = f.signature("weighted", Cdecl, F64, &[Project(array)]);
    assert!(StoragePlan::for_signature(&invalid, &f.types, f.abi).is_err());

    let (_, cache) =
        crate::decompile::install_for_replay(&mut f.program, f.types.store(), f.abi).unwrap();
    let batch = [
        f.signature("fast_sum", Fastcall, I32, &[I32, I32, I32]),
        f.signature("weighted", SystemV, F64, &[F32, I32, F64]),
    ];
    let mut statuses = Vec::new();
    apply_replay(
        &mut f.program,
        &batch,
        f.abi,
        Some((f.types.clone(), cache)),
        &mut statuses,
    )
    .unwrap();
    assert!(valid_statuses(&batch, &statuses));
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].function, f.functions["weighted"]);
    assert!(statuses[0].reason.contains("unavailable"));
    f.check(
        "fast_sum",
        "__fastcall",
        8,
        "EAX:4",
        &["ECX:4", "EDX:4", "stack+4:4"],
    );
    statuses.push(statuses[0].clone());
    assert!(!valid_statuses(&batch, &statuses));
}

#[test]
fn explicit_registers_and_variadic_prefixes_reach_engine_storage() {
    use ArgumentRegister::*;
    for abi in [Abi::X64Gcc, Abi::X64Windows] {
        // mov rax,r10; sub rax,r11; ret
        let mut program = Program::from_raw_bytes(
            vec![0x4c, 0x89, 0xd0, 0x4c, 0x29, 0xd8, 0xc3],
            abi.language(),
            0x1000,
        )
        .unwrap();
        program.set_function_name(0x1000, "difference").unwrap();
        let mut sig = FunctionSignature {
            function: 0x1000,
            engine: SIGNATURE_FINGERPRINT.into(),
            abi: abi.language().into(),
            arguments: ArgumentMode::Registers(vec![R10, R11]),
            convention: CallingConvention::Default,
            type_context: String::new(),
            return_type: ty(I64),
            parameters: ["total", "deduction"]
                .map(|name| SignatureParameter {
                    name: name.into(),
                    ty: ty(I64),
                })
                .into(),
        };
        let types = ProjectTypes::default();
        let plan = StoragePlan::for_signature(&sig, &types, abi).unwrap();
        assert_eq!(plan.parameter_storage(1).as_deref(), Some("R11:8"));
        apply(&mut program, std::slice::from_ref(&sig), abi.language()).unwrap();
        let arch = program.architecture();
        let symbol = function_symbol(arch, 0x1000).unwrap();
        arch.with_function(symbol, |data, arch| {
            let proto = data.get_func_proto_mut();
            for (index, reg) in ["R10:8", "R11:8"].iter().enumerate() {
                check_piece(arch, proto.get_param(index as i32, arch).unwrap(), reg);
            }
            Ok(())
        })
        .unwrap();
        let mut semantics = crate::semantic::SemanticInfo {
            prototype: Some(InferredSignature::formal(&sig)),
            ..std::default::Default::default()
        };
        let custom_bytes = crate::function_presentation::semantic_bytes(&semantics).unwrap();
        semantics.prototype.as_mut().unwrap().arguments = ArgumentMode::Standard;
        assert!(custom_bytes > crate::function_presentation::semantic_bytes(&semantics).unwrap());
        assert!(ArgumentRegister::choices(abi, Thiscall).is_empty());
        let original = state_digest(std::slice::from_ref(&sig));
        for bad in [vec![R10], vec![R10, R10], vec![]] {
            sig.arguments = ArgumentMode::Registers(bad);
            assert!(StoragePlan::for_signature(&sig, &types, abi).is_err());
        }
        sig.arguments = ArgumentMode::Registers(vec![Rdi, Rsi]);
        assert_eq!(
            StoragePlan::for_signature(&sig, &types, abi).is_ok(),
            abi == Abi::X64Gcc
        );
        sig.arguments = ArgumentMode::Variadic;
        assert_ne!(original, state_digest(std::slice::from_ref(&sig)));
        apply(&mut program, std::slice::from_ref(&sig), abi.language()).unwrap();
        program
            .architecture()
            .with_function(symbol, |data, _| {
                assert!(data.get_func_proto().is_dotdotdot());
                Ok(())
            })
            .unwrap();
        sig.parameters[0].ty = ty(F64);
        assert!(StoragePlan::for_signature(&sig, &types, abi).is_err());
        sig.parameters.clear();
        assert!(sig.validate().is_err());
    }
}

#[test]
#[ignore = "requires GHIDRA_RUST_TEST_ARCHITECTURES RISC-V fixtures"]
fn riscv_compiler_prototypes_have_exact_physical_storage() {
    let dir = std::path::PathBuf::from(std::env::var_os("GHIDRA_RUST_TEST_ARCHITECTURES").unwrap());
    for (abi, name) in [
        (Abi::Riscv32D, "proto32.elf"),
        (Abi::Riscv64D, "proto64.elf"),
    ] {
        let mut f = Fixture::from_bytes(abi, &std::fs::read(dir.join(name)).unwrap());
        let pair = Project(
            f.types
                .commit(abi, |edit| {
                    edit.insert(TypeRecord::new(
                        "Pair",
                        structure(&[("low", BuiltinId::ULong), ("high", BuiltinId::ULong)]),
                    ))
                })
                .unwrap()
                .0,
        );
        let mut prefix = f.signature("named_prefix", Default, F64, &[F32, I32]);
        prefix.arguments = ArgumentMode::Variadic;
        let split = f.signature(
            "split_last",
            Riscv,
            pair,
            &[
                I32,
                I32,
                I32,
                I32,
                I32,
                I32,
                I32,
                pair,
                Builtin(BuiltinId::ULong),
            ],
        );
        f.install(&[
            prefix,
            split,
            f.signature("weighted", Default, F64, &[F32, I32, F64]),
            f.signature("rotate_packet", Riscv, f.packet, &[f.packet, U64]),
            f.signature("flip", Default, f.number, &[f.number]),
            f.signature("shift_sample", Riscv, f.sample, &[f.sample, F32]),
            f.signature("add_bias", Riscv, f.meter, &[f.meter, I32]),
            f.signature(
                "small_stack",
                Riscv,
                I32,
                &[I32, I32, I32, I32, I32, I32, I32, I32, U8, U8],
            ),
            f.signature(
                "bank_limit",
                Default,
                F64,
                &[U64, U64, U64, U64, U64, U64, f.packet, F64],
            ),
        ]);
        // LLVM's weighted converts a0, multiplies fa0 and adds fa1.
        f.check(
            "weighted",
            "__stdcall",
            0,
            "fa0:8",
            &["fa0:4", "a0:4", "fa1:8"],
        );
        f.check("named_prefix", "__stdcall", 0, "fa0:8", &["fa0:4", "a0:4"]);
        // Clang emits two word loads for the byte arguments. Installed
        // parameter types retain their byte sizes at the ABI slot offsets.
        let second_byte = if abi == Abi::Riscv32D {
            "stack+4:1"
        } else {
            "stack+8:1"
        };
        f.check(
            "small_stack",
            "__stdcall",
            0,
            "a0:4",
            &[
                "a0:4",
                "a1:4",
                "a2:4",
                "a3:4",
                "a4:4",
                "a5:4",
                "a6:4",
                "a7:4",
                "stack+0:1",
                second_byte,
            ],
        );
        let (out, split, tail) = if abi == Abi::Riscv32D {
            f.check(
                "shift_sample",
                "__stdcall",
                0,
                "void",
                &["hidden a0:4", "indirect a1:4", "fa0:4"],
            );
            f.check(
                "add_bias",
                "__stdcall",
                0,
                "a0:4+a1:4",
                &["a0:4+a1:4", "a2:4"],
            );
            f.check(
                "bank_limit",
                "__stdcall",
                0,
                "fa0:8",
                &[
                    "a0:4+a1:4",
                    "a2:4+a3:4",
                    "a4:4+a5:4",
                    "a6:4+a7:4",
                    "stack+0:8",
                    "stack+8:8",
                    "indirect stack+16:4",
                    "fa0:8",
                ],
            );
            f.check(
                "rotate_packet",
                "__stdcall",
                0,
                "void",
                &["hidden a0:4", "indirect a1:4", "a2:4+a3:4"],
            );
            ("a0:4+a1:4", "a7:4+sp@0:4", "stack+4:4")
        } else {
            f.check(
                "shift_sample",
                "__stdcall",
                0,
                "a0:8+a1:4",
                &["a0:8+a1:4", "fa0:4"],
            );
            f.check("add_bias", "__stdcall", 0, "a0:8", &["a0:8", "a1:4"]);
            f.check(
                "bank_limit",
                "__stdcall",
                0,
                "fa0:8",
                &[
                    "a0:8",
                    "a1:8",
                    "a2:8",
                    "a3:8",
                    "a4:8",
                    "a5:8",
                    "fa0:8+a6:8",
                    "fa1:8",
                ],
            );
            f.check(
                "rotate_packet",
                "__stdcall",
                0,
                "fa0:8+a0:8",
                &["fa0:8+a0:8", "a1:8"],
            );
            ("a0:8+a1:8", "a7:8+sp@0:8", "stack+8:8")
        };
        let bits = if abi == Abi::Riscv32D {
            "a0:4+a1:4"
        } else {
            "a0:8"
        };
        f.check("flip", "__stdcall", 0, bits, &[bits]);
        f.check(
            "split_last",
            "__stdcall",
            0,
            out,
            &[
                "a0:4", "a1:4", "a2:4", "a3:4", "a4:4", "a5:4", "a6:4", split, tail,
            ],
        );
    }
}
