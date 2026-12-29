//! Reopen real projects in disposable workers. Caller expressions, engine
//! call tokens and reference PCs must all describe the same original call.
use super::*;
use ghidra_rust::{
    headless::FunctionAnalysis,
    semantic::{LocalRename, TokenKind},
    signatures::{
        self, CallingConvention, FunctionSignature, SignatureBase::*, SignatureParameter,
        SignatureType,
    },
    type_store::{BuiltinId, Composite, Field, Kind, Ty, TypeRecord},
};
use std::collections::BTreeMap;

fn binary(bits: &str) -> (Fixture, BTreeMap<String, u64>) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("fixture");
    let out = Command::new("gcc")
        .args([
            bits,
            "-O0",
            "-g",
            "-gdwarf-4",
            "-ffreestanding",
            "-nostdlib",
            "-fno-stack-protector",
            "-fno-pie",
            "-no-pie",
            "-fno-inline",
            "-Wl,-e,fixture_entry",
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
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bytes = std::fs::read(&path).unwrap();
    let file = object::File::parse(bytes.as_slice()).unwrap();
    let entries: BTreeMap<_, _> = file
        .symbols()
        .filter_map(|s| Some((s.name().ok()?.to_owned(), s.address())))
        .collect();
    (
        Fixture {
            _directory: directory,
            path,
            a: entries["next_meter"],
            b: entries["read_next"],
        },
        entries,
    )
}

fn new_project(f: &Fixture, project: &Path, debug: bool) -> ProjectData {
    let mut api = Analyzer::open(
        Input::Binary(f.path.clone()),
        executable(),
        Options {
            output_project: Some(project.to_owned()),
            use_debug_info: Some(debug),
            ..Default::default()
        },
    )
    .unwrap();
    analyze(&mut api, f.b, false);
    api.execute(ApiCommand::SaveProject { embed_binary: true })
        .unwrap();
    drop(api);
    let mut data = editable_project(f, project);
    data.view = None;
    data
}

fn reopen(project: &Path, output_project: Option<PathBuf>) -> Analyzer {
    let mut api = Analyzer::open(
        Input::Project {
            path: project.to_owned(),
            external_binary: None,
        },
        executable(),
        Options {
            output_project,
            ..Default::default()
        },
    )
    .unwrap();
    let Output::Info {
        unapplied_signatures,
        type_warnings,
        ..
    } = api.execute(ApiCommand::Info {}).unwrap()
    else {
        panic!()
    };
    assert!(unapplied_signatures.is_empty(), "{unapplied_signatures:?}");
    assert!(type_warnings.is_empty(), "{type_warnings:?}");
    api
}

fn install(
    data: &mut ProjectData,
    entry: u64,
    convention: CallingConvention,
    ret: SignatureType,
    args: &[(&str, SignatureType)],
) {
    let mut sig = FunctionSignature {
        function: entry,
        engine: signatures::SIGNATURE_FINGERPRINT.into(),
        abi: signatures::current_abi(&data.info).unwrap(),
        convention,
        return_type: ret,
        type_context: String::new(),
        parameters: args
            .iter()
            .map(|&(name, ty)| SignatureParameter {
                name: name.into(),
                ty,
            })
            .collect(),
    };
    sig.bind_types(&data.types).unwrap();
    data.set_signature(entry, Some(sig)).unwrap();
}

fn value(base: signatures::SignatureBase) -> SignatureType {
    SignatureType {
        base,
        pointer_depth: 0,
    }
}

fn references(function: &FunctionAnalysis) -> Vec<(u64, Option<u64>)> {
    function
        .view
        .calls
        .iter()
        .map(|site| (site.address, site.target))
        .collect()
}

fn assert_direct(caller: &FunctionAnalysis, target: u64) -> &str {
    let site = caller
        .view
        .calls
        .iter()
        .find(|call| call.target == Some(target))
        .unwrap_or_else(|| panic!("Missing call to {target:#x}: {}", caller.text));
    let token = caller
        .semantics
        .tokens
        .iter()
        .find(|t| matches!(t.kind, TokenKind::Call {target:callee} if callee == target))
        .unwrap_or_else(|| panic!("Missing target token: {}", caller.text));
    assert!(
        caller
            .mappings
            .iter()
            .any(|m| m.addresses.contains(&site.address)),
        "Call {:#x} lost its printmark: {}",
        site.address,
        caller.text
    );
    &caller.text[token.start
        ..caller.text[token.end..]
            .find(';')
            .map_or(caller.text.len(), |n| token.end + n)]
}

#[test]
fn definitions_alone_reach_direct_callers_and_follow_type_edits_across_reopen() {
    let (f, _) = binary("-m64");
    let original = std::fs::read(&f.path).unwrap();
    let path = f._directory.path().join("prototypes.grproj");
    let saved = f._directory.path().join("analyzed.grproj");
    let mut data = new_project(&f, &path, true);
    let meter = data
        .edit_types(|edit| {
            // Force multiple definition-only frames, including on the debug peer.
            for i in 0..60 {
                let mut record = TypeRecord::new(
                    &format!("Spare{i}"),
                    Kind::typedef(Ty::builtin(BuiltinId::UInt16)),
                );
                record.comment = "documentation".repeat(70);
                edit.insert(record)?;
            }
            edit.insert(TypeRecord::new(
                "Calibrated",
                Kind::Struct(Composite::packed(vec![
                    Field::new("reading", Ty::builtin(BuiltinId::Int32)),
                    Field::new("correction", Ty::builtin(BuiltinId::Int32)),
                ])),
            ))
        })
        .unwrap();
    assert!(data.types.assignment_bytes().is_none());
    let pointer = SignatureType {
        base: Project(meter),
        pointer_depth: 1,
    };
    install(
        &mut data,
        f.a,
        CallingConvention::SystemV,
        pointer,
        &[("samples", pointer), ("ordinal", value(I32))],
    );
    write_project(&f, &path, &data);
    let mut api = reopen(&path, Some(saved.clone()));
    let caller = analyze(&mut api, f.b, false);
    assert!(assert_direct(&caller, f.a).contains(','), "{}", caller.text);
    assert!(
        caller.text.contains("correction") && caller.text.contains("reading"),
        "{}",
        caller.text
    );
    let callee = analyze(&mut api, f.a, false);
    assert!(
        callee.text.contains("Calibrated")
            && callee.text.contains("samples")
            && callee.text.contains("ordinal"),
        "{}",
        callee.text
    );
    let formal = callee.semantics.prototype.as_ref().unwrap();
    assert_eq!(formal.return_type, Some(pointer));
    assert_eq!(formal.parameters[0].ty, Some(pointer));
    assert_eq!(formal.convention, CallingConvention::SystemV);
    let input = callee
        .semantics
        .locals
        .iter()
        .find(|v| v.signature_parameter == Some(0))
        .unwrap()
        .identity
        .clone();
    let reanalyzed = analyze(&mut api, f.b, true);
    assert_eq!(caller.text, reanalyzed.text);
    assert_eq!(references(&caller), references(&reanalyzed));
    api.execute(ApiCommand::SaveProject { embed_binary: true })
        .unwrap();
    drop(api);
    let mut api = reopen(&saved, None);
    let cached = analyze(&mut api, f.b, false);
    assert_eq!(cached.decompiled_origin, Origin::Saved);
    assert_eq!(cached.text, caller.text);
    drop(api);

    // A local retype borrows the callee's symbol for one render. Reanalyzing
    // the caller must still see the prototype, with the same formal type.
    let mut data = editable_project(&f, &saved);
    data.session.local_renames.push(LocalRename {
        identity: input.clone(),
        name: "shadow_name".into(),
    });
    data.edit_types(|tx| {
        tx.set_local_type(
            input.clone(),
            Some(Ty::pointer(Ty::builtin(BuiltinId::UInt32))),
        )
    })
    .unwrap();
    write_project(&f, &path, &data);
    let mut api = reopen(&path, None);
    let local = analyze(&mut api, f.a, true);
    assert_eq!(
        local.semantics.prototype.as_ref().unwrap().parameters[0].ty,
        Some(pointer)
    );
    assert!(!local.text.contains("shadow_name"));
    assert!(
        local.semantics.warnings.iter().any(|w| w.contains("owned")),
        "{:?}",
        local.semantics.warnings
    );
    assert_eq!(analyze(&mut api, f.b, true).text, caller.text);
    drop(api);

    let old_context = signatures::state_digest(&data.session.signatures);
    data.edit_types(|tx| {
        let mut record = tx.store().get(meter).unwrap().clone();
        let Kind::Struct(c) = &mut record.kind else {
            panic!()
        };
        c.fields[1].name = "new_bias".into();
        tx.replace(record)
    })
    .unwrap();
    assert_ne!(
        old_context,
        signatures::state_digest(&data.session.signatures)
    );
    assert!(data.view.is_none() && data.function_results.is_empty());
    write_project(&f, &path, &data);
    let mut api = reopen(&path, None);
    let changed = analyze(&mut api, f.b, false);
    assert_eq!(changed.decompiled_origin, Origin::Computed);
    assert!(
        changed.text.contains("new_bias") && !changed.text.contains("correction"),
        "{}",
        changed.text
    );
    assert_eq!(references(&caller), references(&changed));
    let changed_input = analyze(&mut api, f.a, false);
    assert!(
        !changed_input
            .semantics
            .locals
            .iter()
            .any(|v| v.identity == input)
    );
    assert!(!changed_input.text.contains("shadow_name"));
    drop(api);
    assert_eq!(std::fs::read(&f.path).unwrap(), original);
}

#[test]
fn mixed_float_and_aggregate_calls_have_verified_inputs_and_formal_results() {
    let (f, entries) = binary("-m64");
    let path = f._directory.path().join("storage.grproj");
    let mut data = new_project(&f, &path, false);
    let (packet, triplet) = data
        .edit_types(|tx| {
            let packet = tx.insert(TypeRecord::new(
                "PacketValue",
                Kind::Struct(Composite::packed(vec![
                    Field::new("gain", Ty::builtin(BuiltinId::Double)),
                    Field::new("stamp", Ty::builtin(BuiltinId::UInt64)),
                ])),
            ))?;
            let triplet = tx.insert(TypeRecord::new(
                "TripleValue",
                Kind::Struct(Composite::packed(
                    ["left", "middle", "right"]
                        .into_iter()
                        .map(|n| Field::new(n, Ty::builtin(BuiltinId::UInt64)))
                        .collect(),
                )),
            ))?;
            Ok((value(Project(packet)), value(Project(triplet))))
        })
        .unwrap();
    install(
        &mut data,
        entries["weighted"],
        CallingConvention::SystemV,
        value(F64),
        &[
            ("scale", value(F32)),
            ("units", value(I32)),
            ("extra", value(F64)),
        ],
    );
    install(
        &mut data,
        entries["win_weighted"],
        CallingConvention::MicrosoftX64,
        value(F64),
        &[
            ("amount", value(I32)),
            ("factor", value(F64)),
            ("count", value(I32)),
            ("ratio", value(F32)),
            ("adjust", value(I32)),
        ],
    );
    install(
        &mut data,
        entries["rotate_packet"],
        CallingConvention::SystemV,
        packet,
        &[("packet", packet), ("stamp", value(U64))],
    );
    install(
        &mut data,
        entries["adjust_triplet"],
        CallingConvention::SystemV,
        triplet,
        &[("input", triplet), ("delta", value(U64))],
    );
    write_project(&f, &path, &data);
    let mut api = reopen(&path, None);
    for (source, target, ret, args) in [
        ("use_weighted", "weighted", value(F64), 3),
        ("use_win", "win_weighted", value(F64), 5),
        ("consume_packet", "rotate_packet", packet, 2),
        ("read_triplet", "adjust_triplet", triplet, 2),
    ] {
        let caller = analyze(&mut api, entries[source], false);
        let expression = assert_direct(&caller, entries[target]);
        assert!(
            expression.matches(',').count() >= args - 1,
            "{source}: {}",
            caller.text
        );
        let callee = analyze(&mut api, entries[target], true);
        let formal = callee.semantics.prototype.as_ref().unwrap();
        assert_eq!(formal.return_type, Some(ret));
        assert_eq!(formal.parameters.len(), args, "{}", callee.text);
        assert!(formal.unsupported.is_empty(), "{formal:?}");
        if target == "adjust_triplet" {
            assert_eq!(formal.parameters[0].name, "input");
            assert!(
                callee
                    .semantics
                    .locals
                    .iter()
                    .all(|v| v.name != "rethidden" && v.signature_parameter.is_none_or(|i| i < 2))
            );
        }
        assert_eq!(analyze(&mut api, entries[source], true).text, caller.text);
    }
}

#[test]
fn i386_register_arguments_are_used_in_the_direct_call_expression() {
    let (f, entries) = binary("-m32");
    let path = f._directory.path().join("registers.grproj");
    let mut data = new_project(&f, &path, false);
    install(
        &mut data,
        entries["reg_three"],
        CallingConvention::Regparm3,
        value(I32),
        &[
            ("start", value(I32)),
            ("first", value(I32)),
            ("second", value(I32)),
            ("tail", value(I32)),
        ],
    );
    write_project(&f, &path, &data);
    let mut api = reopen(&path, None);
    let caller = analyze(&mut api, entries["use_regs"], false);
    let call = assert_direct(&caller, entries["reg_three"]);
    assert_eq!(call.matches(',').count(), 3, "{}", caller.text);
    assert!(
        call.contains('7')
            && (call.contains("0x13") || call.contains("19"))
            && (call.contains("0x1f") || call.contains("31")),
        "{}",
        caller.text
    );
}
