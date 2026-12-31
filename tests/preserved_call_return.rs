//! Optimized x86-64 return values across a real contained worker and project reload.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use ghidra_rust::headless::{Analyzer, Command, FunctionAnalysis, Input, Options, Origin, Output};
use ghidra_rust::model::FileIdentity;
use ghidra_rust::project::ProjectData;
use ghidra_rust::semantic::{LocalStorage, TokenKind};
use ghidra_rust::session::BinaryProtection;
use ghidra_rust::signatures::{
    self, FunctionSignature, SIGNATURE_FINGERPRINT, SignatureBase, SignatureParameter,
    SignatureType,
};
use ghidra_rust::type_store::{EnumValue, Kind, Ty, TypeRecord};
use object::{Object, ObjectSymbol};
use std::path::Path;

fn analyze(api: &mut Analyzer, address: u64, refresh: bool) -> Box<FunctionAnalysis> {
    let Output::Function { analysis } =
        api.execute(Command::Function { address, refresh }).unwrap()
    else {
        panic!("expected a function")
    };
    analysis
}

// The printer may return the constant directly or initialize a temporary for
// the common return. Locate the literal to check its instruction mapping.
fn returned_constant(code: &str, value: u8) -> Option<usize> {
    for literal in [value.to_string(), format!("{value:#x}")] {
        for (start, _) in code.match_indices(&literal) {
            let after = code[start + literal.len()..].trim_start_matches(['u', 'U', 'l', 'L']);
            let before = code[..start].rsplit('\n').next().unwrap().trim();
            if after.trim_start().starts_with(';')
                && (before == "return"
                    || before
                        .strip_suffix('=')
                        .is_some_and(|name| code.contains(&format!("return {};", name.trim()))))
            {
                return Some(start);
            }
        }
    }
    None
}

fn assert_preserved(result: &FunctionAnalysis, target: u64, value: u8) {
    let code = &result.text;
    let [call] = result.view.calls.as_slice() else {
        panic!("expected one direct call: {code}");
    };
    assert_eq!(call.target, Some(target));
    let token = result
        .semantics
        .tokens
        .iter()
        .find(|t| t.kind == TokenKind::Call { target })
        .expect("call remains navigable");
    let prefix = code[..token.start].rsplit('\n').next().unwrap();
    assert!(
        !prefix.contains('='),
        "attributed result to void call: {code}"
    );
    assert!(result.mappings.iter().any(|m| {
        m.start <= token.start && m.end >= token.end && m.addresses.contains(&call.address)
    }));

    let mov = result
        .view
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .find(|i| i.bytes == [0xb8, value, 0, 0, 0])
        .expect("movl immediate, %eax");
    assert!(mov.address < call.address);
    let literal =
        returned_constant(code, value).unwrap_or_else(|| panic!("missing {value}: {code}"));
    assert!(
        result.mappings.iter().any(|m| {
            (m.start..m.end).contains(&literal)
                && m.addresses.contains(&mov.address)
                && !m.addresses.contains(&call.address)
        }),
        "missing independent MOV mapping for the literal: {code}\n{:?}",
        result.mappings
    );
}

fn editable_project(checkpoint: &Path, binary: &Path) -> (ProjectData, BinaryProtection) {
    let mut data = ProjectData::load(checkpoint).unwrap().data;
    data.info.source_identity = FileIdentity::from_file(&std::fs::File::open(binary).unwrap());
    let guard = BinaryProtection::open(binary)
        .unwrap()
        .bind_snapshot(&data.info)
        .unwrap();
    (data, guard)
}

fn set_void_signatures(data: &mut ProjectData, helpers: [u64; 2]) {
    // Identical void declarations say nothing about register preservation.
    for function in helpers {
        data.session.signatures.push(FunctionSignature {
            convention: Default::default(),
            arguments: Default::default(),
            type_context: String::new(),
            function,
            engine: SIGNATURE_FINGERPRINT.into(),
            abi: signatures::current_abi(&data.info).unwrap(),
            return_type: SignatureType {
                base: SignatureBase::Void,
                pointer_depth: 0,
            },
            parameters: vec![SignatureParameter {
                name: "flag".into(),
                ty: SignatureType {
                    base: SignatureBase::U32,
                    pointer_depth: 1,
                },
            }],
        });
    }
    data.session.upgrade_version();
}

fn set_status_type(data: &mut ProjectData, saved: &FunctionAnalysis) {
    let slot = saved
        .semantics
        .locals
        .iter()
        .map(|v| &v.identity)
        .find(|id| id.storage == LocalStorage::Stack && id.size == 4 && id.offset as i64 == -4)
        .expect("the address-taken status slot");
    let values = [(1, "BUSY"), (2, "READY")].map(|(value, name)| EnumValue {
        name: name.into(),
        value,
    });
    data.edit_types(|edit| {
        let id = edit.insert(TypeRecord::new(
            "Status",
            Kind::Enum {
                size: 4,
                signed: false,
                values: values.into(),
            },
        ))?;
        edit.set_local_type(slot.clone(), Some(Ty::user(id)))
    })
    .unwrap();
}

fn exercise_return_recovery(explicit_void: bool) {
    let directory = tempfile::tempdir().unwrap();
    let binary = directory.path().join("status");
    let checkpoint = directory.path().join("status.grproj");
    let output = std::process::Command::new("gcc")
        .args(["-nostdlib", "-no-pie", "-Wl,-e,as_status"])
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/preserved_call_return.S"
        ))
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let bytes = std::fs::read(&binary).unwrap();
    let image = object::File::parse(bytes.as_slice()).unwrap();
    let address = |name: &str| image.symbol_by_name(name).unwrap().address();
    let executable = Path::new(env!("CARGO_BIN_EXE_ghidra-rust-headless"));
    let open = |input, output_project| {
        Analyzer::open(
            input,
            executable,
            Options {
                use_debug_info: Some(false),
                output_project,
                ..Default::default()
            },
        )
        .unwrap()
    };
    let project = |path| Input::Project {
        path,
        external_binary: None,
    };
    let mut api = open(Input::Binary(binary.clone()), Some(checkpoint.clone()));
    if explicit_void {
        api.execute(Command::SaveProject { embed_binary: true })
            .unwrap();
        drop(api);
        let path = directory.path().join("signature.grproj");
        let helpers = [address("fill"), address("set_eax")];
        let (mut data, guard) = editable_project(&checkpoint, &binary);
        set_void_signatures(&mut data, helpers);
        data.save(&path, &guard, true).unwrap();
        api = open(project(path), Some(checkpoint.clone()));
        let Output::Info {
            unapplied_signatures,
            ..
        } = api.execute(Command::Info {}).unwrap()
        else {
            panic!()
        };
        assert!(unapplied_signatures.is_empty());
        for helper in helpers {
            let callee = analyze(&mut api, helper, false);
            assert!(
                callee.text.trim_start().starts_with("void ") && callee.text.contains("flag"),
                "{}",
                callee.text
            );
        }
    }

    // On input 2, the helpers writing EAX or AL both change 9 to 7. The
    // memory-only helper leaves two different callers' values intact.
    for (caller, helper) in [("overwritten", "set_eax"), ("partial_write", "set_al")] {
        let result = analyze(&mut api, address(caller), false);
        let call = TokenKind::Call {
            target: address(helper),
        };
        assert!(
            result
                .semantics
                .tokens
                .iter()
                .any(|token| token.kind == call)
        );
        assert!(
            returned_constant(&result.text, 9).is_none(),
            "{}",
            result.text
        );
    }
    for (caller, value) in [("as_status", 9), ("other_status", 23)] {
        let result = analyze(&mut api, address(caller), false);
        assert_eq!(result.decompiled_origin, Origin::Computed);
        assert_preserved(&result, address("fill"), value);
    }

    api.execute(Command::SaveProject { embed_binary: true })
        .unwrap();
    drop(api);
    let mut reopened = open(project(checkpoint.clone()), None);
    let saved = analyze(&mut reopened, address("as_status"), false);
    assert_eq!(saved.decompiled_origin, Origin::Saved);
    assert_preserved(&saved, address("fill"), 9);
    let refreshed = analyze(&mut reopened, address("as_status"), true);
    assert_eq!(refreshed.decompiled_origin, Origin::Computed);
    assert_eq!(refreshed.text, saved.text);
    assert_eq!(refreshed.mappings, saved.mappings);
    drop(reopened);

    // Assigning a named stack type runs the engine again on the same caller.
    // That second pass must keep the call proof and its original mapping.
    let typed = directory.path().join("typed.grproj");
    let (mut data, guard) = editable_project(&checkpoint, &binary);
    set_status_type(&mut data, &saved);
    data.save(&typed, &guard, true).unwrap();
    let mut typed_api = open(project(typed), None);
    let result = analyze(&mut typed_api, address("as_status"), true);
    assert_eq!(result.decompiled_origin, Origin::Computed);
    assert!(result.semantics.warnings.is_empty());
    assert!(
        result.text.contains("READY") && result.text.contains("BUSY"),
        "{}",
        result.text
    );
    assert_preserved(&result, address("fill"), 9);
}

#[test]
fn only_preserving_calls_keep_the_callers_return_constant() {
    exercise_return_recovery(false);
}

#[test]
fn explicit_void_callee_still_preserves_the_callers_return_value() {
    exercise_return_recovery(true);
}
