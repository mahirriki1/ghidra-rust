use super::*;
use ghidra_rust::insights::Kind;

#[test]
#[cfg(target_arch = "x86_64")]
fn instruction_evidence_survives_replay() {
    let temp = tempfile::tempdir().unwrap();
    #[cfg(target_os = "linux")]
    let path = {
        let path = temp.path().join("insights");
        assert!(
            Command::new("gcc")
                .args([
                    "-static",
                    "-nostdlib",
                    "-Wl,-e,split_slots",
                    "tests/fixtures/correctness/insights.S",
                    "-o"
                ])
                .arg(&path)
                .status()
                .unwrap()
                .success()
        );
        path
    };
    #[cfg(windows)]
    let Some(path) = std::env::var_os("GHIDRA_RUST_TEST_INSIGHTS").map(PathBuf::from) else {
        return;
    };
    let bytes = std::fs::read(&path).unwrap();
    let file = object::File::parse(&*bytes).unwrap();
    let project = temp.path().join("insights.grproj");
    let mut api = Analyzer::open(
        Input::Binary(path.clone()),
        executable(),
        Options {
            output_project: Some(project.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    let check = |api: &mut Analyzer, refresh| {
        let entry = file.symbol_by_name("protected_call").unwrap().address();
        let handler = analyze(api, entry, refresh);
        assert!(
            handler.view.edges.iter().any(|e| e.evidence
                == Some(ghidra_rust::model::EdgeEvidence::ExceptionLandingPad { call: entry })
                && e.target == Some(entry + 6)),
            "{:?}",
            handler.view
        );
        assert!(
            handler
                .view
                .edges
                .iter()
                .any(|e| e.evidence.is_none() && e.target == Some(entry + 5))
        );
        let mut rows = |name| {
            let result = analyze(api, file.symbol_by_name(name).unwrap().address(), refresh);
            assert!(result.view.insights("AArch64").is_empty());
            result.view.insights("x86-64")
        };
        let slots = rows("split_slots");
        assert_eq!(slots.len(), 2);
        assert_eq!(
            slots[0].kind,
            Kind::Stack {
                offset: -8,
                bytes: 4,
                reads: 2
            }
        );
        assert_eq!(
            slots[1].kind,
            Kind::Stack {
                offset: -8,
                bytes: 4,
                reads: 1
            }
        );
        assert_eq!(slots[0].first, file.entry());
        assert_eq!(slots[0].last, file.entry() + 8);
        assert!(slots[1].first > slots[0].last);
        assert!(rows("uncertain_slots").is_empty());
        for (symbol, name, abi) in [
            ("copy_bytes", "memcpy", "System V"),
            ("fill_bytes", "memset", "System V"),
            ("win_copy", "memcpy", "Microsoft x64"),
        ] {
            let evidence = rows(symbol);
            assert!(
                matches!(evidence.as_slice(),[row] if row.kind == Kind::Library { name, abi }),
                "{symbol}: {evidence:?}"
            );
        }
        assert!(rows("copy_words").is_empty());
        assert!(rows("return_source").is_empty());
        assert_eq!(
            rows("signed_select")[0].kind.to_string(),
            "EAX = (signed(EDI) < signed(ESI)) ? ECX : EAX"
        );
        assert_eq!(
            rows("unsigned_test")[0].kind.to_string(),
            "AL = (unsigned(EDI) < unsigned(ESI))"
        );
        assert!(rows("changed_flags").is_empty());
        assert!(rows("conditional_load").is_empty());
        assert!(
            matches!(rows("words").as_slice(),[hint] if matches!(hint.kind,Kind::Array{stride:4,count:3,..}))
        );
        let header = rows("header");
        assert_eq!(header.len(), 2);
        assert!(header.iter().any(|r| matches!(
            r.kind,
            Kind::Record {
                fields: 3,
                extent: 16,
                ..
            }
        )));
        assert!(header.iter().any(|r| matches!(
            r.kind,
            Kind::Pointer {
                offset: 8,
                inner: 12,
                bytes: 4,
                ..
            }
        )));
        assert!(rows("overlap").is_empty());
        assert!(rows("changed_base").is_empty());
        assert!(rows("indexed_conflict").is_empty());
    };
    check(&mut api, true);
    api.execute(ApiCommand::SaveProject { embed_binary: true })
        .unwrap();
    drop(api);
    let mut api = Analyzer::open(
        Input::Project {
            path: project.clone(),
            external_binary: None,
        },
        executable(),
        Options::default(),
    )
    .unwrap();
    check(&mut api, false);
    drop(api);
    use ghidra_rust::signatures::{
        self, ArgumentMode, ArgumentRegister::*, FunctionSignature, SignatureBase,
        SignatureParameter, SignatureType,
    };
    let addr = |name| file.symbol_by_name(name).unwrap().address();
    let fixture = Fixture {
        _directory: temp,
        path,
        a: addr("custom_difference"),
        b: addr("prefix_value"),
    };
    let mut data = editable_project(&fixture, &project);
    let ty = SignatureType {
        base: SignatureBase::I64,
        pointer_depth: 0,
    };
    for (function, arguments, names) in [
        (
            fixture.a,
            ArgumentMode::Registers(vec![R10, R11]),
            vec!["total", "deduction"],
        ),
        (fixture.b, ArgumentMode::Variadic, vec!["fixed_value"]),
    ] {
        let sig = FunctionSignature {
            function,
            arguments,
            engine: signatures::SIGNATURE_FINGERPRINT.into(),
            abi: signatures::current_abi(&data.info).unwrap(),
            convention: Default::default(),
            type_context: String::new(),
            return_type: ty,
            parameters: names
                .into_iter()
                .map(|name| SignatureParameter {
                    name: name.into(),
                    ty,
                })
                .collect(),
        };
        data.set_signature(function, Some(sig)).unwrap();
    }
    write_project(&fixture, &project, &data);
    let mut api = Analyzer::open(
        Input::Project {
            path: project,
            external_binary: None,
        },
        executable(),
        Options::default(),
    )
    .unwrap();
    let Output::Info {
        unapplied_signatures,
        ..
    } = api.execute(ApiCommand::Info {}).unwrap()
    else {
        panic!()
    };
    assert!(unapplied_signatures.is_empty(), "{unapplied_signatures:?}");
    let custom = analyze(&mut api, fixture.a, true);
    assert_eq!(
        custom.semantics.prototype.unwrap().arguments,
        ArgumentMode::Registers(vec![R10, R11])
    );
    assert!(custom.text.contains("total - deduction"), "{}", custom.text);
    let caller = analyze(&mut api, addr("custom_caller"), true);
    assert!(
        caller.text.contains("custom_difference(") && caller.text.contains(','),
        "{}",
        caller.text
    );
    let variadic = analyze(&mut api, fixture.b, true);
    assert_eq!(
        variadic.semantics.prototype.unwrap().arguments,
        ArgumentMode::Variadic
    );
    assert!(variadic.text.contains("..."), "{}", variadic.text);
}
