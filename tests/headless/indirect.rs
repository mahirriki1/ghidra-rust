//! Exercise the same graph, discovery index and saved evidence through the
//! public controller. Never execute the original freestanding fixtures.
use super::*;
use ghidra_rust::headless::listing::ListingEdit;
use ghidra_rust::headless::queries::{Evidence, XrefDirection, XrefRow};
use ghidra_rust::model::{DataProvenance, IndirectTarget};
use object::ObjectSection;

fn references(
    api: &mut Analyzer,
    address: u64,
    direction: XrefDirection,
    origin: Evidence,
) -> Vec<XrefRow> {
    let Output::Xrefs(page) = api
        .execute(ApiCommand::Xrefs {
            address,
            direction,
            cursor: None,
            limit: None,
        })
        .unwrap()
    else {
        panic!("expected references")
    };
    assert_eq!(page.evidence, origin);
    assert!(page.next.is_none());
    page.references
}

fn inspect(path: &Path) {
    eprintln!("Inspecting {}", path.display());
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("calls.grproj");
    let mut api = Analyzer::open(
        Input::Binary(path.into()),
        executable(),
        Options {
            output_project: Some(project.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    let Output::Info { info, .. } = api.execute(ApiCommand::Info {}).unwrap() else {
        panic!()
    };
    let entry = info.entry;
    // Read the caller's two rel32 operands and first RIP-relative load
    // independently of the worker, including for fully stripped inputs.
    let bytes = std::fs::read(path).unwrap();
    let file = object::File::parse(&*bytes).unwrap();
    assert_eq!(entry, file.entry());
    let text = file.section_by_name(".text").unwrap();
    let code = &text.data().unwrap()[(entry - text.address()) as usize..];
    let relative = |end: usize| {
        let displacement = i32::from_le_bytes(code[end - 4..end].try_into().unwrap());
        (entry + end as u64)
            .checked_add_signed(i64::from(displacement))
            .unwrap()
    };
    assert_eq!((code[4], code[9]), (0xe8, 0xe8));
    let (leaf, other) = (relative(9), relative(14));
    let load = code.windows(3).position(|s| s == [0x48, 0x8b, 5]).unwrap();
    let slot = relative(load + 7);
    for step in 1..=32 {
        let Output::Discovery { complete, .. } = api.execute(ApiCommand::Discover {}).unwrap()
        else {
            panic!()
        };
        if complete {
            break;
        }
        assert!(step < 32, "fixture discovery did not finish");
    }
    let result = analyze(&mut api, entry, true);
    assert!(
        result.view.warnings.is_empty(),
        "{:?}",
        result.view.warnings
    );
    let mut calls = result.view.calls.clone();
    calls.sort_by_key(|c| c.address);
    assert_eq!(calls.len(), 8);
    assert_eq!((calls[0].address, calls[0].target), (entry + 4, Some(leaf)));
    assert_eq!(
        (calls[1].address, calls[1].target),
        (entry + 9, Some(other))
    );
    assert_ne!(leaf, other);
    let constant = IndirectTarget {
        target: leaf,
        pointer_slot: None,
    };
    let loaded = IndirectTarget {
        target: leaf,
        pointer_slot: Some(slot),
    };
    let expected = [Some(constant), None, Some(loaded), None, None, Some(loaded)];
    for (call, hint) in calls[2..].iter().zip(expected) {
        assert_eq!(call.target, None);
        assert_eq!(call.no_return, None);
        assert_eq!(call.inferred, hint, "site {:#x}", call.address);
        assert_eq!(call.navigation_target(), hint.map(|v| v.target));
    }
    let check_index = |api: &mut Analyzer, origin| {
        let outgoing = references(api, entry, XrefDirection::From, origin);
        let direct: Vec<_> = outgoing
            .iter()
            .copied()
            .filter(|r| matches!(r, XrefRow::Call { .. }))
            .collect();
        assert_eq!(direct.len(), 2);
        for (call, target) in calls.iter().zip([leaf, other]) {
            let row = XrefRow::Call {
                function: entry,
                instruction: call.address,
                target,
            };
            assert!(direct.contains(&row));
            let incoming = references(api, target, XrefDirection::To, origin);
            assert_eq!(
                incoming
                    .into_iter()
                    .filter(|r| matches!(r, XrefRow::Call { .. }))
                    .collect::<Vec<_>>(),
                [row]
            );
        }
        let read = XrefRow::Read {
            function: entry,
            instruction: calls[7].address,
            target: slot,
            size: 8,
            provenance: DataProvenance::Propagated,
        };
        assert!(outgoing.contains(&read), "{outgoing:x?}");
        assert!(references(api, slot, XrefDirection::To, origin).contains(&read));
    };
    check_index(&mut api, Evidence::Computed);
    api.execute(ApiCommand::SaveProject { embed_binary: true })
        .unwrap();
    drop(api);
    let mut reopened = Analyzer::open(
        Input::Project {
            path: project,
            external_binary: None,
        },
        executable(),
        Options {
            allow_listing_edits: true,
            ..Default::default()
        },
    )
    .unwrap();
    for (refresh, origin) in [(false, Origin::Saved), (true, Origin::Computed)] {
        let replay = analyze(&mut reopened, entry, refresh);
        assert_eq!(replay.graph_origin, origin);
        assert_eq!(replay.view.calls, result.view.calls);
        check_index(&mut reopened, Evidence::Saved);
    }
    reopened
        .execute(ApiCommand::EditListing {
            edit: ListingEdit::Remove { entry: leaf },
        })
        .unwrap();
    let removed = analyze(&mut reopened, entry, false);
    assert!(
        removed
            .view
            .calls
            .iter()
            .all(|call| call.inferred.is_none())
    );
    assert!(
        removed
            .view
            .calls
            .iter()
            .any(|call| call.target == Some(leaf))
    );
    reopened
        .execute(ApiCommand::EditListing {
            edit: ListingEdit::Undo {},
        })
        .unwrap();
    let restored = analyze(&mut reopened, entry, false);
    assert_eq!(restored.view.calls, result.view.calls);
}

#[test]
#[cfg(target_arch = "x86_64")]
fn cross_block_indirect_calls_and_references() {
    if let Some(paths) = std::env::var_os("GHIDRA_RUST_TEST_INDIRECT") {
        for path in std::env::split_paths(&paths) {
            inspect(&path);
        }
        return;
    }
    #[cfg(windows)]
    eprintln!("Set GHIDRA_RUST_TEST_INDIRECT using scripts/build-windows.ps1");
    #[cfg(target_os = "linux")]
    {
        let directory = tempfile::tempdir().unwrap();
        for opt in ["-O0", "-O2"] {
            let path = directory.path().join(format!("indirect{opt}"));
            assert!(
                Command::new("gcc")
                    .args([
                        opt,
                        "-nostdlib",
                        "-static",
                        "-fno-pie",
                        "-Wl,-e,probe",
                        "tests/fixtures/correctness/indirect.S",
                        "tests/fixtures/correctness/indirect.c",
                        "-o"
                    ])
                    .arg(&path)
                    .status()
                    .unwrap()
                    .success()
            );
            inspect(&path);
            assert!(Command::new("strip").arg(&path).status().unwrap().success());
            inspect(&path);
        }
    }
}

#[test]
#[cfg(target_arch = "x86_64")]
fn gcc_optimized_callers_distinguish_mutable_sources() {
    #[cfg(target_os = "linux")]
    let directory = tempfile::tempdir().unwrap();
    #[cfg(target_os = "linux")]
    let path = {
        let path = directory.path().join("optimized");
        assert!(
            Command::new("gcc")
                .args([
                    "-O2",
                    "-static",
                    "-nostdlib",
                    "-fno-pie",
                    "-Wl,-e,fixed_caller",
                    "tests/fixtures/correctness/optimized_calls.c",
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
    let Some(path) = std::env::var_os("GHIDRA_RUST_TEST_OPTIMIZED_CALLS").map(PathBuf::from) else {
        return;
    };
    let bytes = std::fs::read(&path).unwrap();
    let file = object::File::parse(&*bytes).unwrap();
    let symbol = |name| file.symbol_by_name(name).unwrap().address();
    let mut api = Analyzer::open(Input::Binary(path), executable(), Options::default()).unwrap();
    let minimum = analyze(&mut api, symbol("smaller"), true);
    assert!(
        minimum.view.insights("x86-64").iter().any(|i| matches!(
            i.kind,
            ghidra_rust::insights::Kind::Extremum {
                minimum: true,
                signed: true,
                ..
            }
        )),
        "{:?}",
        minimum.view
    );
    for (name, expected) in [
        ("fixed_caller", Some(symbol("leaf"))),
        ("mutable_caller", None),
    ] {
        let entry = symbol(name);
        let result = analyze(&mut api, entry, true);
        let [call] = &result.view.calls[..] else {
            panic!("expected one call")
        };
        let block = result
            .view
            .blocks
            .iter()
            .find(|b| b.address == call.address)
            .unwrap();
        assert_ne!(block.address, entry);
        let instruction = &block.instructions[0];
        assert!(
            matches!(instruction.bytes.as_slice(), [0xff, r] | [0x41,0xff,r] if (0xd0..=0xd7).contains(r))
        );
        assert_eq!(call.target, None);
        assert_eq!(call.navigation_target(), expected);
    }
}
