//! Original C/C++ applications through the real, contained worker. The test
//! only opens the images for analysis. No fixture code is loaded or executed.
#![cfg(all(target_arch = "x86_64", any(windows, target_os = "linux")))]

use ghidra_rust::{
    class_tables::TableAbi,
    client::{WorkerClient, WorkerEvent},
    model::{BinaryInfo, FunctionView, ListingBinding, Request, Response, function_at},
    selection::validate_mappings,
    semantic::{AccessKind, LocalRename, LocalStorage, SemanticInfo, TokenKind},
};
use object::{Object, ObjectSection, ObjectSymbol};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::{Duration, Instant},
};

fn request(worker: &mut WorkerClient, request: Request) -> Response {
    let id = worker.send(request).unwrap();
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        match worker.poll() {
            Some(WorkerEvent::Reply(reply)) => {
                assert_eq!(reply.id, id);
                match reply.response {
                    Response::Progress { .. } => continue,
                    Response::Error { message } => panic!("worker request failed: {message}"),
                    response => return response,
                }
            }
            Some(WorkerEvent::Failed(error)) => panic!("worker stopped: {error}"),
            None if Instant::now() >= deadline => panic!("worker response timed out"),
            None => std::thread::sleep(Duration::from_millis(10)),
        }
    }
}

struct Sample {
    worker: WorkerClient,
    info: BinaryInfo,
    symbols: BTreeMap<String, u64>,
}

impl Sample {
    fn open(path: &Path) -> Self {
        let binary = std::fs::read(path).unwrap();
        let image = object::File::parse(&*binary).unwrap();
        let mut symbols: BTreeMap<_, _> = image
            .symbols()
            .filter_map(|s| Some((s.name().ok()?.to_owned(), s.address())))
            .collect();
        for e in image.exports().unwrap() {
            if let Ok(name) = std::str::from_utf8(e.name()) {
                symbols.insert(name.to_owned(), e.address());
            }
        }
        let mut worker = WorkerClient::start_using_executable(
            eframe::egui::Context::default(),
            path,
            Path::new(env!("CARGO_BIN_EXE_ghidra-rust")),
        )
        .unwrap();
        let Response::Opened { info, .. } = request(
            &mut worker,
            Request::Open {
                loader: Default::default(),
                path: path.to_string_lossy().into_owned(),
                debug: Default::default(),
            },
        ) else {
            panic!("expected a binary inventory")
        };
        Self {
            worker,
            info,
            symbols,
        }
    }

    fn entry(&self, symbol: &str) -> u64 {
        let address = self.symbols[symbol];
        assert!(
            function_at(&self.info.functions, address).is_some(),
            "missing {symbol} at {address:#x}"
        );
        address
    }

    fn graph(&mut self, symbol: &str) -> FunctionView {
        let address = self.entry(symbol);
        let Response::Graph { view } = request(&mut self.worker, Request::Graph { address }) else {
            panic!("expected a graph")
        };
        let binding = ListingBinding {
            generation: 3,
            token: address,
        };
        let Response::Listing {
            binding: echoed,
            outcomes,
        } = request(
            &mut self.worker,
            Request::Listing {
                binding,
                entries: vec![address],
            },
        )
        else {
            panic!("expected a listing")
        };
        assert_eq!(echoed, binding);
        let listing = outcomes[0].view.as_ref().unwrap();
        assert_eq!(
            serde_json::to_value(&view).unwrap(),
            serde_json::to_value(listing).unwrap(),
            "Graph and Listing disagree on {symbol}"
        );
        view
    }

    fn decompile(&mut self, symbol: &str) -> (String, SemanticInfo) {
        let address = self.entry(symbol);
        self.render(address, Request::Decompile { address })
    }

    fn render(&mut self, address: u64, command: Request) -> (String, SemanticInfo) {
        let Response::Decompiled {
            text,
            mappings,
            semantics,
            address: result,
        } = request(&mut self.worker, command)
        else {
            panic!("expected pseudocode for {address:#x}")
        };
        assert_eq!(address, result);
        assert!(!mappings.is_empty(), "{address:#x} has no engine mappings");
        validate_mappings(&text, &mappings, &self.info.sections).unwrap();
        semantics
            .validate(&text, address, &self.info.sections)
            .unwrap();
        (text, semantics)
    }

    fn check_layout(&mut self) {
        let (text, code) = self.decompile("update_reading");
        let view = self.graph("update_reading");
        let pcs: BTreeSet<_> = view
            .blocks
            .iter()
            .flat_map(|b| &b.instructions)
            .map(|i| i.address)
            .collect();
        let mut fields = BTreeSet::new();
        let mut bases = BTreeSet::new();
        let mut writes = BTreeSet::new();
        for fact in &code.recovery {
            if matches!(fact.kind, AccessKind::FieldRead | AccessKind::FieldWrite) {
                assert!(
                    pcs.contains(&fact.pc),
                    "invention of a field site at {fact:x?}"
                );
                fields.insert((fact.offset, fact.bytes));
                bases.insert(fact.local);
                if fact.kind == AccessKind::FieldWrite {
                    writes.insert(fact.offset);
                }
            }
        }
        assert_eq!(
            fields,
            BTreeSet::from([(0, 1), (4, 4), (8, 8)]),
            "{text}\n{code:#x?}"
        );
        assert_eq!(writes, BTreeSet::from([4, 8]));
        assert_eq!(bases.len(), 1);
        let base = *bases.first().unwrap();
        assert_eq!(code.suggested_name(base, &[]), Some("updated_record"));
        let manual = ghidra_rust::semantic::LocalRename {
            identity: code.locals[base].identity.clone(),
            name: "reading".into(),
        };
        assert_eq!(code.suggested_name(base, &[manual]), None);
        let mut ambiguous = code.clone();
        ambiguous.locals[base].signature_parameter = Some(0);
        assert_eq!(ambiguous.suggested_name(base, &[]), None);
        ambiguous.locals[base].signature_parameter = None;
        ambiguous.locals[base].name = "updated_record".into();
        assert_eq!(ambiguous.suggested_name(base, &[]), None);
        let mut mixed = code.clone();
        let mut table = *mixed.recovery.iter().find(|f| f.local == base).unwrap();
        table.kind = AccessKind::TableCall;
        mixed.recovery.push(table);
        mixed.recovery.sort();
        assert_eq!(mixed.suggested_name(base, &[]), None);
        for name in ["sum_words", "indexed_word", "inspect_words"] {
            let (text, code) = self.decompile(name);
            assert!(
                !code
                    .recovery
                    .iter()
                    .any(|f| matches!(f.kind, AccessKind::FieldRead | AccessKind::FieldWrite)),
                "{name} was treated as a structure: {text}\n{code:#x?}"
            );
        }
    }

    fn check_recursive_stack(&mut self) {
        let address = self.entry("recursive_samples");
        let compare = self.entry("compare_samples");
        let arguments = |text: &str, code: &SemanticInfo| {
            let call = code
                .tokens
                .iter()
                .find(|token| token.kind == TokenKind::Call { target: compare })
                .expect("verified comparison call");
            let end = call.end + text[call.end..].find(");").unwrap();
            let mut identities = Vec::new();
            for token in code
                .tokens
                .iter()
                .filter(|t| t.start >= call.end && t.end <= end)
            {
                let TokenKind::Local { local: Some(index) } = token.kind else {
                    panic!("unsupported comparison argument {token:?} in {text}");
                };
                let local = &code.locals[index];
                if !text[..token.start].ends_with('&') {
                    // MSVC can use padded storage, printed as an array.
                    assert!(
                        text[..call.start].contains(&format!("{} [", local.name)),
                        "{text}"
                    );
                }
                identities.push(local.identity.clone());
            }
            assert_eq!(identities.len(), 2, "{text}");
            assert_ne!(identities[0], identities[1]);
            identities
        };
        let (original, code) = self.decompile("recursive_samples");
        let original_arguments = arguments(&original, &code);
        let mut slots = BTreeMap::new();
        for fact in code
            .recovery
            .iter()
            .filter(|f| f.kind == AccessKind::StackAddress)
        {
            let id = &code.locals[fact.local].identity;
            assert_eq!(id.storage, LocalStorage::Stack);
            assert_eq!(fact.bytes, id.size);
            assert!(original_arguments.contains(id));
            assert!(
                code.recovery.iter().any(|access| access.local == fact.local
                    && access.bytes == 4
                    && matches!(
                        access.kind,
                        AccessKind::StackUse | AccessKind::StackDefinition
                    )),
                "{original}\n{:x?}",
                code.recovery
            );
            slots.insert(id.offset, id.clone());
        }
        assert_eq!(slots.len(), 2, "{original}\n{code:#x?}");
        let renames = original_arguments
            .iter()
            .enumerate()
            .map(|(i, identity)| LocalRename {
                identity: identity.clone(),
                name: format!("sample_count_{i}"),
            })
            .collect();
        let (renamed, next) = self.render(address, Request::RefreshDecompile { address, renames });
        assert_eq!(arguments(&renamed, &next), original_arguments);
        for (i, identity) in original_arguments.iter().enumerate() {
            let name = format!("sample_count_{i}");
            let local = next
                .locals
                .iter()
                .position(|l| l.identity == *identity && l.name == name)
                .unwrap();
            let mut count = 0;
            for token in next
                .tokens
                .iter()
                .filter(|t| renamed[t.start..t.end] == name)
            {
                assert_eq!(token.kind, TokenKind::Local { local: Some(local) });
                count += 1;
            }
            assert!(count >= 3, "{renamed}");
        }
        let (restored, restored_code) = self.render(
            address,
            Request::RefreshDecompile {
                address,
                renames: Vec::new(),
            },
        );
        assert_eq!(restored, original);
        assert_eq!(restored_code.recovery, code.recovery);
    }

    fn check_virtual_calls(&mut self, pointer_bytes: u32) {
        let view = self.graph("dispatch_sample");
        let (text, code) = self.decompile("dispatch_sample");
        let mut offsets = BTreeSet::new();
        for fact in code
            .recovery
            .iter()
            .filter(|f| f.kind == AccessKind::TableCall)
        {
            assert!(
                view.calls
                    .iter()
                    .any(|call| call.address == fact.pc && call.navigation_target().is_none())
            );
            offsets.insert(fact.offset);
        }
        assert_eq!(
            offsets,
            BTreeSet::from([0, pointer_bytes]),
            "{text}\n{code:#x?}"
        );
    }
}

fn inspect_dispatch(sample: &mut Sample, abi: TableAbi, pointer_bytes: u32) {
    let Response::ClassTables { report } = request(&mut sample.worker, Request::ClassTables) else {
        panic!("expected class evidence")
    };
    assert_eq!(report.abi, abi);
    assert!(!report.truncated);
    let mut methods = Vec::new();
    for name in ["sample::Meter", "sample::Batch"] {
        let index = report
            .tables
            .iter()
            .position(|t| t.name == name)
            .unwrap_or_else(|| panic!("no {name} in {report:x?}"));
        let slots = report.slots(index).unwrap();
        if name == "sample::Batch" {
            let root = report.tables[index]
                .base_table
                .expect("missing single-base connection");
            assert_eq!(report.tables[root].name, "sample::Meter");
            assert!(report.tables[root].base_table.is_none());
            let parent = report.slots(root).unwrap();
            assert_eq!(report.base_method(index, 0), Some((root, parent[0], false)));
            assert_eq!(report.base_method(index, 2), Some((root, parent[2], true)));
            assert_eq!(report.base_method(root, 0), None);
            assert_eq!(report.base_method(index, usize::MAX), None);
            if abi == TableAbi::Itanium {
                let leaf = report
                    .tables
                    .iter()
                    .position(|t| t.name == "sample::Counter")
                    .unwrap();
                assert_eq!(report.base_method(leaf, 0), Some((index, slots[0], false)));
                assert_eq!(report.base_method(leaf, 1), Some((index, slots[1], true)));
            }
        }
        assert!(slots.len() >= 2, "{name} lost methods: {slots:x?}");
        // The original fixture exports these exact implementations. A
        // pair of arbitrary executable addresses could pass a shape check,
        // and a swapped pair would send users to the wrong virtual method.
        let class = name.strip_prefix("sample::").unwrap();
        let expected = ["adjust", "scale"].map(|method| {
            let symbol = match (abi, pointer_bytes) {
                (TableAbi::Msvc, 8) => format!("?{method}@{class}@sample@@UEBAHH@Z"),
                (TableAbi::Msvc, 4) => format!("?{method}@{class}@sample@@UBEHH@Z"),
                (TableAbi::Itanium, 8) => format!("_ZNK6sample5{class}{}{method}Ei", method.len()),
                _ => panic!("unexpected fixture ABI"),
            };
            sample.entry(&symbol)
        });
        assert_eq!(&slots[..2], &expected, "incorrect methods for {name}");
        assert_ne!(slots[0], slots[1]);
        methods.push(slots[0]);
    }
    assert_ne!(methods[0], methods[1]);
    // Follow an actual three-load dispatch through immutable data. The
    // graph must agree with the independent RTTI scan on both addresses.
    let meter = report
        .tables
        .iter()
        .position(|t| t.name == "sample::Meter")
        .unwrap();
    let slot = report.tables[meter].address + u64::from(pointer_bytes);
    let method = report.slots(meter).unwrap()[1];
    let fixed = sample.graph("fixed_meter_scale");
    assert!(
        fixed.calls.iter().any(|call| call.target.is_none()
            && call
                .inferred
                .is_some_and(|hint| hint.target == method && hint.pointer_slot == Some(slot))),
        "unresolved fixed receiver in {fixed:x?}"
    );
    let current = sample.graph("current_meter_scale");
    assert!(current.calls.iter().any(|call| call.target.is_none()));
    assert!(current.calls.iter().all(|call| call.inferred.is_none()));
    let (text, code) = sample.decompile("current_meter_scale");
    assert!(
        !code
            .tokens
            .iter()
            .any(|token| token.kind == TokenKind::Call { target: method }),
        "writable receiver unexpectedly became a direct method in {text}"
    );
    assert!(
        report
            .tables
            .iter()
            .all(|t| t.address != sample.symbols["callback_array"])
    );
    inspect_callbacks(sample, pointer_bytes);
    let dispatch = sample.graph("dispatch_sample");
    assert!(dispatch.calls.iter().any(|c| c.target.is_none()));
    assert!(dispatch.calls.iter().all(|c| c.inferred.is_none()));
    sample.check_virtual_calls(pointer_bytes);
}

fn inspect_callbacks(sample: &mut Sample, pointer_bytes: u32) {
    let leaf = sample.entry("apply_bias");
    let slot = sample.graph("through_constant_slot");
    assert!(
        slot.calls.iter().any(|c| c.target.is_none()
            && c.inferred
                .is_some_and(|hint| hint.target == leaf && hint.pointer_slot.is_some())),
        "missing read-only callback in {slot:x?}"
    );
    let second = sample.entry("remove_bias");
    let expected = sample.symbols["callback_array"] + u64::from(pointer_bytes);
    let vector = sample.graph("through_second_slot");
    assert!(
        vector.calls.iter().any(|call| call.target.is_none()
            && call
                .inferred
                .is_some_and(|hint| hint.target == second && hint.pointer_slot == Some(expected))),
        "missing second slot in {vector:x?}"
    );
    for symbol in [
        "runtime_callback",
        "choose_callback",
        "through_dynamic_slot",
    ] {
        let view = sample.graph(symbol);
        assert!(
            view.calls.iter().all(|c| c.inferred.is_none()),
            "ambiguous call in {symbol} was promoted: {:x?}",
            view.calls
        );
        if symbol != "choose_callback" {
            assert!(
                view.calls.iter().any(|c| c.target.is_none()),
                "{symbol}: {view:x?}"
            );
        }
    }
}

fn inspect(path: &Path, abi: TableAbi) {
    eprintln!("Inspecting {}", path.display());
    let bytes = std::fs::read(path).unwrap();
    let mut sample = Sample::open(path);
    assert_eq!(sample.info.architecture, "x86-64");
    inspect_dispatch(&mut sample, abi, 8);
    let recursive = sample.graph("recursive_samples");
    assert!(
        recursive
            .calls
            .iter()
            .any(|c| c.target == Some(recursive.address))
    );
    let (_, integers) = sample.decompile("constant_styles");
    assert!(
        integers.integers.iter().any(|i| i.value == 0x1234),
        "missing verified immediate in {integers:?}"
    );
    sample.check_layout();
    sample.check_recursive_stack();
    sample.worker.stop_and_wait().unwrap();
    assert_eq!(std::fs::read(path).unwrap(), bytes);
    if abi == TableAbi::Itanium {
        inspect_disagreeing_names(&bytes);
    }
}

fn inspect_disagreeing_names(bytes: &[u8]) {
    // Build independent negative copies of the original fixture. Keep the
    // dynamic symbol and the method pointers intact. Neither a conflicting
    // static declaration nor a mismatched RTTI string may identify a class.
    let image = object::File::parse(bytes).unwrap();
    let strings = image.section_by_name(".strtab").unwrap();
    let declared = b"_ZTVN6sample5MeterE\0";
    let symbol = strings.file_range().unwrap().0 as usize
        + strings
            .data()
            .unwrap()
            .windows(declared.len())
            .position(|s| s == declared)
            .unwrap();
    let entry = image.symbol_by_name("_ZTSN6sample5MeterE").unwrap();
    let section = image
        .section_by_index(entry.section_index().unwrap())
        .unwrap();
    let name = (section.file_range().unwrap().0 + (entry.address() - section.address())) as usize;
    let directory = tempfile::tempdir().unwrap();
    let declared_name = symbol + b"_ZTVN6sample5".len();
    for (label, at, replacement) in [
        ("declaration", declared_name, b"Other"),
        ("invalid_utf8", declared_name, b"M\xffter"),
        ("type_info", name + b"N6sample5".len(), b"Other"),
    ] {
        let mut copy = bytes.to_vec();
        assert_eq!(&copy[at..at + 5], b"Meter");
        copy[at..at + 5].copy_from_slice(replacement);
        let path = directory.path().join(format!("{label}.so"));
        std::fs::write(&path, &copy).unwrap();
        let mut sample = Sample::open(&path);
        let Response::ClassTables { report } = request(&mut sample.worker, Request::ClassTables)
        else {
            panic!("expected class evidence")
        };
        assert_eq!(report.abi, TableAbi::Itanium);
        assert!(
            report
                .tables
                .iter()
                .all(|t| !matches!(t.name.as_str(), "sample::Meter" | "sample::Other")),
            "{label}: {report:x?}"
        );
        assert!(
            report
                .tables
                .iter()
                .any(|t| t.name == "sample::Batch" && t.base_table.is_none()),
            "{label}: {report:x?}"
        );
        sample.check_virtual_calls(8);
        sample.worker.stop_and_wait().unwrap();
        assert_eq!(std::fs::read(path).unwrap(), copy);
    }
}

#[cfg(windows)]
#[test]
fn msvc_debug_and_optimized_dlls() {
    let Some(path) = std::env::var_os("GHIDRA_RUST_TEST_DECOMPILER_PE") else {
        eprintln!("Set GHIDRA_RUST_TEST_DECOMPILER_PE using scripts/build-decompiler-fixtures.ps1");
        return;
    };
    for name in ["decompiler-Od.dll", "decompiler-O2.dll"] {
        inspect(&Path::new(&path).join(name), TableAbi::Msvc);
    }
    let without_rtti = Path::new(&path).join("decompiler-no-rtti.dll");
    let mut sample = Sample::open(&without_rtti);
    let Response::ClassTables { report } = request(&mut sample.worker, Request::ClassTables) else {
        panic!("expected a class report for the RTTI-free fixture")
    };
    assert_eq!(report.abi, TableAbi::Msvc);
    assert!(!report.tables.iter().any(|table| {
        table.name.starts_with("sample::") || table.address == sample.symbols["callback_array"]
    }));
    // Dispatch still exists without RTTI. Neither the C++ method names
    // nor the executable pointers may establish a dynamic target.
    sample.check_virtual_calls(8);
    sample.worker.stop_and_wait().unwrap();
}

#[cfg(windows)]
#[test]
fn optional_x86_msvc_absolute_rtti_and_four_byte_slots() {
    let Some(directory) = std::env::var_os("GHIDRA_RUST_TEST_DECOMPILER_PE") else {
        return;
    };
    let path = Path::new(&directory).join("decompiler-x86.dll");
    if !path.try_exists().unwrap() {
        eprintln!("Use -IncludeX86 with scripts/build-decompiler-fixtures.ps1");
        return;
    }
    eprintln!("Inspecting {}", path.display());
    let bytes = std::fs::read(&path).unwrap();
    let mut sample = Sample::open(&path);
    assert_eq!(sample.info.architecture, "x86");
    inspect_dispatch(&mut sample, TableAbi::Msvc, 4);
    sample.worker.stop_and_wait().unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
}

#[cfg(windows)]
#[test]
fn optional_arm64_pe_layouts_and_callbacks_unoptimized() {
    inspect_arm64_pe("decompiler-arm64-O0.dll");
}

#[cfg(windows)]
#[test]
fn optional_arm64_pe_layouts_and_callbacks_optimized() {
    inspect_arm64_pe("decompiler-arm64-O2.dll");
}

#[cfg(windows)]
fn inspect_arm64_pe(name: &str) {
    let Some(directory) = std::env::var_os("GHIDRA_RUST_TEST_DECOMPILER_PE") else {
        return;
    };
    let images = ["decompiler-arm64-O0.dll", "decompiler-arm64-O2.dll"]
        .map(|name| Path::new(&directory).join(name));
    if images.iter().all(|image| !image.try_exists().unwrap()) {
        eprintln!("Use -Arm64Clang and -Arm64Linker with scripts/build-decompiler-fixtures.ps1");
        return;
    }
    let path = Path::new(&directory).join(name);
    eprintln!("Inspecting {}", path.display());
    let bytes = std::fs::read(&path).unwrap();
    let mut sample = Sample::open(&path);
    assert_eq!(sample.info.architecture, "AArch64");
    let Response::ClassTables { report } = request(&mut sample.worker, Request::ClassTables) else {
        panic!("expected class evidence")
    };
    assert_eq!(report.abi, TableAbi::Msvc);
    assert!(report.tables.is_empty(), "C callbacks are not class tables");
    inspect_callbacks(&mut sample, 8);
    sample.check_layout();
    sample.check_recursive_stack();
    sample.worker.stop_and_wait().unwrap();
    check_manual_comparison(&path);
    assert_eq!(std::fs::read(path).unwrap(), bytes);
}

/// Replay the source-level signature before any caller analysis. Both stack
/// arguments must remain independently selectable with a locked callee.
#[cfg(windows)]
fn check_manual_comparison(path: &Path) {
    use ghidra_rust::signatures::{
        self, FunctionSignature, SignatureBase, SignatureParameter, SignatureType,
    };

    let mut sample = Sample::open(path);
    let uint = |pointer_depth| SignatureType {
        base: SignatureBase::U32,
        pointer_depth,
    };
    let signatures = vec![FunctionSignature {
        convention: Default::default(),
        arguments: Default::default(),
        type_context: String::new(),
        function: sample.entry("compare_samples"),
        engine: signatures::SIGNATURE_FINGERPRINT.into(),
        abi: signatures::current_abi(&sample.info).unwrap(),
        return_type: uint(0),
        parameters: ["first_sample", "second_sample"]
            .map(|name| SignatureParameter {
                name: name.into(),
                ty: uint(1),
            })
            .into(),
    }];
    let context = signatures::state_digest(&signatures);
    let Response::SignaturesSynced {
        binary_sha256,
        context: echoed,
        unapplied,
    } = request(
        &mut sample.worker,
        Request::SyncSignatures {
            binary_sha256: sample.info.sha256.clone(),
            context: context.clone(),
            signatures,
        },
    )
    else {
        panic!("missing signature acknowledgement");
    };
    assert_eq!(binary_sha256, sample.info.sha256);
    assert_eq!(echoed, context);
    assert!(unapplied.is_empty(), "{unapplied:?}");
    sample.check_recursive_stack();
    let (text, code) = sample.decompile("compare_samples");
    let params = code.prototype.unwrap().parameters;
    assert_eq!(params.len(), 2, "{text}");
    for (param, name) in params.iter().zip(["first_sample", "second_sample"]) {
        assert_eq!(param.name, name);
        assert_eq!(param.ty, Some(uint(1)));
    }
    sample.worker.stop_and_wait().unwrap();
}

#[cfg(windows)]
#[test]
fn optional_cross_linked_elfs_in_the_windows_worker() {
    let Some(path) = std::env::var_os("GHIDRA_RUST_TEST_DECOMPILER_ELF") else {
        eprintln!("No cross-linked ELF fixtures configured");
        return;
    };
    for name in ["decompiler-O0.so", "decompiler-O2.so"] {
        inspect(&Path::new(&path).join(name), TableAbi::Itanium);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn gcc_debug_and_optimized_elfs() {
    use std::process::Command;
    let directory = tempfile::tempdir().unwrap();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for optimization in ["-O0", "-O2"] {
        let output = directory.path().join("application.so");
        let layout = directory.path().join("layout.o");
        assert!(
            Command::new("gcc")
                .args([optimization, "-fno-inline", "-fPIC", "-c"])
                .arg(fixtures.join("decompiler_layout.c"))
                .arg("-o")
                .arg(&layout)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("g++")
                .args([
                    optimization,
                    "-fno-inline",
                    "-fno-devirtualize",
                    "-fPIC",
                    "-shared",
                    "-Wl,-Bsymbolic,-z,relro,-e,dispatch_sample"
                ])
                .arg(fixtures.join("decompiler_classes.cpp"))
                .arg(&layout)
                .arg("-o")
                .arg(&output)
                .status()
                .unwrap()
                .success()
        );
        inspect(&output, TableAbi::Itanium);
    }
}
